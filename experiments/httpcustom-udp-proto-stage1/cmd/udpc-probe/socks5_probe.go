package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	udp "httpcustom-udp-proto-stage1"
)

func runSOCKS5TCPProbe(ctx context.Context, upstream *udp.Client) error {
	if upstream == nil {
		return fmt.Errorf("upstream client is nil")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("open temporary SOCKS5 listener: %w", err)
	}
	proxyCtx, cancelProxy := context.WithCancel(ctx)
	proxy := &udp.SOCKS5Server{Upstream: upstream}
	serveDone := make(chan error, 1)
	go func() { serveDone <- proxy.Serve(proxyCtx, listener) }()
	defer func() {
		cancelProxy()
		_ = listener.Close()
		<-serveDone
	}()

	dialCtx, cancelDial := context.WithTimeout(ctx, 12*time.Second)
	defer cancelDial()
	local, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", listener.Addr().String())
	if err != nil {
		return fmt.Errorf("connect to temporary SOCKS5 listener: %w", err)
	}
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(10 * time.Second))

	if err := writeProbeAll(local, []byte{5, 1, 0}); err != nil {
		return fmt.Errorf("send SOCKS5 greeting: %w", err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(local, methodReply[:]); err != nil {
		return fmt.Errorf("read SOCKS5 greeting reply: %w", err)
	}
	if methodReply != [2]byte{5, 0} {
		return fmt.Errorf("SOCKS5 selected unexpected method %v", methodReply)
	}

	host := "example.com"
	connectRequest := []byte{5, 1, 0, 3, byte(len(host))}
	connectRequest = append(connectRequest, host...)
	connectRequest = append(connectRequest, 0, 80)
	if err := writeProbeAll(local, connectRequest); err != nil {
		return fmt.Errorf("send SOCKS5 CONNECT request: %w", err)
	}
	var replyHeader [4]byte
	if _, err := io.ReadFull(local, replyHeader[:]); err != nil {
		return fmt.Errorf("read SOCKS5 CONNECT reply: %w", err)
	}
	if replyHeader[0] != 5 || replyHeader[1] != 0 || replyHeader[2] != 0 {
		return fmt.Errorf("SOCKS5 CONNECT was rejected: reply=%v", replyHeader)
	}
	switch replyHeader[3] {
	case 1:
		var addressAndPort [6]byte
		_, err = io.ReadFull(local, addressAndPort[:])
	case 4:
		var addressAndPort [18]byte
		_, err = io.ReadFull(local, addressAndPort[:])
	case 3:
		var length [1]byte
		_, err = io.ReadFull(local, length[:])
		if err == nil {
			addressAndPort := make([]byte, int(length[0])+2)
			_, err = io.ReadFull(local, addressAndPort)
		}
	default:
		return fmt.Errorf("SOCKS5 CONNECT reply has invalid address type %d", replyHeader[3])
	}
	if err != nil {
		return fmt.Errorf("read SOCKS5 CONNECT bound address: %w", err)
	}

	request := "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if err := writeProbeAll(local, []byte(request)); err != nil {
		return fmt.Errorf("send HTTP HEAD request through SOCKS5: %w", err)
	}
	statusLine, err := bufio.NewReader(local).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read HTTP response through SOCKS5: %w", err)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.HasPrefix(statusLine, "HTTP/1.") {
		return fmt.Errorf("unexpected HTTP status line through SOCKS5: %q", statusLine)
	}
	fmt.Printf("SOCKS5 TCP target: example.com:80; HTTP response: %s\n", statusLine)
	return nil
}


func writeProbeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
