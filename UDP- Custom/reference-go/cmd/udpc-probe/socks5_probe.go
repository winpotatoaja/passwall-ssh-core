package main

import (
	"bufio"
	"context"
	"errors"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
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
	if err := runSOCKS5DownloadProbe(ctx, listener.Addr().String()); err != nil {
		return fmt.Errorf("SOCKS5 10 MiB download: %w", err)
	}
	if err := runSOCKS5UDPProbe(ctx, listener.Addr().String()); err != nil {
		return fmt.Errorf("SOCKS5 UDP ASSOCIATE probe: %w", err)
	}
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


const socks5DownloadURL = "https://speed.cloudflare.com/__down?bytes=10485760"
const socks5DownloadBytes int64 = 10 * 1024 * 1024

// runSOCKS5DownloadProbe performs exactly one HTTP GET through SOCKS5 TCP
// CONNECT. It does not retry. The total request is capped at 50 seconds.
func runSOCKS5DownloadProbe(ctx context.Context, socksAddress string) error {
	downloadCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				return nil, fmt.Errorf("unsupported network for SOCKS5 download: %s", network)
			}
			return dialSOCKS5Connect(dialCtx, socksAddress, address)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   50 * time.Second,
	}
	request, err := http.NewRequestWithContext(downloadCtx, http.MethodGet, socks5DownloadURL, nil)
	if err != nil {
		return fmt.Errorf("create 10 MiB download request: %w", err)
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "httpcustom-udp-prototype/1.0")

	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("perform single GET through SOCKS5: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download endpoint returned HTTP %s", response.Status)
	}

	received, err := io.Copy(io.Discard, io.LimitReader(response.Body, socks5DownloadBytes+1))
	elapsed := time.Since(started)
	if err != nil {
		return fmt.Errorf("read downloaded response body: %w", err)
	}
	if received != socks5DownloadBytes {
		return fmt.Errorf("download size mismatch: received %d bytes, expected %d", received, socks5DownloadBytes)
	}
	if response.ContentLength >= 0 && response.ContentLength != socks5DownloadBytes {
		return fmt.Errorf("Content-Length mismatch: received %d bytes, header declared %d", received, response.ContentLength)
	}
	if elapsed <= 0 {
		return errors.New("download elapsed time is not positive")
	}
	speedMiB := float64(received) / (1024 * 1024) / elapsed.Seconds()
	fmt.Printf(
		"PASS: single SOCKS5 download; bytes=%d (10 MiB) elapsed=%.3fs average=%.2f MiB/s url=%s\n",
		received, elapsed.Seconds(), speedMiB, socks5DownloadURL,
	)
	return nil
}

// dialSOCKS5Connect creates one no-auth SOCKS5 tunnel to a TCP destination.
// It is used as the HTTP transport dialer so TLS and HTTP both pass through
// the same SOCKS5 CONNECT relay.
func dialSOCKS5Connect(ctx context.Context, proxyAddress, targetAddress string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("connect to local SOCKS5 listener: %w", err)
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if err := writeProbeAll(conn, []byte{5, 1, 0}); err != nil {
		return fail(fmt.Errorf("write SOCKS5 greeting: %w", err))
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		return fail(fmt.Errorf("read SOCKS5 method reply: %w", err))
	}
	if methodReply != [2]byte{5, 0} {
		return fail(fmt.Errorf("SOCKS5 no-auth method rejected: %v", methodReply))
	}

	host, portText, err := net.SplitHostPort(targetAddress)
	if err != nil || host == "" {
		return fail(fmt.Errorf("invalid SOCKS5 TCP target %q", targetAddress))
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return fail(fmt.Errorf("invalid SOCKS5 TCP target port %q", portText))
	}

	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail(fmt.Errorf("SOCKS5 TCP domain length is invalid: %d", len(host)))
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	request = append(request, portBytes[:]...)
	if err := writeProbeAll(conn, request); err != nil {
		return fail(fmt.Errorf("write SOCKS5 CONNECT request: %w", err))
	}

	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fail(fmt.Errorf("read SOCKS5 CONNECT reply: %w", err))
	}
	if reply[0] != 5 || reply[2] != 0 {
		return fail(fmt.Errorf("invalid SOCKS5 CONNECT reply: %v", reply))
	}
	if reply[1] != 0 {
		return fail(fmt.Errorf("SOCKS5 CONNECT failed with reply code %d", reply[1]))
	}
	switch reply[3] {
	case 1:
		var rest [6]byte
		_, err = io.ReadFull(conn, rest[:])
	case 4:
		var rest [18]byte
		_, err = io.ReadFull(conn, rest[:])
	case 3:
		var length [1]byte
		_, err = io.ReadFull(conn, length[:])
		if err == nil {
			rest := make([]byte, int(length[0])+2)
			_, err = io.ReadFull(conn, rest)
		}
	default:
		err = fmt.Errorf("invalid SOCKS5 bound address type %d", reply[3])
	}
	if err != nil {
		return fail(fmt.Errorf("read SOCKS5 bound address: %w", err))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
