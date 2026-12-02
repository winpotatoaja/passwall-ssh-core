package udpcustom

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

const defaultTCPConnectTimeout = 10 * time.Second

// DialTCP opens one native Hysteria v1 TCP forwarding stream inside the
// authenticated QUIC connection. It does not tunnel TCP through QUIC DATAGRAM.
func (c *Client) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	if c == nil || c.quicConn == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		return nil, errors.New("context is nil")
	}
	request, err := MarshalTCPRequest(address)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, defaultTCPConnectTimeout)
	defer cancel()

	stream, err := c.quicConn.OpenStreamSync(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("open Hysteria TCP stream: %w", err)
	}
	deadline, hasDeadline := dialCtx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultTCPConnectTimeout)
	}
	if err := stream.SetDeadline(deadline); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("set Hysteria TCP stream deadline: %w", err)
	}
	if err := writeAll(stream, request); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, fmt.Errorf("write Hysteria TCP request: %w", err)
	}

	response, err := ReadTCPConnectionResponse(stream)
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, err
	}
	if !response.Accepted {
		stream.CancelRead(0)
		_ = stream.Close()
		if response.Message == "" {
			response.Message = "server rejected the TCP connection"
		}
		return nil, fmt.Errorf("Hysteria TCP connection rejected: %s", response.Message)
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, fmt.Errorf("clear Hysteria TCP stream deadline: %w", err)
	}

	return &quicStreamConn{
		stream:     stream,
		localAddr:  c.quicConn.LocalAddr(),
		remoteAddr: tcpTargetAddr(address),
	}, nil
}

type tcpTargetAddr string

func (a tcpTargetAddr) Network() string { return "tcp" }
func (a tcpTargetAddr) String() string { return string(a) }

type quicStreamConn struct {
	stream     *quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
	closeErr   error
}

func (c *quicStreamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c *quicStreamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }

func (c *quicStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

// CloseWrite sends FIN while keeping the receive direction open. SOCKS5 relay
// uses this to preserve TCP half-close behavior across the QUIC stream.
func (c *quicStreamConn) CloseWrite() error {
	return c.stream.Close()
}

func (c *quicStreamConn) CloseRead() error {
	c.stream.CancelRead(0)
	return nil
}

func (c *quicStreamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *quicStreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *quicStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
