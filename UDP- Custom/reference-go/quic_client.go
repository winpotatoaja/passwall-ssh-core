package udpcustom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlog"
)

const (
	defaultQUICHandshakeTimeout = 10 * time.Second
	defaultQUICIdleTimeout      = 30 * time.Second
	defaultQUICDatagramLimit    = 1200

	// Reserve space for the QUIC packet header, packet number, and AEAD tag.
	// SendDatagram's reported data limit covers the DATAGRAM frame, but the
	// packet packer also needs room for the enclosing 1-RTT packet overhead.
	QUICDatagramPacketOverheadReserve = 64
)

// ClientConfig configures the native HTTP Custom UDP Custom connection.
// SendBPS and RecvBPS are bytes per second, not bits per second.
type ClientConfig struct {
	ServerHost       string
	PortSpec         string
	LocalAddress     string
	ServerName       string
	Username         string
	Password         string
	AuthFormat       string // "native" (confirmed UserLen/AuthLen-first layout) or "hysteria-userpass"
	SendBPS          uint64
	RecvBPS          uint64
	AllowInsecure    bool
	HandshakeTimeout time.Duration
	MaxIdleTimeout   time.Duration
	KeepAlivePeriod  time.Duration
}


// effectiveKeepAlivePeriod mirrors the native Hysteria v1 client default.
// A keepalive at 2/5 of MaxIdleTimeout prevents an idle QUIC connection
// from expiring while its long-lived UDP association is waiting for traffic.
func effectiveKeepAlivePeriod(configured, idleTimeout time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultQUICIdleTimeout
	}
	return idleTimeout * 2 / 5
}

// Client represents an authenticated QUIC connection with an open UDP
// association. It does not yet expose a SOCKS5 listener.
type Client struct {
	quicConn      *quic.Conn
	packetConn    *HoppingPacketConn
	controlStream *quic.Stream
	udpStream     *quic.Stream
	sessionID     uint32
	udpDefragger UDPDefragger

	done      chan struct{}
	errMu     sync.RWMutex
	streamErr error
	closeOnce sync.Once
	closeErr  error
}

// DialClient establishes QUIC, authenticates using separate username and
// password fields, and opens the UDP association stream.
func DialClient(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("context is nil")
	}
	if strings.TrimSpace(cfg.ServerHost) == "" {
		return nil, errors.New("server host is empty")
	}
	if strings.TrimSpace(cfg.PortSpec) == "" {
		return nil, errors.New("UDP port specification is empty")
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("username and password are required")
	}

	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultQUICHandshakeTimeout
	}
	idleTimeout := cfg.MaxIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultQUICIdleTimeout
	}
	keepAlivePeriod := effectiveKeepAlivePeriod(cfg.KeepAlivePeriod, idleTimeout)

	packetConn, remoteAddr, err := ListenHoppingPacketConn(ctx, cfg.LocalAddress, cfg.ServerHost, cfg.PortSpec)
	if err != nil {
		return nil, fmt.Errorf("open UDP hopping socket: %w", err)
	}
	keepPacketConn := false
	defer func() {
		if !keepPacketConn {
			_ = packetConn.Close()
		}
	}()

	tlsConfig, err := NewTLSConfig(cfg.ServerHost, cfg.ServerName, cfg.AllowInsecure)
	if err != nil {
		return nil, fmt.Errorf("create TLS config: %w", err)
	}

	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	qconn, err := quic.Dial(dialCtx, packetConn, remoteAddr, tlsConfig, &quic.Config{
		HandshakeIdleTimeout: handshakeTimeout,
		MaxIdleTimeout:       idleTimeout,
		KeepAlivePeriod:      keepAlivePeriod,
		InitialPacketSize:    defaultQUICDatagramLimit,
		EnableDatagrams:      true,
		MaxDatagramFrameSize: defaultQUICDatagramLimit,
		DisablePathManager:   true,
		Tracer:               qlog.DefaultConnectionTracer,
	})
	if err != nil {
		return nil, fmt.Errorf("QUIC handshake: %w (UDP packet stats: %s)", err, packetConn.Stats())
	}
	keepQUIC := false
	defer func() {
		if !keepQUIC {
			_ = qconn.CloseWithError(quic.ApplicationErrorCode(1), "client setup failed")
		}
	}()

	control, err := qconn.OpenStreamSync(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("open control stream: %w (QUIC state: %s; local=%s remote=%s; UDP packet stats: %s)",
			err, quicStateSummary(qconn), qconn.LocalAddr(), qconn.RemoteAddr(), packetConn.Stats())
	}
	if err := control.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, fmt.Errorf("set control-stream deadline: %w", err)
	}
	var hello []byte
	authFormat := strings.TrimSpace(cfg.AuthFormat)
	switch authFormat {
	case "", "native":
		authFormat = "native"
		hello, err = (ClientHello{
			SendBPS: cfg.SendBPS,
			RecvBPS: cfg.RecvBPS,
			User:    []byte(cfg.Username),
			Auth:    []byte(cfg.Password),
		}).MarshalBinary()
	case "hysteria-userpass":
		auth := []byte(cfg.Username + ":" + cfg.Password)
		hello, err = MarshalClientHelloAuthBinary(cfg.SendBPS, cfg.RecvBPS, auth)
	default:
		return nil, fmt.Errorf("unsupported auth format %q (use native or hysteria-userpass)", authFormat)
	}
	if err != nil {
		return nil, fmt.Errorf("encode ClientHello (%s): %w", authFormat, err)
	}
	if err := writeAll(control, hello); err != nil {
		return nil, fmt.Errorf("write ClientHello: %w (UDP packet stats: %s)", err, packetConn.Stats())
	}
	// Match the native Hysteria control-stream flow: keep the bidirectional
	// stream open while waiting for ServerHello. Do not send FIN here.
	serverHello, err := ReadServerHello(control)
	if err != nil {
		return nil, fmt.Errorf("read ServerHello: %w (control_stream_id=%v; ClientHello bytes=%d; QUIC state: %s; local=%s remote=%s; UDP packet stats: %s)",
			err, control.StreamID(), len(hello), quicStateSummary(qconn), qconn.LocalAddr(), qconn.RemoteAddr(), packetConn.Stats())
	}
	if !serverHello.Accepted {
		keepQUIC = true
		_ = qconn.CloseWithError(quic.ApplicationErrorCode(2), "auth error")
		return nil, fmt.Errorf("server rejected authentication: %s", serverHello.Message)
	}
	_ = control.SetDeadline(time.Time{})

	udpStream, err := qconn.OpenStreamSync(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("open UDP association stream: %w", err)
	}
	if err := udpStream.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return nil, fmt.Errorf("set UDP association deadline: %w", err)
	}
	if err := writeAll(udpStream, UDPAssociationRequest()); err != nil {
		return nil, fmt.Errorf("write UDP association request: %w", err)
	}
	association, err := ReadUDPAssociationResponse(udpStream)
	if err != nil {
		return nil, fmt.Errorf("read UDP association response: %w", err)
	}
	if !association.Accepted {
		keepQUIC = true
		_ = qconn.CloseWithError(quic.ApplicationErrorCode(1), "UDP association rejected")
		return nil, fmt.Errorf("server rejected UDP association: %s", association.Message)
	}
	_ = udpStream.SetDeadline(time.Time{})

	client := &Client{
		quicConn:      qconn,
		packetConn:    packetConn,
		controlStream: control,
		udpStream:     udpStream,
		sessionID:     association.SessionID,
		done:          make(chan struct{}),
	}
	keepQUIC = true
	keepPacketConn = true
	go client.holdUDPStream()
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-client.done:
		}
	}()
	return client, nil
}

// quicStateSummary reports negotiated transport metadata only. It never
// includes TLS secrets, certificates, stream contents, or account credentials.
func quicStateSummary(conn *quic.Conn) string {
	if conn == nil {
		return "unavailable"
	}
	state := conn.ConnectionState()
	return fmt.Sprintf(
		"quic_version=%v tls_version=0x%04x alpn=%q tls_handshake_complete=%t",
		state.Version, state.TLS.Version, state.TLS.NegotiatedProtocol, state.TLS.HandshakeComplete,
	)
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (c *Client) holdUDPStream() {
	_, err := io.Copy(io.Discard, c.udpStream)
	c.errMu.Lock()
	c.streamErr = err
	c.errMu.Unlock()
	close(c.done)
}

// RecentOutboundPorts returns a bounded snapshot of the physical UDP ports
// used by recent QUIC packet writes. It never exposes payload or credentials.
func (c *Client) RecentOutboundPorts() []int {
	if c == nil || c.packetConn == nil {
		return nil
	}
	return c.packetConn.RecentOutboundPorts()
}

// SessionID returns the UDP association identifier assigned by the server.
func (c *Client) SessionID() uint32 {
	if c == nil {
		return 0
	}
	return c.sessionID
}

// Done is closed when the UDP association stream terminates.
func (c *Client) Done() <-chan struct{} {
	if c == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return c.done
}

// Err reports the terminal error from the UDP association stream.
func (c *Client) Err() error {
	if c == nil {
		return net.ErrClosed
	}
	c.errMu.RLock()
	defer c.errMu.RUnlock()
	return c.streamErr
}

// SendUDP sends one UDP packet over QUIC DATAGRAM.
func (c *Client) SendUDP(address string, payload []byte) error {
	_, _, err := c.SendUDPWithStats(address, payload)
	return err
}

// SendUDPWithStats sends one UDP packet and returns the number of QUIC
// DATAGRAM frames queued and the maximum payload limit reported by quic-go.
// A zero limit means the original unfragmented packet fit.
func (c *Client) SendUDPWithStats(address string, payload []byte) (int, int, error) {
	if c == nil || c.quicConn == nil {
		return 0, 0, net.ErrClosed
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid UDP destination %q: %w", address, err)
	}
	if host == "" {
		return 0, 0, errors.New("UDP destination host is empty")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, 0, fmt.Errorf("invalid UDP destination port %q", portText)
	}
	messageID, err := NewMessageID()
	if err != nil {
		return 0, 0, fmt.Errorf("generate UDP message ID: %w", err)
	}
	message := UDPDatagram{
		SessionID: c.sessionID,
		Host:      host,
		Port:      uint16(port),
		MessageID: messageID,
		Fragments: 1,
		Data:      append([]byte(nil), payload...),
	}
	packet, err := message.MarshalBinary()
	if err != nil {
		return 0, 0, err
	}
	if err := c.quicConn.SendDatagram(packet); err == nil {
		return 1, 0, nil
	} else {
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return 0, 0, fmt.Errorf("send QUIC UDP datagram: %w", err)
		}
		if tooLarge.MaxDatagramPayloadSize <= 0 || tooLarge.MaxDatagramPayloadSize > 65535 {
			return 0, 0, fmt.Errorf("invalid QUIC DATAGRAM payload limit %d", tooLarge.MaxDatagramPayloadSize)
		}
		reportedLimit := int(tooLarge.MaxDatagramPayloadSize)
		fragmentLimit := reportedLimit - QUICDatagramPacketOverheadReserve
		if fragmentLimit <= 0 {
			return 0, reportedLimit, fmt.Errorf("QUIC DATAGRAM limit %d is smaller than packet-overhead reserve %d", reportedLimit, QUICDatagramPacketOverheadReserve)
		}
		fragments, fragErr := FragmentUDPDatagram(message, fragmentLimit)
		if fragErr != nil {
			return 0, reportedLimit, fmt.Errorf("fragment UDP datagram with safe payload budget %d (reported QUIC limit %d): %w", fragmentLimit, reportedLimit, fragErr)
		}
		if len(fragments) <= 1 {
			return 0, reportedLimit, fmt.Errorf("QUIC rejected UDP datagram at limit %d, but fragmentation produced no smaller packets", fragmentLimit)
		}
		queued := 0
		for i, fragment := range fragments {
			fragmentPacket, marshalErr := fragment.MarshalBinary()
			if marshalErr != nil {
				return queued, reportedLimit, fmt.Errorf("encode UDP fragment %d/%d: %w", i+1, len(fragments), marshalErr)
			}
			if sendErr := c.quicConn.SendDatagram(fragmentPacket); sendErr != nil {
				return queued, reportedLimit, fmt.Errorf("queue UDP fragment %d/%d: %w", i+1, len(fragments), sendErr)
			}
			queued++
		}
		return queued, reportedLimit, nil
	}
}

// ReceiveUDP returns the next complete UDP datagram for this association.
// Fragmented QUIC DATAGRAM messages are reassembled in fragment-index order.
func (c *Client) ReceiveUDP(ctx context.Context) (UDPDatagram, error) {
	var zero UDPDatagram
	if c == nil || c.quicConn == nil {
		return zero, net.ErrClosed
	}
	if ctx == nil {
		return zero, errors.New("context is nil")
	}
	for {
		packet, err := c.quicConn.ReceiveDatagram(ctx)
		if err != nil {
			return zero, fmt.Errorf("receive QUIC UDP datagram: %w", err)
		}
		msg, err := ParseUDPDatagram(packet)
		if err != nil || msg.SessionID != c.sessionID {
			continue
		}
		complete, ready, err := c.udpDefragger.Feed(msg)
		if err != nil || !ready {
			continue
		}
		return complete, nil
	}
}

// Close closes the QUIC connection and its UDP socket.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		if c.quicConn != nil {
			c.closeErr = c.quicConn.CloseWithError(quic.ApplicationErrorCode(0), "")
		}
		if c.packetConn != nil {
			if err := c.packetConn.Close(); c.closeErr == nil {
				c.closeErr = err
			}
		}
	})
	return c.closeErr
}
