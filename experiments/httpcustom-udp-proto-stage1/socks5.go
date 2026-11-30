package udpcustom

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version             = 5
	socks5MethodNoAuth        = 0
	socks5MethodNoAcceptable  = 0xff
	socks5CommandConnect      = 1
	socks5CommandUDPAssociate = 3

	socks5ReplySucceeded          = 0
	socks5ReplyGeneralFailure     = 1
	socks5ReplyNetworkUnreachable = 3
	socks5ReplyHostUnreachable    = 4
	socks5ReplyCommandUnsupported = 7
	socks5ReplyAddressUnsupported = 8

	socks5AddressIPv4   = 1
	socks5AddressDomain = 3
	socks5AddressIPv6   = 4

	socks5HandshakeTimeout = 10 * time.Second
)

var errSOCKS5AddressUnsupported = errors.New("SOCKS5 address type is not supported")

// SOCKS5Upstream is implemented by Client and keeps the local SOCKS5 frontend
// independent from the QUIC transport implementation.
type SOCKS5Upstream interface {
	DialTCP(context.Context, string) (net.Conn, error)
	SendUDP(string, []byte) error
	ReceiveUDP(context.Context) (UDPDatagram, error)
}

// SOCKS5Server exposes the authenticated upstream connection as a local
// SOCKS5 server. It offers no local username/password authentication; bind it
// to loopback unless access is protected by a separate trusted boundary.
type SOCKS5Server struct {
	Upstream SOCKS5Upstream

	// OnTCPDialError receives the original upstream error before it is mapped
	// to a generic SOCKS5 reply code. It is intended for safe diagnostics;
	// callers must not log credentials or sensitive request metadata.
	OnTCPDialError func(address string, err error)

	udpMu     sync.Mutex
	udpActive bool
}

// Serve accepts local SOCKS5 clients until ctx is cancelled or the listener
// fails. The listener is closed automatically when ctx is cancelled.
func (s *SOCKS5Server) Serve(ctx context.Context, listener net.Listener) error {
	if ctx == nil {
		return errors.New("context is nil")
	}
	if listener == nil {
		return errors.New("SOCKS5 listener is nil")
	}
	if s == nil || s.Upstream == nil {
		return errors.New("SOCKS5 upstream is nil")
	}

	serveDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-serveDone:
		}
	}()
	defer close(serveDone)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("accept SOCKS5 client: %w", err)
		}
		go s.serveConn(ctx, conn)
	}
}

type socks5Request struct {
	command byte
	address string
	port    uint16
}

func (s *SOCKS5Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	connDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-connDone:
		}
	}()
	defer close(connDone)

	_ = conn.SetDeadline(time.Now().Add(socks5HandshakeTimeout))
	if err := negotiateSOCKS5(conn); err != nil {
		return
	}
	request, err := readSOCKS5Request(conn)
	if err != nil {
		if errors.Is(err, errSOCKS5AddressUnsupported) {
			_ = writeSOCKS5Reply(conn, socks5ReplyAddressUnsupported, nil)
		} else {
			_ = writeSOCKS5Reply(conn, socks5ReplyGeneralFailure, nil)
		}
		return
	}
	_ = conn.SetDeadline(time.Time{})

	switch request.command {
	case socks5CommandConnect:
		if request.port == 0 {
			_ = writeSOCKS5Reply(conn, socks5ReplyGeneralFailure, nil)
			return
		}
		s.serveTCP(ctx, conn, request)
	case socks5CommandUDPAssociate:
		s.serveUDP(ctx, conn)
	default:
		_ = writeSOCKS5Reply(conn, socks5ReplyCommandUnsupported, nil)
	}
}

func negotiateSOCKS5(conn net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	if header[0] != socks5Version || header[1] == 0 {
		return errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == socks5MethodNoAuth {
			return writeAll(conn, []byte{socks5Version, socks5MethodNoAuth})
		}
	}
	_ = writeAll(conn, []byte{socks5Version, socks5MethodNoAcceptable})
	return errors.New("SOCKS5 client did not offer no-authentication")
}

func readSOCKS5Request(r io.Reader) (socks5Request, error) {
	var request socks5Request
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return request, err
	}
	if header[0] != socks5Version || header[2] != 0 {
		return request, errors.New("invalid SOCKS5 request header")
	}
	request.command = header[1]

	var host string
	switch header[3] {
	case socks5AddressIPv4:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, address); err != nil {
			return request, err
		}
		host = net.IP(address).String()
	case socks5AddressIPv6:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, address); err != nil {
			return request, err
		}
		host = net.IP(address).String()
	case socks5AddressDomain:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return request, err
		}
		if length[0] == 0 {
			return request, errors.New("SOCKS5 domain name is empty")
		}
		domain := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return request, err
		}
		host = string(domain)
	default:
		return request, errSOCKS5AddressUnsupported
	}

	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return request, err
	}
	request.port = binary.BigEndian.Uint16(portBytes[:])
	request.address = net.JoinHostPort(host, strconv.Itoa(int(request.port)))
	return request, nil
}

func (s *SOCKS5Server) serveTCP(ctx context.Context, local net.Conn, request socks5Request) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultTCPConnectTimeout)
	remote, err := s.Upstream.DialTCP(dialCtx, request.address)
	cancel()
	if err != nil {
		if s.OnTCPDialError != nil {
			s.OnTCPDialError(request.address, err)
		}
		_ = writeSOCKS5Reply(local, socks5ReplyForError(err), nil)
		return
	}
	if err := writeSOCKS5Reply(local, socks5ReplySucceeded, nil); err != nil {
		_ = remote.Close()
		return
	}
	relaySOCKS5TCP(local, remote)
}

func socks5ReplyForError(err error) byte {
	if err == nil {
		return socks5ReplySucceeded
	}
	if strings.Contains(strings.ToLower(err.Error()), "network is unreachable") {
		return socks5ReplyNetworkUnreachable
	}
	return socks5ReplyHostUnreachable
}

func relaySOCKS5TCP(local, remote net.Conn) {
	results := make(chan error, 2)
	go func() {
		_, err := io.Copy(remote, local)
		closeWrite(remote)
		results <- err
	}()
	go func() {
		_, err := io.Copy(local, remote)
		closeWrite(local)
		results <- err
	}()

	firstErr := <-results
	if firstErr != nil {
		_ = local.Close()
		_ = remote.Close()
	}
	secondErr := <-results
	_ = local.Close()
	_ = remote.Close()
	if firstErr != nil && !errors.Is(firstErr, net.ErrClosed) {
		return
	}
	_ = secondErr
}

func closeWrite(conn net.Conn) {
	if halfCloser, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = halfCloser.CloseWrite()
	}
}

func (s *SOCKS5Server) serveUDP(ctx context.Context, control net.Conn) {
	s.udpMu.Lock()
	if s.udpActive {
		s.udpMu.Unlock()
		_ = writeSOCKS5Reply(control, socks5ReplyGeneralFailure, nil)
		return
	}
	s.udpActive = true
	s.udpMu.Unlock()
	defer func() {
		s.udpMu.Lock()
		s.udpActive = false
		s.udpMu.Unlock()
	}()

	localTCPAddr, ok := control.LocalAddr().(*net.TCPAddr)
	if !ok {
		_ = writeSOCKS5Reply(control, socks5ReplyGeneralFailure, nil)
		return
	}
	udpLocalAddr := &net.UDPAddr{
		IP:   append(net.IP(nil), localTCPAddr.IP...),
		Zone: localTCPAddr.Zone,
	}
	udpConn, err := net.ListenUDP("udp", udpLocalAddr)
	if err != nil {
		_ = writeSOCKS5Reply(control, socks5ReplyGeneralFailure, nil)
		return
	}
	defer udpConn.Close()

	bound, _ := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(control, socks5ReplySucceeded, bound); err != nil {
		return
	}

	udpCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var peerIP net.IP
	if tcpPeer, ok := control.RemoteAddr().(*net.TCPAddr); ok {
		peerIP = append(net.IP(nil), tcpPeer.IP...)
	}
	var clientAddr *net.UDPAddr
	var clientAddrMu sync.RWMutex

	errs := make(chan error, 3)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, source, readErr := udpConn.ReadFromUDP(buf)
			if readErr != nil {
				errs <- readErr
				return
			}
			if peerIP != nil && !peerIP.Equal(source.IP) {
				continue
			}
			target, payload, parseErr := parseSOCKS5UDPDatagram(buf[:n])
			if parseErr != nil {
				continue
			}
			clientAddrMu.Lock()
			if clientAddr == nil {
				copyAddr := *source
				copyAddr.IP = append(net.IP(nil), source.IP...)
				clientAddr = &copyAddr
			}
			allowed := sameUDPAddr(clientAddr, source)
			clientAddrMu.Unlock()
			if !allowed {
				continue
			}
			if sendErr := s.Upstream.SendUDP(target, payload); sendErr != nil {
				errs <- sendErr
				return
			}
		}
	}()

	go func() {
		for {
			response, receiveErr := s.Upstream.ReceiveUDP(udpCtx)
			if receiveErr != nil {
				errs <- receiveErr
				return
			}
			target := net.JoinHostPort(response.Host, strconv.Itoa(int(response.Port)))
			packet, marshalErr := marshalSOCKS5UDPDatagram(target, response.Data)
			if marshalErr != nil {
				continue
			}
			clientAddrMu.RLock()
			destination := clientAddr
			if destination != nil {
				copyAddr := *destination
				copyAddr.IP = append(net.IP(nil), destination.IP...)
				destination = &copyAddr
			}
			clientAddrMu.RUnlock()
			if destination != nil {
				if _, writeErr := udpConn.WriteToUDP(packet, destination); writeErr != nil {
					errs <- writeErr
					return
				}
			}
		}
	}()

	go func() {
		_, readErr := io.Copy(io.Discard, control)
		errs <- readErr
	}()

	<-errs
	cancel()
	_ = udpConn.Close()
	_ = control.Close()
	<-errs
	<-errs
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func parseSOCKS5UDPDatagram(packet []byte) (string, []byte, error) {
	if len(packet) < 4 {
		return "", nil, errors.New("SOCKS5 UDP datagram is shorter than its header")
	}
	if packet[0] != 0 || packet[1] != 0 {
		return "", nil, errors.New("SOCKS5 UDP reserved field is not zero")
	}
	if packet[2] != 0 {
		return "", nil, errors.New("SOCKS5 UDP fragmentation is not supported")
	}

	pos := 4
	var host string
	switch packet[3] {
	case socks5AddressIPv4:
		if len(packet) < pos+net.IPv4len+2 {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv4 address")
		}
		host = net.IP(packet[pos : pos+net.IPv4len]).String()
		pos += net.IPv4len
	case socks5AddressIPv6:
		if len(packet) < pos+net.IPv6len+2 {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv6 address")
		}
		host = net.IP(packet[pos : pos+net.IPv6len]).String()
		pos += net.IPv6len
	case socks5AddressDomain:
		if len(packet) < pos+1 {
			return "", nil, errors.New("truncated SOCKS5 UDP domain length")
		}
		length := int(packet[pos])
		pos++
		if length == 0 || len(packet) < pos+length+2 {
			return "", nil, errors.New("truncated SOCKS5 UDP domain address")
		}
		host = string(packet[pos : pos+length])
		pos += length
	default:
		return "", nil, errSOCKS5AddressUnsupported
	}
	port := binary.BigEndian.Uint16(packet[pos : pos+2])
	pos += 2
	if host == "" || port == 0 {
		return "", nil, errors.New("SOCKS5 UDP destination is invalid")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), append([]byte(nil), packet[pos:]...), nil
}

func marshalSOCKS5UDPDatagram(address string, payload []byte) ([]byte, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, fmt.Errorf("invalid SOCKS5 UDP destination %q", address)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid SOCKS5 UDP destination port %q", portText)
	}

	packet := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			packet = append(packet, socks5AddressIPv4)
			packet = append(packet, ip4...)
		} else {
			packet = append(packet, socks5AddressIPv6)
			packet = append(packet, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("SOCKS5 UDP domain length is invalid: %d", len(host))
		}
		packet = append(packet, socks5AddressDomain, byte(len(host)))
		packet = append(packet, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	packet = append(packet, portBytes[:]...)
	packet = append(packet, payload...)
	return packet, nil
}

func writeSOCKS5Reply(w io.Writer, code byte, bound *net.UDPAddr) error {
	packet := []byte{socks5Version, code, 0}
	if bound == nil {
		packet = append(packet, socks5AddressIPv4, 0, 0, 0, 0, 0, 0)
		return writeAll(w, packet)
	}
	if ip4 := bound.IP.To4(); ip4 != nil {
		packet = append(packet, socks5AddressIPv4)
		packet = append(packet, ip4...)
	} else if ip6 := bound.IP.To16(); ip6 != nil {
		packet = append(packet, socks5AddressIPv6)
		packet = append(packet, ip6...)
	} else {
		packet = append(packet, socks5AddressIPv4, 0, 0, 0, 0)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(bound.Port))
	packet = append(packet, portBytes[:]...)
	return writeAll(w, packet)
}
