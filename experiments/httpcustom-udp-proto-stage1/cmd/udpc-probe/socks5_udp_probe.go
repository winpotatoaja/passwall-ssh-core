package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

)

// runSOCKS5UDPProbe exercises a real local SOCKS5 UDP ASSOCIATE request and
// sends a DNS query through the returned relay socket.
func runSOCKS5UDPProbe(ctx context.Context, socksAddress string) error {
	dialCtx, cancelDial := context.WithTimeout(ctx, 8*time.Second)
	defer cancelDial()

	control, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", socksAddress)
	if err != nil {
		return fmt.Errorf("connect SOCKS5 UDP control channel: %w", err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(10 * time.Second))

	if err := writeProbeAll(control, []byte{5, 1, 0}); err != nil {
		return fmt.Errorf("write SOCKS5 UDP greeting: %w", err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(control, methodReply[:]); err != nil {
		return fmt.Errorf("read SOCKS5 UDP greeting reply: %w", err)
	}
	if methodReply != [2]byte{5, 0} {
		return fmt.Errorf("SOCKS5 UDP greeting selected method %v", methodReply)
	}

	// RFC 1928 UDP ASSOCIATE request: wildcard IPv4 address and port zero.
	associateRequest := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if err := writeProbeAll(control, associateRequest); err != nil {
		return fmt.Errorf("write SOCKS5 UDP ASSOCIATE request: %w", err)
	}
	relayAddr, err := readSOCKS5BindAddress(control)
	if err != nil {
		return fmt.Errorf("read SOCKS5 UDP ASSOCIATE reply: %w", err)
	}
	if relayAddr.Port == 0 {
		return fmt.Errorf("SOCKS5 UDP relay returned port zero")
	}
	if relayAddr.IP == nil || relayAddr.IP.IsUnspecified() {
		if local, ok := control.LocalAddr().(*net.TCPAddr); ok {
			relayAddr.IP = append(net.IP(nil), local.IP...)
		}
	}
	if relayAddr.IP == nil || relayAddr.IP.IsUnspecified() {
		return fmt.Errorf("SOCKS5 UDP relay returned unusable bind address %v", relayAddr)
	}

	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fmt.Errorf("open local SOCKS5 UDP client socket: %w", err)
	}
	defer localUDP.Close()
	_ = localUDP.SetDeadline(time.Now().Add(8 * time.Second))

	queryID, query, err := makeDNSProbeQuery("example.com")
	if err != nil {
		return fmt.Errorf("build DNS query for SOCKS5 UDP test: %w", err)
	}
	requestPacket, err := udpSOCKS5UDPDatagram("1.1.1.1:53", query)
	if err != nil {
		return err
	}
	if _, err := localUDP.WriteToUDP(requestPacket, relayAddr); err != nil {
		return fmt.Errorf("send DNS query to SOCKS5 UDP relay %s: %w", relayAddr, err)
	}

	responseBuffer := make([]byte, 4096)
	n, source, err := localUDP.ReadFromUDP(responseBuffer)
	if err != nil {
		return fmt.Errorf("receive DNS response from SOCKS5 UDP relay: %w", err)
	}
	if !sameProbeUDPAddr(source, relayAddr) {
		return fmt.Errorf("SOCKS5 UDP response came from unexpected relay %s (expected %s)", source, relayAddr)
	}
	target, payload, err := parseSOCKS5UDPResponse(responseBuffer[:n])
	if err != nil {
		return fmt.Errorf("parse SOCKS5 UDP response: %w", err)
	}
	if target != "1.1.1.1:53" {
		return fmt.Errorf("SOCKS5 UDP response source mismatch: got %s", target)
	}
	rcode, err := validateDNSResponse(payload, queryID)
	if err != nil {
		return fmt.Errorf("validate DNS response through SOCKS5 UDP ASSOCIATE: %w", err)
	}
	fmt.Printf(
		"PASS: SOCKS5 UDP ASSOCIATE DNS relay; relay=%s reply_from=%s bytes=%d dns_rcode=%d\n",
		relayAddr, target, len(payload), rcode,
	)
	return nil
}

func udpSOCKS5UDPDatagram(address string, payload []byte) ([]byte, error) {
	// Reuse the production encoder through the exported parser's inverse wire
	// representation to keep the probe's packet framing explicit.
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid UDP probe target port %q", portText)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("UDP probe expects an IPv4 target, got %q", host)
	}
	packet := []byte{0, 0, 0, 1}
	packet = append(packet, ip.To4()...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	packet = append(packet, portBytes[:]...)
	packet = append(packet, payload...)
	return packet, nil
}

func readSOCKS5BindAddress(r io.Reader) (*net.UDPAddr, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[2] != 0 {
		return nil, fmt.Errorf("invalid SOCKS5 reply header %v", header)
	}
	if header[1] != 0 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE failed with reply code %d", header[1])
	}

	var ip net.IP
	switch header[3] {
	case 1:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, address); err != nil {
			return nil, err
		}
		ip = net.IP(address)
	case 4:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, address); err != nil {
			return nil, err
		}
		ip = net.IP(address)
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return nil, err
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip", string(name))
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve SOCKS5 relay host %q: %w", string(name), err)
		}
		ip = ips[0]
	default:
		return nil, fmt.Errorf("unsupported SOCKS5 bound address type %d", header[3])
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(portBytes[:]))}, nil
}

func sameProbeUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}


func parseSOCKS5UDPResponse(packet []byte) (string, []byte, error) {
	if len(packet) < 10 {
		return "", nil, fmt.Errorf("SOCKS5 UDP response is too short: %d", len(packet))
	}
	if packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", nil, fmt.Errorf("SOCKS5 UDP response has invalid RSV or FRAG fields")
	}
	position := 4
	var host string
	switch packet[3] {
	case 1:
		if len(packet) < position+4+2 {
			return "", nil, fmt.Errorf("truncated SOCKS5 UDP IPv4 response")
		}
		host = net.IP(packet[position : position+4]).String()
		position += 4
	case 4:
		if len(packet) < position+16+2 {
			return "", nil, fmt.Errorf("truncated SOCKS5 UDP IPv6 response")
		}
		host = net.IP(packet[position : position+16]).String()
		position += 16
	case 3:
		if len(packet) < position+1 {
			return "", nil, fmt.Errorf("truncated SOCKS5 UDP domain response")
		}
		length := int(packet[position])
		position++
		if length == 0 || len(packet) < position+length+2 {
			return "", nil, fmt.Errorf("truncated SOCKS5 UDP domain payload")
		}
		host = string(packet[position : position+length])
		position += length
	default:
		return "", nil, fmt.Errorf("unsupported SOCKS5 UDP response address type %d", packet[3])
	}
	port := binary.BigEndian.Uint16(packet[position : position+2])
	position += 2
	if port == 0 {
		return "", nil, fmt.Errorf("SOCKS5 UDP response has source port zero")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), append([]byte(nil), packet[position:]...), nil
}
