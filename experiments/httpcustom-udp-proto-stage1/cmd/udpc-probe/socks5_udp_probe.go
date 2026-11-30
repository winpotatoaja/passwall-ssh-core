package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// runSOCKS5UDPProbe exercises a real local SOCKS5 UDP ASSOCIATE request,
// relaying both DNS and NTP datagrams over the same upstream UDP association.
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

	queryID, query, err := makeDNSProbeQuery("example.com")
	if err != nil {
		return fmt.Errorf("build DNS query for SOCKS5 UDP test: %w", err)
	}
	requestPacket, err := udpSOCKS5UDPDatagram("1.1.1.1:53", query)
	if err != nil {
		return err
	}
	_ = localUDP.SetDeadline(time.Now().Add(8 * time.Second))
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

	if err := runSOCKS5NTPProbe(localUDP, relayAddr); err != nil {
		return fmt.Errorf("SOCKS5 UDP ASSOCIATE NTP relay: %w", err)
	}
	return nil
}

func runSOCKS5NTPProbe(localUDP *net.UDPConn, relayAddr *net.UDPAddr) error {
	request := makeNTPProbeQuery(time.Now())
	packet, err := udpSOCKS5UDPDatagram("time.cloudflare.com:123", request)
	if err != nil {
		return fmt.Errorf("build NTP SOCKS5 UDP datagram: %w", err)
	}
	_ = localUDP.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := localUDP.WriteToUDP(packet, relayAddr); err != nil {
		return fmt.Errorf("send NTP query to SOCKS5 UDP relay: %w", err)
	}

	responseBuffer := make([]byte, 2048)
	n, source, err := localUDP.ReadFromUDP(responseBuffer)
	if err != nil {
		return fmt.Errorf("receive NTP response from SOCKS5 UDP relay: %w", err)
	}
	if !sameProbeUDPAddr(source, relayAddr) {
		return fmt.Errorf("NTP response came from unexpected relay %s (expected %s)", source, relayAddr)
	}
	target, payload, err := parseSOCKS5UDPResponse(responseBuffer[:n])
	if err != nil {
		return fmt.Errorf("parse NTP SOCKS5 UDP response: %w", err)
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return fmt.Errorf("NTP response has invalid source address %q", target)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port != 123 {
		return fmt.Errorf("NTP response source port is not 123: %q", target)
	}
	if err := validateNTPProbeResponse(payload, request); err != nil {
		return err
	}
	fmt.Printf(
		"PASS: SOCKS5 UDP ASSOCIATE NTP relay; relay=%s reply_from=%s bytes=%d ntp_stratum=%d\n",
		relayAddr, target, len(payload), payload[1],
	)
	return nil
}

func makeNTPProbeQuery(now time.Time) []byte {
	packet := make([]byte, 48)
	// NTPv4 client mode, LI=0: 00 | VN=4: 100 | Mode=3: 011.
	packet[0] = 0x23
	const ntpUnixEpochOffset = 2208988800
	seconds := uint32(now.Unix() + ntpUnixEpochOffset)
	fraction := uint32((uint64(now.Nanosecond()) << 32) / 1_000_000_000)
	binary.BigEndian.PutUint32(packet[40:44], seconds)
	binary.BigEndian.PutUint32(packet[44:48], fraction)
	return packet
}

func validateNTPProbeResponse(response, request []byte) error {
	if len(request) < 48 {
		return fmt.Errorf("NTP request is too short: %d bytes", len(request))
	}
	if len(response) < 48 {
		return fmt.Errorf("NTP response is too short: %d bytes", len(response))
	}
	leap := response[0] >> 6
	version := (response[0] >> 3) & 7
	mode := response[0] & 7
	if leap == 3 {
		return fmt.Errorf("NTP server reports an unsynchronized clock")
	}
	if version < 3 || version > 4 {
		return fmt.Errorf("unsupported NTP response version %d", version)
	}
	if mode != 4 {
		return fmt.Errorf("NTP response is not in server mode: %d", mode)
	}
	if response[1] == 0 || response[1] > 15 {
		return fmt.Errorf("NTP server returned invalid stratum %d", response[1])
	}
	if !bytes.Equal(response[24:32], request[40:48]) {
		return fmt.Errorf("NTP originate timestamp does not match the request")
	}
	if bytes.Equal(response[40:48], make([]byte, 8)) {
		return fmt.Errorf("NTP server transmit timestamp is zero")
	}
	return nil
}

func udpSOCKS5UDPDatagram(address string, payload []byte) ([]byte, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, fmt.Errorf("invalid UDP probe target %q", address)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid UDP probe target port %q", portText)
	}

	packet := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			packet = append(packet, 1)
			packet = append(packet, ip4...)
		} else {
			packet = append(packet, 4)
			packet = append(packet, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("UDP probe domain name is too long: %d", len(host))
		}
		packet = append(packet, 3, byte(len(host)))
		packet = append(packet, host...)
	}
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
