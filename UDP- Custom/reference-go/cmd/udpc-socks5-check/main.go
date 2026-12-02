package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	socks5Version = 5
	socks5MethodNoAuth = 0
	socks5CommandConnect = 1
	socks5CommandUDPAssociate = 3
)

func main() {
	proxyAddress := strings.TrimSpace(os.Getenv("HC_UDP_SOCKS5_TARGET"))
	if proxyAddress == "" {
		proxyAddress = "127.0.0.1:1080"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if err := runChecks(ctx, proxyAddress); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func runChecks(ctx context.Context, proxyAddress string) error {
	if err := runTCPCheck(ctx, proxyAddress); err != nil {
		return fmt.Errorf("TCP CONNECT check: %w", err)
	}
	if err := runUDPChecks(ctx, proxyAddress); err != nil {
		return fmt.Errorf("UDP ASSOCIATE checks: %w", err)
	}
	return nil
}

func runTCPCheck(ctx context.Context, proxyAddress string) error {
	conn, err := dialSOCKS5Connect(ctx, proxyAddress, "example.com:80")
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	request := "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if err := writeAll(conn, []byte(request)); err != nil {
		return fmt.Errorf("write HTTP HEAD request: %w", err)
	}
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read HTTP status through SOCKS5: %w", err)
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.HasPrefix(statusLine, "HTTP/1.") {
		return fmt.Errorf("unexpected HTTP status line %q", statusLine)
	}
	fmt.Printf("PASS: local SOCKS5 TCP CONNECT; target=example.com:80 response=%s\n", statusLine)
	return nil
}

func dialSOCKS5Connect(ctx context.Context, proxyAddress, targetAddress string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 7 * time.Second}).DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("connect to local SOCKS5 listener %s: %w", proxyAddress, err)
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := negotiateSOCKS5(conn); err != nil {
		return fail(err)
	}
	request, err := makeSOCKS5Request(socks5CommandConnect, targetAddress)
	if err != nil {
		return fail(err)
	}
	if err := writeAll(conn, request); err != nil {
		return fail(fmt.Errorf("write SOCKS5 CONNECT: %w", err))
	}
	if err := readSOCKS5Reply(conn); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func runUDPChecks(ctx context.Context, proxyAddress string) error {
	control, err := (&net.Dialer{Timeout: 7 * time.Second}).DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return fmt.Errorf("connect UDP control channel to %s: %w", proxyAddress, err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(30 * time.Second))
	if err := negotiateSOCKS5(control); err != nil {
		return err
	}
	request := []byte{5, socks5CommandUDPAssociate, 0, 1, 0, 0, 0, 0, 0, 0}
	if err := writeAll(control, request); err != nil {
		return fmt.Errorf("write UDP ASSOCIATE request: %w", err)
	}
	relay, err := readSOCKS5BindAddress(control)
	if err != nil {
		return fmt.Errorf("read UDP ASSOCIATE reply: %w", err)
	}
	if relay.IP == nil || relay.IP.IsUnspecified() {
		if local, ok := control.LocalAddr().(*net.TCPAddr); ok {
			relay.IP = append(net.IP(nil), local.IP...)
		}
	}
	if relay.IP == nil || relay.IP.IsUnspecified() || relay.Port == 0 {
		return fmt.Errorf("SOCKS5 returned unusable UDP relay address %v", relay)
	}

	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fmt.Errorf("open local UDP socket: %w", err)
	}
	defer localUDP.Close()

	if err := checkDNS(localUDP, relay); err != nil {
		return err
	}
	if err := checkNTP(localUDP, relay); err != nil {
		return err
	}
	if err := checkSTUN(localUDP, relay); err != nil {
		return err
	}
	return nil
}

func checkDNS(localUDP *net.UDPConn, relay *net.UDPAddr) error {
	resolvers, sourceFile, err := discoverSystemDNSResolvers()
	if err != nil {
		return err
	}
	fmt.Printf("Using upstream DNS from %s: %s\n", sourceFile, strings.Join(resolvers, ", "))

	idBytes := make([]byte, 2)
	if _, err := rand.Read(idBytes); err != nil {
		return fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes)
	request, err := makeDNSQuery(id, "example.com")
	if err != nil {
		return err
	}

	var failures []string
	for _, target := range resolvers {
		replyFrom, response, exchangeErr := exchangeSOCKS5UDP(localUDP, relay, target, request, 53)
		if exchangeErr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", target, exchangeErr))
			continue
		}
		rcode, validateErr := validateDNSResponse(response, id)
		if validateErr != nil {
			failures = append(failures, fmt.Sprintf("%s: invalid response: %v", target, validateErr))
			continue
		}
		if rcode != 0 {
			failures = append(failures, fmt.Sprintf("%s: resolver returned RCODE %d", target, rcode))
			continue
		}
		if replyFrom != target {
			failures = append(failures, fmt.Sprintf("%s: response source was %s", target, replyFrom))
			continue
		}
		fmt.Printf("PASS: local SOCKS5 UDP DNS; resolver=%s reply_from=%s bytes=%d rcode=%d\n", target, replyFrom, len(response), rcode)
		return nil
	}
	return fmt.Errorf("no detected upstream DNS resolver returned a valid response: %s", strings.Join(failures, "; "))
}

var systemDNSResolverFiles = []string{
	// OpenWrt 24.10+ / 25.12: netifd's per-interface upstream DNS list.
	"/tmp/resolv.conf.d/resolv.conf.auto",
	// Legacy OpenWrt path.
	"/tmp/resolv.conf.auto",
	// systemd-resolved's non-loopback upstream list on common Linux hosts.
	"/run/systemd/resolve/resolv.conf",
	// Last resort. On OpenWrt this may contain only dnsmasq loopback addresses,
	// which parseUpstreamDNSResolvers deliberately ignores.
	"/etc/resolv.conf",
}

func discoverSystemDNSResolvers() ([]string, string, error) {
	// GitHub Actions must use a public test endpoint: its runner's private
	// resolver (often 10.x/172.x) is not reachable from the remote tunnel
	// server. Do not set this variable on OpenWrt; device runs auto-detect WAN DNS.
	if override := strings.TrimSpace(os.Getenv("HC_UDP_SOCKS5_CHECK_DNS_TARGET")); override != "" {
		target, err := parseDNSCheckTargetOverride(override)
		if err != nil {
			return nil, "", err
		}
		return []string{target}, "CI-only DNS check override", nil
	}
	return discoverSystemDNSResolversFrom(os.ReadFile, systemDNSResolverFiles)
}

func parseDNSCheckTargetOverride(value string) (string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", fmt.Errorf("invalid CI DNS check target %q: %w", value, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return "", fmt.Errorf("CI DNS check target must be a unicast IP literal: %q", host)
	}
	if portText != "53" {
		return "", fmt.Errorf("CI DNS check target must use port 53: %q", value)
	}
	return net.JoinHostPort(ip.String(), "53"), nil
}

func discoverSystemDNSResolversFrom(readFile func(string) ([]byte, error), paths []string) ([]string, string, error) {
	for _, path := range paths {
		data, err := readFile(path)
		if err != nil {
			continue
		}
		resolvers := parseUpstreamDNSResolvers(data)
		if len(resolvers) == 0 {
			continue
		}
		// Match HTTP Custom Response Checker behavior: use at most two
		// device DNS servers, preserving their configured order.
		if len(resolvers) > 2 {
			resolvers = resolvers[:2]
		}
		return resolvers, path, nil
	}
	return nil, "", fmt.Errorf(
		"no non-loopback upstream DNS server found; checked %s (local dnsmasq addresses are not upstream ISP DNS)",
		strings.Join(paths, ", "),
	)
}

func parseUpstreamDNSResolvers(data []byte) []string {
	seen := make(map[string]struct{})
	var resolvers []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		value := strings.Trim(fields[1], "[]")
		// resolv.conf normally contains plain IP literals. Strip an optional
		// zone from IPv6 before parsing; link-local addresses are rejected below.
		if zone := strings.LastIndexByte(value, '%'); zone >= 0 {
			value = value[:zone]
		}
		ip := net.ParseIP(value)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		target := net.JoinHostPort(ip.String(), "53")
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		resolvers = append(resolvers, target)
	}
	return resolvers
}

func checkNTP(localUDP *net.UDPConn, relay *net.UDPAddr) error {
	request := makeNTPQuery(time.Now())
	replyFrom, response, err := exchangeSOCKS5UDP(localUDP, relay, "time.cloudflare.com:123", request, 123)
	if err != nil {
		return fmt.Errorf("NTP UDP exchange: %w", err)
	}
	if err := validateNTPResponse(response, request); err != nil {
		return fmt.Errorf("NTP response validation: %w", err)
	}
	fmt.Printf("PASS: local SOCKS5 UDP NTP; reply_from=%s bytes=%d stratum=%d\n", replyFrom, len(response), response[1])
	return nil
}

func checkSTUN(localUDP *net.UDPConn, relay *net.UDPAddr) error {
	request, err := makeSTUNRequest()
	if err != nil {
		return err
	}
	replyFrom, response, err := exchangeSOCKS5UDP(localUDP, relay, "stun.l.google.com:19302", request, 19302)
	if err != nil {
		return fmt.Errorf("STUN UDP exchange: %w", err)
	}
	mappedIP, mappedPort, err := validateSTUNResponse(response, request)
	if err != nil {
		return fmt.Errorf("STUN response validation: %w", err)
	}
	fmt.Printf("PASS: local SOCKS5 UDP STUN; reply_from=%s bytes=%d mapped_address=%s mapped_port=%d\n", replyFrom, len(response), mappedIP, mappedPort)
	return nil
}

func exchangeSOCKS5UDP(localUDP *net.UDPConn, relay *net.UDPAddr, destination string, payload []byte, expectedPort uint16) (string, []byte, error) {
	packet, err := marshalSOCKS5UDP(destination, payload)
	if err != nil {
		return "", nil, err
	}
	_ = localUDP.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := localUDP.WriteToUDP(packet, relay); err != nil {
		return "", nil, fmt.Errorf("send datagram to relay: %w", err)
	}
	buffer := make([]byte, 4096)
	for {
		n, source, err := localUDP.ReadFromUDP(buffer)
		if err != nil {
			return "", nil, fmt.Errorf("read datagram from relay: %w", err)
		}
		if !sameUDPAddr(source, relay) {
			continue
		}
		replyFrom, response, err := parseSOCKS5UDP(buffer[:n])
		if err != nil {
			return "", nil, err
		}
		_, portText, err := net.SplitHostPort(replyFrom)
		if err != nil {
			return "", nil, err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return "", nil, err
		}
		if uint16(port) != expectedPort {
			continue
		}
		return replyFrom, response, nil
	}
}

func negotiateSOCKS5(conn net.Conn) error {
	if err := writeAll(conn, []byte{5, 1, socks5MethodNoAuth}); err != nil {
		return fmt.Errorf("write SOCKS5 greeting: %w", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("read SOCKS5 greeting reply: %w", err)
	}
	if reply != [2]byte{5, socks5MethodNoAuth} {
		return fmt.Errorf("SOCKS5 no-auth method rejected: %v", reply)
	}
	return nil
}

func makeSOCKS5Request(command byte, target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, fmt.Errorf("invalid SOCKS5 target %q", target)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid SOCKS5 target port %q", portText)
	}
	request := []byte{5, command, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("SOCKS5 domain is too long: %d", len(host))
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	request = append(request, portBytes[:]...)
	return request, nil
}

func readSOCKS5Reply(r io.Reader) error {
	var reply [4]byte
	if _, err := io.ReadFull(r, reply[:]); err != nil {
		return fmt.Errorf("read SOCKS5 request reply: %w", err)
	}
	if reply[0] != 5 || reply[2] != 0 {
		return fmt.Errorf("invalid SOCKS5 reply header %v", reply)
	}
	if reply[1] != 0 {
		return fmt.Errorf("SOCKS5 request rejected with code %d", reply[1])
	}
	if err := discardSOCKS5Address(r, reply[3]); err != nil {
		return fmt.Errorf("read SOCKS5 bound address: %w", err)
	}
	return nil
}

func discardSOCKS5Address(r io.Reader, addressType byte) error {
	var length int
	switch addressType {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return err
		}
		length = int(size[0])
	default:
		return fmt.Errorf("unsupported SOCKS5 address type %d", addressType)
	}
	if _, err := io.CopyN(io.Discard, r, int64(length+2)); err != nil {
		return err
	}
	return nil
}

func readSOCKS5BindAddress(r io.Reader) (*net.UDPAddr, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return nil, fmt.Errorf("UDP ASSOCIATE failed or returned invalid header %v", header)
	}
	var ip net.IP
	switch header[3] {
	case 1:
		value := make([]byte, 4)
		if _, err := io.ReadFull(r, value); err != nil {
			return nil, err
		}
		ip = net.IP(value)
	case 4:
		value := make([]byte, 16)
		if _, err := io.ReadFull(r, value); err != nil {
			return nil, err
		}
		ip = net.IP(value)
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		name := make([]byte, int(size[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip", string(name))
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve relay host %q: %w", string(name), err)
		}
		ip = ips[0]
	default:
		return nil, fmt.Errorf("unsupported SOCKS5 relay address type %d", header[3])
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))}, nil
}

func marshalSOCKS5UDP(destination string, payload []byte) ([]byte, error) {
	request, err := makeSOCKS5Request(socks5CommandUDPAssociate, destination)
	if err != nil {
		return nil, err
	}
	packet := append([]byte{0, 0, 0}, request[3:]...)
	packet = append(packet, payload...)
	return packet, nil
}

func parseSOCKS5UDP(packet []byte) (string, []byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", nil, errors.New("invalid SOCKS5 UDP reserved or FRAG field")
	}
	position := 4
	var host string
	switch packet[3] {
	case 1:
		if len(packet) < position+6 {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv4 address")
		}
		host = net.IP(packet[position : position+4]).String()
		position += 4
	case 4:
		if len(packet) < position+18 {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv6 address")
		}
		host = net.IP(packet[position : position+16]).String()
		position += 16
	case 3:
		if len(packet) < position+1 {
			return "", nil, errors.New("truncated SOCKS5 UDP domain length")
		}
		length := int(packet[position])
		position++
		if length == 0 || len(packet) < position+length+2 {
			return "", nil, errors.New("truncated SOCKS5 UDP domain")
		}
		host = string(packet[position : position+length])
		position += length
	default:
		return "", nil, fmt.Errorf("unsupported SOCKS5 UDP address type %d", packet[3])
	}
	port := binary.BigEndian.Uint16(packet[position : position+2])
	position += 2
	if port == 0 {
		return "", nil, errors.New("SOCKS5 UDP response has source port zero")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), append([]byte(nil), packet[position:]...), nil
}

func makeDNSQuery(id uint16, name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, errors.New("DNS query name is empty")
	}
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", label)
		}
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 1, 0, 1)
	if len(packet) > 512 {
		return nil, errors.New("DNS query exceeds 512 bytes")
	}
	return packet, nil
}

func validateDNSResponse(packet []byte, expectedID uint16) (uint8, error) {
	if len(packet) < 12 {
		return 0, fmt.Errorf("DNS response is too short: %d", len(packet))
	}
	if binary.BigEndian.Uint16(packet[0:2]) != expectedID {
		return 0, errors.New("DNS transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 || (flags>>11)&0x0f != 0 || flags&0x0200 != 0 {
		return 0, errors.New("DNS response flags are invalid or truncated")
	}
	return uint8(flags & 0x0f), nil
}

func makeNTPQuery(now time.Time) []byte {
	packet := make([]byte, 48)
	packet[0] = 0x23
	const epochOffset = 2208988800
	binary.BigEndian.PutUint32(packet[40:44], uint32(now.Unix()+epochOffset))
	binary.BigEndian.PutUint32(packet[44:48], uint32((uint64(now.Nanosecond())<<32)/1_000_000_000))
	return packet
}

func validateNTPResponse(response, request []byte) error {
	if len(response) < 48 || len(request) < 48 {
		return errors.New("NTP request or response is shorter than 48 bytes")
	}
	leap := response[0] >> 6
	version := (response[0] >> 3) & 7
	mode := response[0] & 7
	if leap == 3 || version < 3 || version > 4 || mode != 4 {
		return fmt.Errorf("invalid NTP header: LI=%d VN=%d Mode=%d", leap, version, mode)
	}
	if response[1] == 0 || response[1] > 15 {
		return fmt.Errorf("invalid NTP stratum %d", response[1])
	}
	if !bytes.Equal(response[24:32], request[40:48]) {
		return errors.New("NTP originate timestamp mismatch")
	}
	if bytes.Equal(response[40:48], make([]byte, 8)) {
		return errors.New("NTP transmit timestamp is zero")
	}
	return nil
}

func makeSTUNRequest() ([]byte, error) {
	packet := make([]byte, 20)
	binary.BigEndian.PutUint16(packet[0:2], 0x0001)
	binary.BigEndian.PutUint32(packet[4:8], 0x2112A442)
	if _, err := rand.Read(packet[8:20]); err != nil {
		return nil, err
	}
	return packet, nil
}

func validateSTUNResponse(response, request []byte) (net.IP, uint16, error) {
	if len(response) < 20 || len(request) != 20 {
		return nil, 0, errors.New("STUN request or response has invalid length")
	}
	if binary.BigEndian.Uint16(response[0:2]) != 0x0101 {
		return nil, 0, errors.New("STUN message is not Binding Success")
	}
	messageLength := int(binary.BigEndian.Uint16(response[2:4]))
	if messageLength%4 != 0 || messageLength > len(response)-20 {
		return nil, 0, errors.New("STUN message length is invalid")
	}
	if binary.BigEndian.Uint32(response[4:8]) != 0x2112A442 {
		return nil, 0, errors.New("STUN magic cookie mismatch")
	}
	if !bytes.Equal(response[8:20], request[8:20]) {
		return nil, 0, errors.New("STUN transaction ID mismatch")
	}
	for position, end := 20, 20+messageLength; position+4 <= end; {
		attributeType := binary.BigEndian.Uint16(response[position : position+2])
		length := int(binary.BigEndian.Uint16(response[position+2 : position+4]))
		position += 4
		if length > end-position {
			return nil, 0, errors.New("STUN attribute exceeds message length")
		}
		value := response[position : position+length]
		if attributeType == 0x0020 {
			return decodeSTUNAddress(value, request[8:20])
		}
		position += (length + 3) &^ 3
	}
	return nil, 0, errors.New("STUN response has no XOR-MAPPED-ADDRESS")
}

func decodeSTUNAddress(value, transactionID []byte) (net.IP, uint16, error) {
	if len(value) < 4 || value[0] != 0 {
		return nil, 0, errors.New("invalid XOR-MAPPED-ADDRESS")
	}
	length := 0
	switch value[1] {
	case 1:
		length = 4
	case 2:
		length = 16
	default:
		return nil, 0, fmt.Errorf("unsupported STUN address family %d", value[1])
	}
	if len(value) != 4+length {
		return nil, 0, errors.New("XOR-MAPPED-ADDRESS length mismatch")
	}
	port := binary.BigEndian.Uint16(value[2:4]) ^ 0x2112
	address := append(net.IP(nil), value[4:]...)
	mask := make([]byte, 16)
	binary.BigEndian.PutUint32(mask[:4], 0x2112A442)
	copy(mask[4:], transactionID)
	for index := range address {
		address[index] ^= mask[index]
	}
	return address, port, nil
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func writeAll(w io.Writer, data []byte) error {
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
