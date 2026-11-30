package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	udp "httpcustom-udp-proto-stage1"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func run() error {
	server := strings.TrimSpace(os.Getenv("HC_UDP_SERVER"))
	username := os.Getenv("HC_UDP_USERNAME")
	password := os.Getenv("HC_UDP_PASSWORD")
	if server == "" || username == "" || password == "" {
		return errors.New("set HC_UDP_SERVER, HC_UDP_USERNAME, and HC_UDP_PASSWORD; credentials are never printed")
	}

	ports := strings.TrimSpace(os.Getenv("HC_UDP_PORTS"))
	if ports == "" {
		ports = "1-65535"
	}
	sendBPS, err := uintEnv("HC_UDP_SEND_BPS", 10_000_000)
	if err != nil {
		return err
	}
	recvBPS, err := uintEnv("HC_UDP_RECV_BPS", 10_000_000)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fmt.Printf("Connecting QUIC to %s (UDP ports %s)...\n", server, ports)
	client, err := udp.DialClient(ctx, udp.ClientConfig{
		ServerHost:    server,
		PortSpec:      ports,
		ServerName:    strings.TrimSpace(os.Getenv("HC_UDP_SNI")),
		Username:      username,
		Password:      password,
		AuthFormat:    strings.TrimSpace(os.Getenv("HC_UDP_AUTH_FORMAT")),
		SendBPS:       sendBPS,
		RecvBPS:       recvBPS,
		AllowInsecure: strings.EqualFold(os.Getenv("HC_UDP_ALLOW_INSECURE"), "true"),
	})
	if err != nil {
		return err
	}
	defer client.Close()

	fmt.Println("PASS: QUIC handshake, account authentication, and UDP association")
	fmt.Printf("UDP SessionID: %d\n", client.SessionID())

	// This is a diagnostic payload destination only. It is not an HTTP Custom
	// profile DNS setting; override it when the test environment blocks public DNS.
	target := strings.TrimSpace(os.Getenv("HC_UDP_PROBE_TARGET"))
	if target == "" {
		target = "1.1.1.1:53"
	}
	queryID, query, err := makeDNSProbeQuery("example.com")
	if err != nil {
		return fmt.Errorf("build diagnostic DNS query: %w", err)
	}
	fmt.Printf("Sending UDP DATAGRAM round-trip probe to %s (DNS example.com)...\n", target)
	if err := client.SendUDP(target, query); err != nil {
		return fmt.Errorf("send UDP DATAGRAM probe: %w", err)
	}
	receiveCtx, receiveCancel := context.WithTimeout(ctx, 8*time.Second)
	defer receiveCancel()
	response, err := client.ReceiveUDP(receiveCtx)
	if err != nil {
		return fmt.Errorf("receive UDP DATAGRAM probe response from %s: %w", target, err)
	}
	rcode, err := validateDNSResponse(response.Data, queryID)
	if err != nil {
		return fmt.Errorf("validate UDP DATAGRAM DNS response: %w", err)
	}
	fmt.Printf("PASS: UDP DATAGRAM round-trip; reply_from=%s bytes=%d dns_rcode=%d\n",
		net.JoinHostPort(response.Host, strconv.Itoa(int(response.Port))), len(response.Data), rcode)

	// google.com publishes a large TXT RRset. EDNS size 4096 allows the
	// resolver to return the answer over UDP when it fits; its UDP Custom
	// envelope exceeds one QUIC DATAGRAM frame and must be reassembled here.
	txtID, txtQuery, err := makeDNSProbeQueryWithOptions("google.com", 16, 4096, false)
	if err != nil {
		return fmt.Errorf("build large TXT response query: %w", err)
	}
	fmt.Printf("Requesting google.com TXT from %s to exercise server-to-client fragmentation...\n", target)
	if err := client.SendUDP(target, txtQuery); err != nil {
		return fmt.Errorf("send large TXT response query: %w", err)
	}
	txtReceiveCtx, txtReceiveCancel := context.WithTimeout(ctx, 8*time.Second)
	defer txtReceiveCancel()
	txtResponse, err := client.ReceiveUDP(txtReceiveCtx)
	if err != nil {
		return fmt.Errorf("receive large TXT response from %s: %w", target, err)
	}
	txtRCode, err := validateDNSResponse(txtResponse.Data, txtID)
	if err != nil {
		return fmt.Errorf("validate large TXT response: %w", err)
	}
	// The UDP envelope header for 1.1.1.1 is 21 bytes; >1176 DNS bytes
	// therefore exceeds the negotiated 1197-byte single-DATAGRAM data limit.
	if len(txtResponse.Data) <= 1176 {
		return fmt.Errorf("large TXT DNS answer was only %d bytes; the test did not force server-side fragmentation", len(txtResponse.Data))
	}
	fmt.Printf("PASS: fragmented UDP response reassembled by client; reply_from=%s bytes=%d dns_rcode=%d\n",
		net.JoinHostPort(txtResponse.Host, strconv.Itoa(int(txtResponse.Port))), len(txtResponse.Data), txtRCode)

	observedPorts := client.RecentOutboundPorts()
	fmt.Printf("Recent physical UDP hop ports (%d): %v\n", len(observedPorts), observedPorts)
	configuredPorts, err := udp.ParsePortSpec(ports)
	if err != nil {
		return fmt.Errorf("parse configured UDP hop ports for verification: %w", err)
	}
	if err := verifyHopSequence(observedPorts, configuredPorts); err != nil {
		return fmt.Errorf("verify native sequential UDP port hopping: %w", err)
	}
	fmt.Println("PASS: outbound physical UDP ports follow the configured sequential hop order")
	if err := runSOCKS5TCPProbe(ctx, client); err != nil {
		return fmt.Errorf("SOCKS5 TCP CONNECT probe: %w", err)
	}
	fmt.Println("PASS: SOCKS5 greeting, TCP CONNECT, and HTTP HEAD relay")
	return nil
}

func verifyHopSequence(observed, configured []int) error {
	if len(configured) == 0 {
		return fmt.Errorf("configured UDP port list is empty")
	}
	if len(observed) < 2 {
		return fmt.Errorf("only %d outbound port samples are available", len(observed))
	}
	indexByPort := make(map[int]int, len(configured))
	for i, port := range configured {
		indexByPort[port] = i
	}
	for i := 1; i < len(observed); i++ {
		index, ok := indexByPort[observed[i-1]]
		if !ok {
			return fmt.Errorf("observed port %d is outside configured list", observed[i-1])
		}
		expected := configured[(index+1)%len(configured)]
		if observed[i] != expected {
			return fmt.Errorf("hop %d -> %d is not sequential; expected %d", observed[i-1], observed[i], expected)
		}
	}
	return nil
}

func uintEnv(name string, fallback uint64) (uint64, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an unsigned integer: %w", name, err)
	}
	return n, nil
}
