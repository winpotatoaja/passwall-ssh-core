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

	largeID, largeQuery, err := makeDNSProbeQueryWithPadding("example.com", 1133)
	if err != nil {
		return fmt.Errorf("build padded DNS query: %w", err)
	}
	fmt.Printf("Sending oversized UDP payload probe to %s (DNS example.com with 1133-byte EDNS padding, total %d bytes)...\n", target, len(largeQuery))
	queuedFragments, datagramLimit, err := client.SendUDPWithStats(target, largeQuery)
	if err != nil {
		return fmt.Errorf("send fragmented UDP DATAGRAM probe: %w", err)
	}
	fmt.Printf("Queued QUIC DATAGRAM frames: %d (reported max frame payload: %d bytes; fragment budget after %d-byte packet reserve: %d bytes)\n",
		queuedFragments, datagramLimit, udp.QUICDatagramPacketOverheadReserve, datagramLimit-udp.QUICDatagramPacketOverheadReserve)
	largeReceiveCtx, largeReceiveCancel := context.WithTimeout(ctx, 8*time.Second)
	defer largeReceiveCancel()
	largeResponse, err := client.ReceiveUDP(largeReceiveCtx)
	if err != nil {
		return fmt.Errorf("receive fragmented UDP DATAGRAM response from %s: %w", target, err)
	}
	largeRCode, err := validateDNSResponse(largeResponse.Data, largeID)
	if err != nil {
		return fmt.Errorf("validate padded DNS response: %w", err)
	}
	fmt.Printf("PASS: fragmented UDP request reassembled by server; reply_from=%s bytes=%d dns_rcode=%d\n",
		net.JoinHostPort(largeResponse.Host, strconv.Itoa(int(largeResponse.Port))), len(largeResponse.Data), largeRCode)

	// google.com publishes a large TXT RRset. The EDNS buffer allows the
	// resolver to return it over UDP; the response should require fragmentation
	// in the reverse QUIC DATAGRAM direction.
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
	if len(txtResponse.Data) <= 1100 {
		return fmt.Errorf("large TXT DNS answer was only %d bytes; the test did not exercise response fragmentation", len(txtResponse.Data))
	}
	fmt.Printf("PASS: fragmented UDP response reassembled by client; reply_from=%s bytes=%d dns_rcode=%d\n",
		net.JoinHostPort(txtResponse.Host, strconv.Itoa(int(txtResponse.Port))), len(txtResponse.Data), txtRCode)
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
