package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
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
	target := strings.TrimSpace(os.Getenv("HC_UDP_DNS_TARGET"))
	if target == "" {
		target = "1.1.1.1:53"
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

	queryID, err := randomID()
	if err != nil {
		return err
	}
	query, err := makeDNSQuery("example.com", queryID)
	if err != nil {
		return err
	}
	if err := client.SendUDP(target, query); err != nil {
		return fmt.Errorf("UDP DNS query send failed after successful authentication: %w", err)
	}

	recvCtx, recvCancel := context.WithTimeout(ctx, 7*time.Second)
	defer recvCancel()
	response, err := client.ReceiveUDP(recvCtx)
	if err != nil {
		return fmt.Errorf("authentication succeeded, but UDP DNS response was not received: %w", err)
	}
	if err := validateDNSResponse(response.Data, queryID); err != nil {
		return fmt.Errorf("authentication succeeded, but DNS response validation failed: %w", err)
	}
	fmt.Printf("PASS: UDP relay DNS query via %s (%d-byte response)\n", target, len(response.Data))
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

func randomID() (uint16, error) {
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint16(b[:])
		if id != 0 {
			return id, nil
		}
	}
}

func makeDNSQuery(host string, id uint16) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("DNS query hostname is empty")
	}
	packet := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(packet[4:6], 1)      // one question
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", label)
		}
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 1, 0, 1) // root, A, IN
	return packet, nil
}

func validateDNSResponse(packet []byte, id uint16) error {
	if len(packet) < 12 {
		return fmt.Errorf("DNS response is too short: %d bytes", len(packet))
	}
	if binary.BigEndian.Uint16(packet[0:2]) != id {
		return errors.New("DNS transaction ID does not match")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 {
		return errors.New("DNS packet is not a response")
	}
	if code := flags & 0x000f; code != 0 {
		return fmt.Errorf("DNS server returned RCODE %d", code)
	}
	if binary.BigEndian.Uint16(packet[6:8]) == 0 {
		return errors.New("DNS response contains no answers")
	}
	return nil
}
