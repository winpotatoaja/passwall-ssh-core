package main

import (
	"context"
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
