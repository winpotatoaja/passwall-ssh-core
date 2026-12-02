package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	udp "httpcustom-udp-proto-stage1"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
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
	sendBPS, err := readUIntEnv("HC_UDP_SEND_BPS", 10_000_000)
	if err != nil {
		return err
	}
	recvBPS, err := readUIntEnv("HC_UDP_RECV_BPS", 10_000_000)
	if err != nil {
		return err
	}
	listenAddress := strings.TrimSpace(os.Getenv("HC_UDP_SOCKS5_LISTEN"))
	if listenAddress == "" {
		listenAddress = "127.0.0.1:1080"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
		return fmt.Errorf("connect to HTTP Custom UDP Custom server: %w", err)
	}
	defer client.Close()

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		return fmt.Errorf("listen for SOCKS5 on %s: %w", listenAddress, err)
	}
	defer listener.Close()

	host, _, _ := net.SplitHostPort(listener.Addr().String())
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		fmt.Fprintln(os.Stderr, "WARNING: SOCKS5 has no local authentication; an exposed listener can be used by other devices.")
	}
	fmt.Printf("SOCKS5 listening on %s (no local authentication; loopback is recommended)\n", listener.Addr())

	proxy := &udp.SOCKS5Server{
		Upstream: client,
		OnTCPDialError: func(address string, dialErr error) {
			associationState := "active"
			var associationErr string
			select {
			case <-client.Done():
				associationState = "closed"
				if err := client.Err(); err != nil {
					associationErr = err.Error()
				}
			default:
			}
			fmt.Fprintf(os.Stderr,
				"TCP upstream dial failed: target=%s error=%q udp_association=%s",
				address, dialErr, associationState)
			if associationErr != "" {
				fmt.Fprintf(os.Stderr, " udp_association_error=%q", associationErr)
			}
			fmt.Fprintln(os.Stderr)
		},
	}
	return proxy.Serve(ctx, listener)
}

func readUIntEnv(name string, fallback uint64) (uint64, error) {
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
