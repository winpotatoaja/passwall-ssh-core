package main

import (
	"fmt"
	"os"

	udp "httpcustom-udp-proto-stage1"
)

func main() {
	username := os.Getenv("HC_UDP_USERNAME")
	password := os.Getenv("HC_UDP_PASSWORD")
	if username == "" || password == "" {
		fmt.Fprintln(os.Stderr, "missing native ClientHello test credentials")
		os.Exit(2)
	}
	sendBPS := uintEnv("HC_UDP_SEND_BPS", 10_000_000)
	recvBPS := uintEnv("HC_UDP_RECV_BPS", 10_000_000)
	wire, err := (udp.ClientHello{
		SendBPS: sendBPS,
		RecvBPS: recvBPS,
		User: []byte(username),
		Auth: []byte(password),
	}).MarshalBinary()
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode native ClientHello reference:", err)
		os.Exit(2)
	}
	if _, err := os.Stdout.Write(wire); err != nil {
		fmt.Fprintln(os.Stderr, "write native ClientHello reference:", err)
		os.Exit(2)
	}
}

func uintEnv(name string, fallback uint64) uint64 {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	var result uint64
	for _, r := range value {
		if r < '0' || r > '9' {
			fmt.Fprintln(os.Stderr, "invalid unsigned integer in", name)
			os.Exit(2)
		}
		result = result*10 + uint64(r-'0')
	}
	return result
}
