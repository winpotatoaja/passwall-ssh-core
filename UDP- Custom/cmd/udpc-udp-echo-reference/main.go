package main

import (
    "bytes"
    "context"
    "crypto/sha256"
    "fmt"
    "os"
    "strconv"
    "strings"
    "time"

    udpcustom "httpcustom-udp-proto-stage1"
)

func env(name, fallback string) string {
    if value := strings.TrimSpace(os.Getenv(name)); value != "" {
        return value
    }
    return fallback
}

func makeEchoPayload(length int) []byte {
    payload := make([]byte, length)
    for i := range payload {
        payload[i] = byte('a' + (i*7)%26)
    }
    copy(payload, []byte("HC-UDP-ECHO:"))
    return payload
}

func validEchoResponse(packet, expected []byte) bool {
    if !bytes.HasPrefix(packet, []byte("Time: ")) {
        return false
    }
    marker := []byte(" Message: ")
    index := bytes.Index(packet, marker)
    if index < 0 {
        return false
    }
    offset := index + len(marker)
    return len(packet)-offset == len(expected) &&
        bytes.Equal(packet[offset:], expected)
}

func main() {
    server := env("HC_UDP_SERVER", "")
    username := os.Getenv("HC_UDP_USERNAME")
    password := os.Getenv("HC_UDP_PASSWORD")
    if server == "" || username == "" || password == "" {
        fmt.Fprintln(os.Stderr, "FAIL: live Go UDP echo probe credentials/configuration are missing")
        os.Exit(2)
    }
    sendBPS, err := strconv.ParseUint(env("HC_UDP_SEND_BPS", "10000000"), 10, 64)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: invalid HC_UDP_SEND_BPS:", err)
        os.Exit(2)
    }
    recvBPS, err := strconv.ParseUint(env("HC_UDP_RECV_BPS", "10000000"), 10, 64)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: invalid HC_UDP_RECV_BPS:", err)
        os.Exit(2)
    }

    ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
    defer cancel()
    client, err := udpcustom.DialClient(ctx, udpcustom.ClientConfig{
        ServerHost: server,
        PortSpec: env("HC_UDP_PORTS", "1-65535"),
        ServerName: env("HC_UDP_SNI", ""),
        Username: username,
        Password: password,
        SendBPS: sendBPS,
        RecvBPS: recvBPS,
        AllowInsecure: strings.EqualFold(os.Getenv("HC_UDP_ALLOW_INSECURE"), "true"),
    })
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go Hysteria UDP echo dial:", err)
        os.Exit(1)
    }
    defer client.Close()

    target := env("HC_UDP_ECHO_TARGET", "udp-echo.nordicsemi.academy:2444")
    for _, size := range []int{64, 900} {
        payload := makeEchoPayload(size)
        frames, _, err := client.SendUDPWithStats(target, payload)
        if err != nil {
            fmt.Fprintf(os.Stderr, "FAIL: Go send %d-byte UDP echo probe: %v\n", size, err)
            os.Exit(1)
        }
        if frames != 1 {
            fmt.Fprintf(os.Stderr, "FAIL: Go %d-byte payload unexpectedly used %d fragments\n", size, frames)
            os.Exit(1)
        }

        receiveCtx, receiveCancel := context.WithTimeout(ctx, 8*time.Second)
        response, err := client.ReceiveUDP(receiveCtx)
        receiveCancel()
        if err != nil {
            fmt.Fprintf(os.Stderr, "FAIL: Go receive %d-byte UDP echo response: %v\n", size, err)
            os.Exit(1)
        }
        if response.Port != 2444 || !validEchoResponse(response.Data, payload) {
            fmt.Fprintf(os.Stderr, "FAIL: Go %d-byte echo response validation failed (reply_bytes=%d reply_port=%d)\n",
                size, len(response.Data), response.Port)
            os.Exit(1)
        }
        digest := sha256.Sum256(payload)
        fmt.Printf("PASS: Go UDP echo; payload_bytes=%d fragments=%d response_bytes=%d sha256=%x endpoint=%s:%d\n",
            size, frames, len(response.Data), digest, response.Host, response.Port)
    }
}
