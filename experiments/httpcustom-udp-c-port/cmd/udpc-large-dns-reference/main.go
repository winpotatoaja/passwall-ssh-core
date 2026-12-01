package main

import (
    "context"
    "crypto/rand"
    "encoding/binary"
    "errors"
    "fmt"
    "net"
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

func paddedDNSQuery(name string, paddingBytes int) (uint16, []byte, error) {
    var idBytes [2]byte
    if _, err := rand.Read(idBytes[:]); err != nil {
        return 0, nil, err
    }
    id := binary.BigEndian.Uint16(idBytes[:])
    labels := strings.Split(strings.TrimSuffix(name, "."), ".")
    qname := make([]byte, 0, len(name)+2)
    for _, label := range labels {
        if label == "" || len(label) > 63 {
            return 0, nil, errors.New("invalid DNS label")
        }
        qname = append(qname, byte(len(label)))
        qname = append(qname, label...)
    }
    qname = append(qname, 0)
    query := make([]byte, 12+len(qname)+4+11+4+paddingBytes)
    binary.BigEndian.PutUint16(query[0:2], id)
    binary.BigEndian.PutUint16(query[2:4], 0x0100)
    binary.BigEndian.PutUint16(query[4:6], 1)
    binary.BigEndian.PutUint16(query[10:12], 1)
    copy(query[12:], qname)
    pos := 12 + len(qname)
    binary.BigEndian.PutUint16(query[pos:pos+2], 1)
    binary.BigEndian.PutUint16(query[pos+2:pos+4], 1)
    pos += 4
    query[pos] = 0
    binary.BigEndian.PutUint16(query[pos+1:pos+3], 41)
    binary.BigEndian.PutUint16(query[pos+3:pos+5], 4096)
    binary.BigEndian.PutUint32(query[pos+5:pos+9], 0)
    binary.BigEndian.PutUint16(query[pos+9:pos+11], uint16(4+paddingBytes))
    binary.BigEndian.PutUint16(query[pos+11:pos+13], 12)
    binary.BigEndian.PutUint16(query[pos+13:pos+15], uint16(paddingBytes))
    return id, query, nil
}

func main() {
    server := env("HC_UDP_SERVER", "")
    username := os.Getenv("HC_UDP_USERNAME")
    password := os.Getenv("HC_UDP_PASSWORD")
    if server == "" || username == "" || password == "" {
        fmt.Fprintln(os.Stderr, "FAIL: live Go probe credentials/configuration are missing")
        os.Exit(2)
    }
    sendBPS, _ := strconv.ParseUint(env("HC_UDP_SEND_BPS", "10000000"), 10, 64)
    recvBPS, _ := strconv.ParseUint(env("HC_UDP_RECV_BPS", "10000000"), 10, 64)
    ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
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
        fmt.Fprintln(os.Stderr, "FAIL: Go Hysteria dial:", err)
        os.Exit(1)
    }
    defer client.Close()

    id, query, err := paddedDNSQuery("example.com", 468)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: build Go DNS query:", err)
        os.Exit(1)
    }
    target := env("HC_UDP_PROBE_TARGET", "8.8.8.8:53")
    if err := client.SendUDP(target, query); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go UDP send:", err)
        os.Exit(1)
    }
    response, err := client.ReceiveUDP(ctx)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go UDP receive:", err)
        os.Exit(1)
    }
    if len(response.Data) < 12 ||
        binary.BigEndian.Uint16(response.Data[:2]) != id ||
        binary.BigEndian.Uint16(response.Data[2:4])&0x8000 == 0 ||
        binary.BigEndian.Uint16(response.Data[2:4])&0x000f != 0 {
        fmt.Fprintln(os.Stderr, "FAIL: Go DNS response validation")
        os.Exit(1)
    }
    fmt.Printf("PASS: Go live 512-byte DNS payload (533-byte Hysteria DATAGRAM); target=%s query_bytes=%d reply_bytes=%d\n",
        net.JoinHostPort(response.Host, strconv.Itoa(int(response.Port))),
        len(query), len(response.Data))
}
