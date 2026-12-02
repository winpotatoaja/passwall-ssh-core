package main

import (
    "context"
    "crypto/rand"
    "crypto/sha256"
    "encoding/binary"
    "encoding/hex"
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
    return paddedDNSQueryWithID(name, binary.BigEndian.Uint16(idBytes[:]), paddingBytes)
}

func paddedDNSQueryWithID(name string, id uint16, paddingBytes int) (uint16, []byte, error) {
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

func makeDNSQuery(id uint16, name string, qtype uint16, ednsSize uint16) []byte {
    labels := strings.Split(strings.TrimSuffix(name, "."), ".")
    qname := make([]byte, 0, len(name)+2)
    for _, label := range labels {
        qname = append(qname, byte(len(label)))
        qname = append(qname, label...)
    }
    qname = append(qname, 0)

    query := make([]byte, 12+len(qname)+4)
    binary.BigEndian.PutUint16(query[0:2], id)
    binary.BigEndian.PutUint16(query[2:4], 0x0100)
    binary.BigEndian.PutUint16(query[4:6], 1)
    copy(query[12:], qname)
    pos := 12 + len(qname)
    binary.BigEndian.PutUint16(query[pos:pos+2], qtype)
    binary.BigEndian.PutUint16(query[pos+2:pos+4], 1)
    pos += 4
    if ednsSize != 0 {
        opt := make([]byte, 11)
        binary.BigEndian.PutUint16(opt[1:3], 41)
        binary.BigEndian.PutUint16(opt[3:5], ednsSize)
        binary.BigEndian.PutUint16(query[10:12], 1)
        query = append(query, opt...)
    }
    return query
}

func validateDNS(packet []byte, id uint16) error {
    if len(packet) < 12 || binary.BigEndian.Uint16(packet[:2]) != id {
        return errors.New("DNS transaction ID mismatch or short response")
    }
    flags := binary.BigEndian.Uint16(packet[2:4])
    if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 {
        return errors.New("invalid, non-query, or truncated DNS response")
    }
    return nil
}

func runDNSAProbe(parent context.Context, client *udpcustom.Client,
    target, label string, id uint16, ednsSize uint16) {
    query := makeDNSQuery(id, "google.com", 1, ednsSize)
    digest := sha256.Sum256(query)
    frames, reportedLimit, err := client.SendUDPWithStats(target, query)
    if err != nil {
        fmt.Fprintf(os.Stderr, "WARN: Go %s DNS A send failed: %v\n", label, err)
        return
    }
    fmt.Printf("INFO: Go %s DNS A query id=0x%04x bytes=%d fragments=%d reported_limit=%d sha256=%x\n",
        label, id, len(query), frames, reportedLimit, digest)

    receiveCtx, cancel := context.WithTimeout(parent, 8*time.Second)
    response, err := client.ReceiveUDP(receiveCtx)
    cancel()
    if err != nil {
        fmt.Fprintf(os.Stderr, "WARN: Go %s DNS A received no response: %v\n", label, err)
        return
    }
    if err := validateDNS(response.Data, id); err != nil || response.Port != 53 {
        fmt.Fprintf(os.Stderr, "WARN: Go %s DNS A response invalid (bytes=%d port=%d): %v\n",
            label, len(response.Data), response.Port, err)
        return
    }
    rcode := binary.BigEndian.Uint16(response.Data[2:4]) & 0x000f
    fmt.Printf("PASS: Go %s DNS A response; query_bytes=%d response_bytes=%d rcode=%d target=%s:%d\n",
        label, len(query), len(response.Data), rcode, response.Host, response.Port)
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
    ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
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

    target := env("HC_UDP_PROBE_TARGET", "8.8.8.8:53")
    var smallIDBytes [2]byte
    if _, err := rand.Read(smallIDBytes[:]); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: random DNS ID:", err)
        os.Exit(1)
    }
    smallID := binary.BigEndian.Uint16(smallIDBytes[:])
    smallQuery := makeDNSQuery(smallID, "example.com", 1, 0)
    if err := client.SendUDP(target, smallQuery); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: small DNS send:", err)
        os.Exit(1)
    }
    smallReceiveCtx, smallReceiveCancel := context.WithTimeout(ctx, 8*time.Second)
    smallResponse, err := client.ReceiveUDP(smallReceiveCtx)
    smallReceiveCancel()
    if err != nil || validateDNS(smallResponse.Data, smallID) != nil {
        fmt.Fprintln(os.Stderr, "FAIL: small DNS receive or validation:", err)
        os.Exit(1)
    }
    fmt.Printf("PASS: Go small DNS warm-up; response_bytes=%d\n", len(smallResponse.Data))

    txtID := uint16(0x4d5a) /* deterministic ID for C/Go live-query comparison */
    txtQuery := makeDNSQuery(txtID, "google.com", 16, 4096)
    txtHash := sha256.Sum256(txtQuery)
    fmt.Printf("INFO: Go TXT query id=0x%04x bytes=%d sha256=%s\\n",
        txtID, len(txtQuery), hex.EncodeToString(txtHash[:]))
    if err := client.SendUDP(target, txtQuery); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: large TXT query send:", err)
        os.Exit(1)
    }
    txtReceiveCtx, txtReceiveCancel := context.WithTimeout(ctx, 8*time.Second)
    txtResponse, err := client.ReceiveUDP(txtReceiveCtx)
    txtReceiveCancel()
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: large TXT response receive/reassembly:", err)
        os.Exit(1)
    }
    if err := validateDNS(txtResponse.Data, txtID); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: large TXT DNS response validation:", err)
        os.Exit(1)
    }
    if len(txtResponse.Data) <= 1176 {
        fmt.Fprintf(os.Stderr, "FAIL: TXT answer too small to force Hysteria reassembly: %d bytes\n", len(txtResponse.Data))
        os.Exit(1)
    }
    fmt.Printf("PASS: Go inbound fragmented UDP response; target=%s query_bytes=%d response_bytes=%d\n",
        net.JoinHostPort(txtResponse.Host, strconv.Itoa(int(txtResponse.Port))),
        len(txtQuery), len(txtResponse.Data))

    // Compare the same google.com A question: no EDNS, EDNS without options,
    // then a large EDNS Padding query.
    runDNSAProbe(ctx, client, target, "plain/no-EDNS", 0x4d5c, 0)
    runDNSAProbe(ctx, client, target, "EDNS/no-padding", 0x4d5d, 4096)

    paddedID, paddedQuery, err := paddedDNSQueryWithID("google.com", 0x4d5b, 1300)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: build padded outbound DNS query:", err)
        os.Exit(1)
    }
    paddedHash := sha256.Sum256(paddedQuery)
    frames, reportedLimit, err := client.SendUDPWithStats(target, paddedQuery)
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go padded outbound DNS send:", err)
        os.Exit(1)
    }
    fmt.Printf("INFO: padded DNS query id=0x%04x bytes=%d fragments=%d " +
        "reported_limit=%d sha256=%s\n",
        paddedID, len(paddedQuery), frames, reportedLimit, hex.EncodeToString(paddedHash[:]))
    if len(paddedQuery) <= 1200 || frames < 2 {
        fmt.Fprintf(os.Stderr, "FAIL: padded DNS query did not force outbound fragmentation: bytes=%d fragments=%d\n",
            len(paddedQuery), frames)
        os.Exit(1)
    }
    paddedReceiveCtx, paddedReceiveCancel := context.WithTimeout(ctx, 8*time.Second)
    paddedResponse, err := client.ReceiveUDP(paddedReceiveCtx)
    paddedReceiveCancel()
    if err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go padded DNS response:", err)
        os.Exit(1)
    }
    if err := validateDNS(paddedResponse.Data, paddedID); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL: Go padded DNS response validation:", err)
        os.Exit(1)
    }
    fmt.Printf("PASS: Go outbound fragmented UDP request; target=%s query_bytes=%d " +
        "fragments=%d response_bytes=%d\n",
        net.JoinHostPort(paddedResponse.Host, strconv.Itoa(int(paddedResponse.Port))),
        len(paddedQuery), frames, len(paddedResponse.Data))
}
