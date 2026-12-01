package main

import (
    "encoding/binary"
    "fmt"
    "os"

    udpcustom "httpcustom-udp-proto-stage1"
)

const querySize = 1177
const fragmentBudget = 1133

func buildProbeQuery() []byte {
    headerAndQuestion := []byte{
        0x6c, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    }
    query := make([]byte, querySize)
    copy(query, headerAndQuestion)
    paddingLen := querySize - 44
    query[29] = 0
    binary.BigEndian.PutUint16(query[30:32], 41)
    binary.BigEndian.PutUint16(query[32:34], 4096)
    binary.BigEndian.PutUint32(query[34:38], 0)
    binary.BigEndian.PutUint16(query[38:40], uint16(4+paddingLen))
    binary.BigEndian.PutUint16(query[40:42], 12)
    binary.BigEndian.PutUint16(query[42:44], uint16(paddingLen))
    return query
}

func writeFrame(frame []byte) error {
    if len(frame) > 65535 {
        return fmt.Errorf("fragment too large: %d", len(frame))
    }
    var prefix [2]byte
    binary.BigEndian.PutUint16(prefix[:], uint16(len(frame)))
    if _, err := os.Stdout.Write(prefix[:]); err != nil {
        return err
    }
    _, err := os.Stdout.Write(frame)
    return err
}

func main() {
    message := udpcustom.UDPDatagram{
        SessionID: 0,
        Host: "1.1.1.1",
        Port: 53,
        MessageID: 0x6c22,
        Fragment: 0,
        Fragments: 1,
        Data: buildProbeQuery(),
    }
    fragments, err := udpcustom.FragmentUDPDatagram(message, fragmentBudget)
    if err != nil {
        fmt.Fprintln(os.Stderr, "fragment Go UDP probe:", err)
        os.Exit(1)
    }
    if len(fragments) != 2 {
        fmt.Fprintf(os.Stderr, "Go UDP probe produced %d fragments, expected 2\n", len(fragments))
        os.Exit(1)
    }
    for i, fragment := range fragments {
        wire, err := fragment.MarshalBinary()
        if err != nil {
            fmt.Fprintf(os.Stderr, "encode Go UDP fragment %d: %v\n", i, err)
            os.Exit(1)
        }
        if err := writeFrame(wire); err != nil {
            fmt.Fprintf(os.Stderr, "write Go UDP fragment %d: %v\n", i, err)
            os.Exit(1)
        }
    }
}
