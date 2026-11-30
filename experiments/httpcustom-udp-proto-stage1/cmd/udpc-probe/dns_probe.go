package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// makeDNSProbeQuery creates a small standards-compliant DNS A query. The
// destination is supplied separately and is only used for transport diagnostics.
func makeDNSProbeQuery(name string) (uint16, []byte, error) {
	return makeDNSProbeQueryWithPadding(name, 0)
}

func makeDNSProbeQueryWithPadding(name string, paddingBytes int) (uint16, []byte, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, nil, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	packet, err := buildDNSQueryWithPadding(id, name, paddingBytes)
	if err != nil {
		return 0, nil, err
	}
	return id, packet, nil
}

func buildDNSQuery(id uint16, name string) ([]byte, error) {
	return buildDNSQueryWithPadding(id, name, 0)
}

func buildDNSQueryWithPadding(id uint16, name string, paddingBytes int) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, errors.New("DNS query name is empty")
	}

	var qname []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return nil, errors.New("DNS query name contains an empty label")
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("DNS label is too long: %d bytes", len(label))
		}
		qname = append(qname, byte(len(label)))
		qname = append(qname, label...)
	}
	qname = append(qname, 0)
	if len(qname) > 255 {
		return nil, fmt.Errorf("encoded DNS name is too long: %d bytes", len(qname))
	}

	if paddingBytes < 0 || paddingBytes > 65535-4 {
		return nil, fmt.Errorf("invalid EDNS padding length: %d", paddingBytes)
	}
	additionalLength := 0
	if paddingBytes > 0 {
		additionalLength = 15 + paddingBytes
	}
	packet := make([]byte, 12+len(qname)+4+additionalLength)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(packet[4:6], 1)      // one question
	if paddingBytes > 0 {
		binary.BigEndian.PutUint16(packet[10:12], 1) // one additional EDNS record
	}
	copy(packet[12:], qname)
	pos := 12 + len(qname)
	binary.BigEndian.PutUint16(packet[pos:pos+2], 1) // QTYPE A
	binary.BigEndian.PutUint16(packet[pos+2:pos+4], 1) // QCLASS IN
	pos += 4
	if paddingBytes > 0 {
		packet[pos] = 0 // root owner name
		binary.BigEndian.PutUint16(packet[pos+1:pos+3], 41) // OPT pseudo-record
		binary.BigEndian.PutUint16(packet[pos+3:pos+5], 4096) // advertised UDP payload size
		binary.BigEndian.PutUint32(packet[pos+5:pos+9], 0) // extended RCODE / version / flags
		binary.BigEndian.PutUint16(packet[pos+9:pos+11], uint16(4+paddingBytes))
		binary.BigEndian.PutUint16(packet[pos+11:pos+13], 12) // EDNS Padding option
		binary.BigEndian.PutUint16(packet[pos+13:pos+15], uint16(paddingBytes))
		// The zero-filled suffix is the EDNS Padding option data.
	}
	return packet, nil
}

// validateDNSResponse checks that a returned UDP payload is a DNS response for
// the outstanding transaction. It returns the DNS RCODE; non-zero RCODEs are
// still valid evidence of a completed UDP round trip.
func validateDNSResponse(packet []byte, expectedID uint16) (uint8, error) {
	if len(packet) < 12 {
		return 0, fmt.Errorf("DNS response is shorter than its header: %d", len(packet))
	}
	id := binary.BigEndian.Uint16(packet[0:2])
	if id != expectedID {
		return 0, fmt.Errorf("DNS transaction ID mismatch: got 0x%04x, want 0x%04x", id, expectedID)
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 {
		return 0, errors.New("DNS packet is not marked as a response")
	}
	if (flags>>11)&0x0f != 0 {
		return 0, errors.New("DNS response opcode is not QUERY")
	}
	if flags&0x0200 != 0 {
		return 0, errors.New("DNS response is truncated")
	}
	return uint8(flags & 0x000f), nil
}
