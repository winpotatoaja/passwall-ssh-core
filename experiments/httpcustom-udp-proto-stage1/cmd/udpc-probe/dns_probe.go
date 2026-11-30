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
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, nil, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	packet, err := buildDNSQuery(id, name)
	if err != nil {
		return 0, nil, err
	}
	return id, packet, nil
}

func buildDNSQuery(id uint16, name string) ([]byte, error) {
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

	packet := make([]byte, 12+len(qname)+4)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(packet[4:6], 1)      // one question
	copy(packet[12:], qname)
	pos := 12 + len(qname)
	binary.BigEndian.PutUint16(packet[pos:pos+2], 1) // QTYPE A
	binary.BigEndian.PutUint16(packet[pos+2:pos+4], 1) // QCLASS IN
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
