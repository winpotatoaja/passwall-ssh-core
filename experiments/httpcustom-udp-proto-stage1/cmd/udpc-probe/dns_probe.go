package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// makeDNSProbeQuery creates a small standards-compliant DNS A query.
func makeDNSProbeQuery(name string) (uint16, []byte, error) {
	return makeDNSProbeQueryWithOptions(name, 1, 0, false)
}

// makeDNSProbeQueryWithPadding creates an A query with an EDNS Padding option.
func makeDNSProbeQueryWithPadding(name string, paddingBytes int) (uint16, []byte, error) {
	return makeDNSProbeQueryWithOptionsAndPadding(name, 1, 4096, false, paddingBytes)
}

// makeDNSProbeQueryWithOptions creates a query with a caller-selected RR type
// and optional EDNS buffer size / DNSSEC OK bit.
func makeDNSProbeQueryWithOptions(name string, qtype, ednsUDPSize uint16, dnssecOK bool) (uint16, []byte, error) {
	return makeDNSProbeQueryWithOptionsAndPadding(name, qtype, ednsUDPSize, dnssecOK, 0)
}

func makeDNSProbeQueryWithOptionsAndPadding(name string, qtype, ednsUDPSize uint16, dnssecOK bool, paddingBytes int) (uint16, []byte, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, nil, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	packet, err := buildDNSQueryWithOptions(id, name, qtype, ednsUDPSize, dnssecOK, paddingBytes)
	if err != nil {
		return 0, nil, err
	}
	return id, packet, nil
}

func buildDNSQuery(id uint16, name string) ([]byte, error) {
	return buildDNSQueryWithOptions(id, name, 1, 0, false, 0)
}

func buildDNSQueryWithPadding(id uint16, name string, paddingBytes int) ([]byte, error) {
	ednsSize := uint16(0)
	if paddingBytes > 0 {
		ednsSize = 4096
	}
	return buildDNSQueryWithOptions(id, name, 1, ednsSize, false, paddingBytes)
}

func buildDNSQueryWithOptions(id uint16, name string, qtype, ednsUDPSize uint16, dnssecOK bool, paddingBytes int) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, errors.New("DNS query name is empty")
	}
	if qtype == 0 {
		return nil, errors.New("DNS query type must not be zero")
	}
	if paddingBytes < 0 || paddingBytes > 65535-4 {
		return nil, fmt.Errorf("invalid EDNS padding length: %d", paddingBytes)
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

	hasEDNS := ednsUDPSize > 0 || dnssecOK || paddingBytes > 0
	if hasEDNS && ednsUDPSize == 0 {
		ednsUDPSize = 1232
	}
	additionalLength := 0
	ednsRDataLength := 0
	if hasEDNS {
		if paddingBytes > 0 {
			ednsRDataLength = 4 + paddingBytes
		}
		additionalLength = 11 + ednsRDataLength
	}
	packet := make([]byte, 12+len(qname)+4+additionalLength)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(packet[4:6], 1)      // one question
	if hasEDNS {
		binary.BigEndian.PutUint16(packet[10:12], 1) // one additional EDNS record
	}
	copy(packet[12:], qname)
	pos := 12 + len(qname)
	binary.BigEndian.PutUint16(packet[pos:pos+2], qtype)
	binary.BigEndian.PutUint16(packet[pos+2:pos+4], 1) // QCLASS IN
	pos += 4
	if hasEDNS {
		packet[pos] = 0 // root owner name
		binary.BigEndian.PutUint16(packet[pos+1:pos+3], 41) // OPT pseudo-record
		binary.BigEndian.PutUint16(packet[pos+3:pos+5], ednsUDPSize)
		var ednsFlags uint32
		if dnssecOK {
			ednsFlags = 0x00008000 // DNSSEC OK (DO) bit
		}
		binary.BigEndian.PutUint32(packet[pos+5:pos+9], ednsFlags)
		binary.BigEndian.PutUint16(packet[pos+9:pos+11], uint16(ednsRDataLength))
		if paddingBytes > 0 {
			binary.BigEndian.PutUint16(packet[pos+11:pos+13], 12) // EDNS Padding option
			binary.BigEndian.PutUint16(packet[pos+13:pos+15], uint16(paddingBytes))
			// The zero-filled suffix is the EDNS Padding option data.
		}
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
