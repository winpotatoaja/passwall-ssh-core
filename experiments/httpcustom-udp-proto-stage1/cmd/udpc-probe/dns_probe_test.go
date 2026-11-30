package main

import (
	"encoding/binary"
	"testing"
)

func TestBuildDNSQuery(t *testing.T) {
	packet, err := buildDNSQuery(0x1234, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if len(packet) != len(want) {
		t.Fatalf("query length=%d, want %d", len(packet), len(want))
	}
	for i := range want {
		if packet[i] != want[i] {
			t.Fatalf("query[%d]=0x%02x, want 0x%02x", i, packet[i], want[i])
		}
	}
}

func TestBuildDNSQueryRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"", ".", "example..com", string(make([]byte, 64))} {
		if _, err := buildDNSQuery(1, name); err == nil {
			t.Errorf("buildDNSQuery(%q) succeeded; want error", name)
		}
	}
}

func TestValidateDNSResponse(t *testing.T) {
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], 0xBEEF)
	binary.BigEndian.PutUint16(packet[2:4], 0x8180)
	rcode, err := validateDNSResponse(packet, 0xBEEF)
	if err != nil {
		t.Fatal(err)
	}
	if rcode != 0 {
		t.Fatalf("rcode=%d, want 0", rcode)
	}
}

func TestValidateDNSResponseRejectsInvalidPackets(t *testing.T) {
	valid := make([]byte, 12)
	binary.BigEndian.PutUint16(valid[0:2], 0x1234)
	binary.BigEndian.PutUint16(valid[2:4], 0x8180)

	tests := []struct {
		name string
		data []byte
		id   uint16
	}{
		{name: "short", data: valid[:11], id: 0x1234},
		{name: "wrong ID", data: valid, id: 0x4321},
		{name: "not response", data: func() []byte { p := append([]byte(nil), valid...); p[2] = 0x01; return p }(), id: 0x1234},
		{name: "truncated", data: func() []byte { p := append([]byte(nil), valid...); p[2] |= 0x02; return p }(), id: 0x1234},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateDNSResponse(tc.data, tc.id); err == nil {
				t.Fatal("validateDNSResponse succeeded; want error")
			}
		})
	}
}

func TestBuildDNSQueryWithEDNSPadding(t *testing.T) {
	packet, err := buildDNSQueryWithPadding(0xCAFE, "example.com", 1300)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) <= 1200 {
		t.Fatalf("padded DNS query is only %d bytes; want > 1200", len(packet))
	}
	if got := binary.BigEndian.Uint16(packet[10:12]); got != 1 {
		t.Fatalf("additional record count=%d, want 1", got)
	}
	codeOffset := len(packet) - 1304
	if got := binary.BigEndian.Uint16(packet[codeOffset : codeOffset+2]); got != 12 {
		t.Fatalf("EDNS option code=%d, want padding option 12", got)
	}
	if got := binary.BigEndian.Uint16(packet[codeOffset+2 : codeOffset+4]); got != 1300 {
		t.Fatalf("EDNS padding length=%d, want 1300", got)
	}
}

func TestBuildDNSQueryWithOptionsTXTAndEDNS(t *testing.T) {
	packet, err := buildDNSQueryWithOptions(0xABCD, "google.com.", 16, 4096, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(packet[10:12]); got != 1 {
		t.Fatalf("additional record count=%d, want 1", got)
	}
	qnameLen := 1 + len("google") + 1 + len("com") + 1
	qtypeOffset := 12 + qnameLen
	if got := binary.BigEndian.Uint16(packet[qtypeOffset:qtypeOffset+2]); got != 16 {
		t.Fatalf("QTYPE=%d, want TXT (16)", got)
	}
	optOffset := qtypeOffset + 4
	if got := binary.BigEndian.Uint16(packet[optOffset+3:optOffset+5]); got != 4096 {
		t.Fatalf("EDNS UDP size=%d, want 4096", got)
	}
}

func TestBuildDNSQueryWithOptionsSetsDNSSECOK(t *testing.T) {
	packet, err := buildDNSQueryWithOptions(0xDCBA, "example.org", 48, 4096, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(packet[10:12]); got != 1 {
		t.Fatalf("additional record count=%d, want 1", got)
	}
	optOffset := len(packet) - 11
	if got := binary.BigEndian.Uint32(packet[optOffset+5:optOffset+9]); got != 0x00008000 {
		t.Fatalf("EDNS flags=0x%08x, want DO bit", got)
	}
}

func TestBuildDNSQueryWithEmptyEDNSRecord(t *testing.T) {
	packet, err := buildDNSQueryWithOptions(0x5151, "google.com", 16, 4096, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	// google.com encodes to 12 bytes; the OPT pseudo-record follows
	// the 12-byte DNS header, QNAME, and four-byte question trailer.
	optOffset := 12 + 12 + 4
	if got := binary.BigEndian.Uint16(packet[optOffset+9 : optOffset+11]); got != 0 {
		t.Fatalf("empty OPT RDLENGTH=%d, want 0", got)
	}
	if len(packet) != optOffset+11 {
		t.Fatalf("EDNS query length=%d, want %d", len(packet), optOffset+11)
	}
}
