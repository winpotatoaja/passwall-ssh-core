package udpcustom

import (
	"encoding/binary"
	"testing"
)

func TestInspectQUICLongHeader(t *testing.T) {
	packet := make([]byte, 6+4+1+3+8)
	packet[0] = 0xc0 // long header, fixed bit set
	binary.BigEndian.PutUint32(packet[1:5], 1)
	packet[5] = 4
	copy(packet[6:10], []byte{1, 2, 3, 4})
	packet[10] = 3
	copy(packet[11:14], []byte{5, 6, 7})

	got := inspectQUICHeader(packet)
	if !got.StructurallyValid || !got.FixedBit || got.Form != "long" {
		t.Fatalf("unexpected header diagnostic: %+v", got)
	}
	if got.Version != 1 || got.DCIDLen != 4 || got.SCIDLen != 3 {
		t.Fatalf("unexpected QUIC header fields: %+v", got)
	}
}

func TestInspectQUICShortHeader(t *testing.T) {
	got := inspectQUICHeader([]byte{0x40, 1, 2, 3})
	if !got.StructurallyValid || !got.FixedBit || got.Form != "short" {
		t.Fatalf("unexpected short header diagnostic: %+v", got)
	}
}

func TestInspectQUICHeaderRejectsMalformedAndNonQUICPrefixes(t *testing.T) {
	cases := []struct {
		name   string
		packet []byte
		reason string
	}{
		{name: "empty", packet: nil, reason: "empty-packet"},
		{name: "fixed bit clear", packet: []byte{0x00, 1, 2}, reason: "fixed-bit-clear"},
		{name: "truncated long", packet: []byte{0xc0, 0, 0}, reason: "truncated-long-header"},
		{name: "oversized dcid", packet: []byte{0xc0, 0, 0, 0, 1, 21}, reason: "dcid-too-long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectQUICHeader(tc.packet)
			if got.StructurallyValid || got.Reason != tc.reason {
				t.Fatalf("got %+v, want invalid reason %q", got, tc.reason)
			}
		})
	}
}
