package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestUDPSOCKS5UDPDatagramEncodesDomainTarget(t *testing.T) {
	const host = "time.cloudflare.com"
	payload := []byte{0x23, 0, 0, 0}
	packet, err := udpSOCKS5UDPDatagram(host+":123", payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(packet[:5], []byte{0, 0, 0, 3, byte(len(host))}) {
		t.Fatalf("unexpected SOCKS5 UDP domain header: %v", packet[:5])
	}
	if got := string(packet[5 : 5+len(host)]); got != host {
		t.Fatalf("domain = %q, want %q", got, host)
	}
	portOffset := 5 + len(host)
	if got := binary.BigEndian.Uint16(packet[portOffset : portOffset+2]); got != 123 {
		t.Fatalf("port = %d, want 123", got)
	}
	if !bytes.Equal(packet[portOffset+2:], payload) {
		t.Fatalf("payload = %v, want %v", packet[portOffset+2:], payload)
	}
}

func TestValidateNTPProbeResponse(t *testing.T) {
	request := makeNTPProbeQuery(time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC))
	response := make([]byte, 48)
	response[0] = 0x24 // LI=0, VN=4, Mode=4 (server).
	response[1] = 3
	copy(response[24:32], request[40:48])
	binary.BigEndian.PutUint32(response[40:44], 0xE0000001)
	binary.BigEndian.PutUint32(response[44:48], 0x12345678)

	if err := validateNTPProbeResponse(response, request); err != nil {
		t.Fatalf("valid NTP response rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{
			name: "wrong originate timestamp",
			mutate: func(packet []byte) {
				packet[24] ^= 0xff
			},
		},
		{
			name: "kiss of death stratum",
			mutate: func(packet []byte) {
				packet[1] = 0
			},
		},
		{
			name: "unsynchronized clock",
			mutate: func(packet []byte) {
				packet[0] = 0xE4
			},
		},
		{
			name: "not server mode",
			mutate: func(packet []byte) {
				packet[0] = 0x23
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := append([]byte(nil), response...)
			test.mutate(candidate)
			if err := validateNTPProbeResponse(candidate, request); err == nil {
				t.Fatal("invalid NTP response was accepted")
			}
		})
	}
}

func TestValidateSTUNBindingResponse(t *testing.T) {
	request, err := makeSTUNBindingRequest()
	if err != nil {
		t.Fatal(err)
	}
	response := makeSTUNBindingSuccessForTest(request, []byte{203, 0, 113, 7}, 54321)
	ip, port, err := validateSTUNBindingResponse(response, request)
	if err != nil {
		t.Fatalf("valid STUN Binding response rejected: %v", err)
	}
	if got := ip.String(); got != "203.0.113.7" {
		t.Fatalf("mapped IP = %s, want 203.0.113.7", got)
	}
	if port != 54321 {
		t.Fatalf("mapped port = %d, want 54321", port)
	}

	badTransaction := append([]byte(nil), response...)
	badTransaction[8] ^= 0xff
	if _, _, err := validateSTUNBindingResponse(badTransaction, request); err == nil {
		t.Fatal("STUN response with a mismatched transaction ID was accepted")
	}
	badType := append([]byte(nil), response...)
	binary.BigEndian.PutUint16(badType[:2], 0x0111)
	if _, _, err := validateSTUNBindingResponse(badType, request); err == nil {
		t.Fatal("STUN error response was accepted as Binding Success")
	}
}

func makeSTUNBindingSuccessForTest(request, mappedIP []byte, mappedPort uint16) []byte {
	response := make([]byte, 32)
	binary.BigEndian.PutUint16(response[0:2], 0x0101)
	binary.BigEndian.PutUint16(response[2:4], 12)
	binary.BigEndian.PutUint32(response[4:8], 0x2112A442)
	copy(response[8:20], request[8:20])
	binary.BigEndian.PutUint16(response[20:22], 0x0020)
	binary.BigEndian.PutUint16(response[22:24], 8)
	response[25] = 1
	binary.BigEndian.PutUint16(response[26:28], mappedPort^0x2112)
	for i := 0; i < 4; i++ {
		response[28+i] = mappedIP[i] ^ response[4+i]
	}
	return response
}
