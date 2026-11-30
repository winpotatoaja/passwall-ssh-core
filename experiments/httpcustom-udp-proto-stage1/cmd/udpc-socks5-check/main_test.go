package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestMarshalSOCKS5UDPDomains(t *testing.T) {
	packet, err := marshalSOCKS5UDP("time.cloudflare.com:123", []byte{0x23, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	host := "time.cloudflare.com"
	if !bytes.Equal(packet[:5], []byte{0, 0, 0, 3, byte(len(host))}) {
		t.Fatalf("unexpected header: %v", packet[:5])
	}
	if got := string(packet[5 : 5+len(host)]); got != host {
		t.Fatalf("domain = %q, want %q", got, host)
	}
	offset := 5 + len(host)
	if got := binary.BigEndian.Uint16(packet[offset : offset+2]); got != 123 {
		t.Fatalf("port = %d, want 123", got)
	}
}

func TestValidateNTPResponse(t *testing.T) {
	request := makeNTPQuery(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	response := make([]byte, 48)
	response[0] = 0x24
	response[1] = 3
	copy(response[24:32], request[40:48])
	binary.BigEndian.PutUint32(response[40:44], 0xE0000001)
	if err := validateNTPResponse(response, request); err != nil {
		t.Fatalf("valid NTP response rejected: %v", err)
	}
	response[24] ^= 0xff
	if err := validateNTPResponse(response, request); err == nil {
		t.Fatal("NTP response with wrong originate timestamp accepted")
	}
}

func TestValidateSTUNResponse(t *testing.T) {
	request, err := makeSTUNRequest()
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 32)
	binary.BigEndian.PutUint16(response[0:2], 0x0101)
	binary.BigEndian.PutUint16(response[2:4], 12)
	binary.BigEndian.PutUint32(response[4:8], 0x2112A442)
	copy(response[8:20], request[8:20])
	binary.BigEndian.PutUint16(response[20:22], 0x0020)
	binary.BigEndian.PutUint16(response[22:24], 8)
	response[25] = 1
	binary.BigEndian.PutUint16(response[26:28], 54321^0x2112)
	mapped := []byte{203, 0, 113, 7}
	for i := range mapped {
		response[28+i] = mapped[i] ^ response[4+i]
	}
	ip, port, err := validateSTUNResponse(response, request)
	if err != nil {
		t.Fatal(err)
	}
	if !ip.Equal(net.IPv4(203, 0, 113, 7)) || port != 54321 {
		t.Fatalf("mapped address = %s:%d", ip, port)
	}
}
