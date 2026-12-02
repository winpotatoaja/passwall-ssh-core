package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"
)

func TestMarshalSOCKS5UDPDomains(t *testing.T) {
	payload := []byte{0x23, 0x00, 0x01}
	packet, err := marshalSOCKS5UDP("time.cloudflare.com:123", payload)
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
	if got := packet[offset+2:]; !bytes.Equal(got, payload) {
		t.Fatalf("payload = %x, want %x", got, payload)
	}
}

func TestMarshalSOCKS5UDPPreservesIPv4Payload(t *testing.T) {
	payload := []byte{
		0x7a, 0x19, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01,
	}
	packet, err := marshalSOCKS5UDP("1.1.1.1:53", payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(packet), 10+len(payload); got != want {
		t.Fatalf("SOCKS5 UDP packet length = %d, want %d", got, want)
	}
	if !bytes.Equal(packet[:10], []byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53}) {
		t.Fatalf("unexpected SOCKS5 UDP header: %x", packet[:10])
	}
	target, decodedPayload, err := parseSOCKS5UDP(packet)
	if err != nil {
		t.Fatal(err)
	}
	if target != "1.1.1.1:53" {
		t.Fatalf("target = %q, want 1.1.1.1:53", target)
	}
	if !bytes.Equal(decodedPayload, payload) {
		t.Fatalf("decoded payload = %x, want %x", decodedPayload, payload)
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


func TestDiscoverSystemDNSResolversPrefersOpenWrtWANFile(t *testing.T) {
	files := map[string][]byte{
		"/tmp/resolv.conf.d/resolv.conf.auto": []byte(
			"# Interface wan\nnameserver 198.51.100.53\nnameserver 2001:db8::53\n",
		),
		"/tmp/resolv.conf.auto": []byte("nameserver 203.0.113.53\n"),
		"/etc/resolv.conf":      []byte("nameserver 127.0.0.1\n"),
	}
	readFile := func(path string) ([]byte, error) {
		if data, ok := files[path]; ok {
			return data, nil
		}
		return nil, os.ErrNotExist
	}

	got, source, err := discoverSystemDNSResolversFrom(readFile, systemDNSResolverFiles[:3])
	if err != nil {
		t.Fatal(err)
	}
	if source != "/tmp/resolv.conf.d/resolv.conf.auto" {
		t.Fatalf("source = %q, want OpenWrt WAN resolver file", source)
	}
	want := []string{"198.51.100.53:53", "[2001:db8::53]:53"}
	if len(got) != len(want) {
		t.Fatalf("resolvers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("resolvers = %v, want %v", got, want)
		}
	}
}

func TestDiscoverSystemDNSResolversSkipsDnsmasqLoopbackAndFallsBack(t *testing.T) {
	files := map[string][]byte{
		"/tmp/resolv.conf.d/resolv.conf.auto": []byte(
			"nameserver 127.0.0.1\nnameserver ::1\n",
		),
		"/tmp/resolv.conf.auto": []byte(
			"nameserver 192.0.2.53\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n",
		),
	}
	readFile := func(path string) ([]byte, error) {
		if data, ok := files[path]; ok {
			return data, nil
		}
		return nil, os.ErrNotExist
	}

	got, source, err := discoverSystemDNSResolversFrom(readFile, systemDNSResolverFiles[:2])
	if err != nil {
		t.Fatal(err)
	}
	if source != "/tmp/resolv.conf.auto" {
		t.Fatalf("source = %q, want legacy OpenWrt resolver file", source)
	}
	want := []string{"192.0.2.53:53", "192.0.2.54:53"}
	if len(got) != len(want) {
		t.Fatalf("resolvers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("resolvers = %v, want %v", got, want)
		}
	}
}

func TestDiscoverSystemDNSResolversRejectsOnlyLoopback(t *testing.T) {
	readFile := func(path string) ([]byte, error) {
		if path == "/etc/resolv.conf" {
			return []byte("nameserver 127.0.0.1\nnameserver ::1\n"), nil
		}
		return nil, os.ErrNotExist
	}
	_, _, err := discoverSystemDNSResolversFrom(readFile, []string{"/etc/resolv.conf"})
	if err == nil {
		t.Fatal("expected an error when only local loopback DNS is configured")
	}
}


func TestParseDNSCheckTargetOverride(t *testing.T) {
	got, err := parseDNSCheckTargetOverride("1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1.1.1.1:53" {
		t.Fatalf("target = %q, want 1.1.1.1:53", got)
	}

	got, err = parseDNSCheckTargetOverride("[2606:4700:4700::1111]:53")
	if err != nil {
		t.Fatal(err)
	}
	if got != "[2606:4700:4700::1111]:53" {
		t.Fatalf("IPv6 target = %q", got)
	}
}

func TestParseDNSCheckTargetOverrideRejectsUnsafeTargets(t *testing.T) {
	for _, value := range []string{
		"dns.google:53",
		"1.1.1.1:5353",
		"0.0.0.0:53",
		"224.0.0.1:53",
	} {
		if _, err := parseDNSCheckTargetOverride(value); err == nil {
			t.Errorf("parseDNSCheckTargetOverride(%q) unexpectedly succeeded", value)
		}
	}
}
