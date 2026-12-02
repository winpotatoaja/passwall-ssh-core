package udpcustom

import (
	"bytes"
	"encoding/binary"
	"net"
	"reflect"
	"testing"
)

func TestClientHelloMarshal(t *testing.T) {
	got, err := (ClientHello{
		SendBPS:  0x0102030405060708,
		RecvBPS:  0x1112131415161718,
		User: []byte("u"),
		Auth: []byte("p"),
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x03,
		1, 2, 3, 4, 5, 6, 7, 8,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0, 1, // UserLen
		0, 1, // AuthLen
		'u', 'p',
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ClientHello bytes mismatch\n got: %x\nwant: %x", got, want)
	}
}

func TestStockHysteriaSingleAuthMarshal(t *testing.T) {
	got, err := MarshalClientHelloAuthBinary(
		0x0102030405060708,
		0x1112131415161718,
		[]byte("user:pass"),
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x03,
		1, 2, 3, 4, 5, 6, 7, 8,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0, 9, 'u', 's', 'e', 'r', ':', 'p', 'a', 's', 's',
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("single-auth ClientHello mismatch\n got: %x\nwant: %x", got, want)
	}
}

func TestServerHelloRead(t *testing.T) {
	buf := make([]byte, 19+2)
	buf[0] = 1
	binary.BigEndian.PutUint64(buf[1:9], 1000)
	binary.BigEndian.PutUint64(buf[9:17], 2000)
	binary.BigEndian.PutUint16(buf[17:19], 2)
	copy(buf[19:], "OK")
	got, err := ReadServerHello(bytes.NewReader(buf))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Accepted || got.SendBPS != 1000 || got.RecvBPS != 2000 || got.Message != "OK" {
		t.Fatalf("unexpected ServerHello: %+v", got)
	}
}

func TestUDPAssociationRequest(t *testing.T) {
	want := []byte{1, 0, 0, 0, 0}
	if got := UDPAssociationRequest(); !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestUDPDatagramRoundTrip(t *testing.T) {
	want := UDPDatagram{
		SessionID: 0x01020304,
		Host:      "1.2.3.4",
		Port:      443,
		MessageID: 7,
		Fragment:  0,
		Fragments: 1,
		Data:      []byte("payload"),
	}
	wire, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseUDPDatagram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

func TestXPlusRoundTrip(t *testing.T) {
	x := NewXPlus()
	plain := []byte("QUIC datagram test")
	sealed, err := x.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != XPlusSaltSize+len(plain) {
		t.Fatalf("unexpected sealed length: %d", len(sealed))
	}
	opened, err := x.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("round trip mismatch: %q != %q", opened, plain)
	}
}

func TestPortHopperSequentialWrap(t *testing.T) {
	addrs := []net.UDPAddr{{Port: 3121}, {Port: 3122}, {Port: 3123}, {Port: 3124}}
	h, err := NewPortHopperAt(addrs, 2)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	for i := 0; i < 6; i++ {
		got = append(got, h.Next().Port)
	}
	want := []int{3123, 3124, 3121, 3122, 3123, 3124}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParsePortSpec(t *testing.T) {
	got, err := ParsePortSpec("3121-3123, 4444,5000-5001")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{3121, 3122, 3123, 4444, 5000, 5001}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestSpeedConversions(t *testing.T) {
	got, err := NumericSpeedBPS(10)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1_000_000 {
		t.Fatalf("numeric speed: got %d, want 1000000", got)
	}
	got, err = ParseSpeedBPS("10Mb")
	if err != nil {
		t.Fatal(err)
	}
	if got != 1_310_720 {
		t.Fatalf("string speed: got %d, want 1310720", got)
	}
}
