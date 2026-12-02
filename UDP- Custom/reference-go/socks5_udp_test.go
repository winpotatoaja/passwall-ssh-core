package udpcustom

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

type udpAssociateTestUpstream struct {
	sent    chan UDPDatagram
	inbound chan UDPDatagram
}

func (u *udpAssociateTestUpstream) DialTCP(context.Context, string) (net.Conn, error) {
	return nil, errors.New("TCP not used in UDP ASSOCIATE test")
}

func (u *udpAssociateTestUpstream) SendUDP(address string, payload []byte) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	u.sent <- UDPDatagram{Host: host, Port: uint16(port), Data: append([]byte(nil), payload...)}
	return nil
}

func (u *udpAssociateTestUpstream) ReceiveUDP(ctx context.Context) (UDPDatagram, error) {
	select {
	case <-ctx.Done():
		return UDPDatagram{}, ctx.Err()
	case response := <-u.inbound:
		return response, nil
	}
}

func TestSOCKS5UDPAssociateRelaysDatagrams(t *testing.T) {
	upstream := &udpAssociateTestUpstream{
		sent:    make(chan UDPDatagram, 1),
		inbound: make(chan UDPDatagram, 1),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := &SOCKS5Server{Upstream: upstream}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(ctx, listener) }()

	control, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = control.SetDeadline(time.Now().Add(2 * time.Second))
	if err := writeAll(control, []byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(control, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if methodReply != [2]byte{5, 0} {
		t.Fatalf("unexpected method reply %v", methodReply)
	}
	if err := writeAll(control, []byte{5, socks5CommandUDPAssociate, 0, socks5AddressIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	relay, err := readSOCKS5BindAddressForTest(control)
	if err != nil {
		t.Fatal(err)
	}
	if relay.Port == 0 || !relay.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("unexpected UDP relay address %v", relay)
	}

	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = localUDP.SetDeadline(time.Now().Add(2 * time.Second))
	outbound, err := marshalSOCKS5UDPDatagram("1.1.1.1:53", []byte("dns-request"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := localUDP.WriteToUDP(outbound, relay); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-upstream.sent:
		if got.Host != "1.1.1.1" || got.Port != 53 || string(got.Data) != "dns-request" {
			t.Fatalf("unexpected upstream datagram: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 UDP request was not forwarded upstream")
	}

	upstream.inbound <- UDPDatagram{
		Host: "1.1.1.1", Port: 53, Data: []byte("dns-response"),
	}
	responseBuffer := make([]byte, 256)
	n, source, err := localUDP.ReadFromUDP(responseBuffer)
	if err != nil {
		t.Fatal(err)
	}
	if !sameUDPAddr(source, relay) {
		t.Fatalf("response source %s does not match relay %s", source, relay)
	}
	target, payload, err := parseSOCKS5UDPDatagram(responseBuffer[:n])
	if err != nil {
		t.Fatal(err)
	}
	if target != "1.1.1.1:53" || string(payload) != "dns-response" {
		t.Fatalf("unexpected SOCKS5 UDP response target=%s payload=%q", target, payload)
	}

	_ = localUDP.Close()
	_ = control.Close()
	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 server did not stop after UDP control connection closed")
	}
}

func readSOCKS5BindAddressForTest(r io.Reader) (*net.UDPAddr, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != socks5Version || header[1] != socks5ReplySucceeded || header[2] != 0 {
		return nil, errors.New("SOCKS5 UDP ASSOCIATE was not accepted")
	}
	var ip net.IP
	switch header[3] {
	case socks5AddressIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		ip = net.IP(buf)
	case socks5AddressIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		ip = net.IP(buf)
	default:
		return nil, errors.New("unexpected SOCKS5 UDP relay address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(port[0])<<8 | int(port[1])}, nil
}
