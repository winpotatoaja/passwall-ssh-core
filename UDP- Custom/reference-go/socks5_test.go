package udpcustom

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type echoSOCKS5Upstream struct{}

func (echoSOCKS5Upstream) DialTCP(_ context.Context, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buf := make([]byte, 1024)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				if _, writeErr := server.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return client, nil
}

func (echoSOCKS5Upstream) SendUDP(string, []byte) error {
	return errors.New("UDP is not used by this test")
}

func (echoSOCKS5Upstream) ReceiveUDP(context.Context) (UDPDatagram, error) {
	return UDPDatagram{}, errors.New("UDP is not used by this test")
}

func TestRelaySOCKS5TCPClosesBothEndpointsWhenOneDirectionEnds(t *testing.T) {
	localProxy, localClient := net.Pipe()
	remoteProxy, remoteServer := net.Pipe()
	done := make(chan struct{})

	go func() {
		relaySOCKS5TCP(localProxy, remoteProxy)
		close(done)
	}()

	// The local client closes its write/read connection while the remote
	// endpoint remains open. Relay cleanup must not wait forever for it.
	_ = localClient.Close()

	select {
	case <-done:
	case <-time.After(time.Second):
		_ = remoteServer.Close()
		t.Fatal("TCP relay did not close both endpoints after the first direction ended")
	}

	_ = remoteServer.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := remoteServer.Read(one[:]); err == nil {
		t.Fatal("remote endpoint remained open after relay cleanup")
	}
	_ = remoteServer.Close()
}

func TestSOCKS5TCPConnectRelaysData(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := &SOCKS5Server{Upstream: echoSOCKS5Upstream{}}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(ctx, listener) }()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write([]byte{5, 1, socks5MethodNoAuth}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if methodReply != [2]byte{5, socks5MethodNoAuth} {
		t.Fatalf("unexpected method reply: %v", methodReply)
	}

	connectRequest := []byte{5, socks5CommandConnect, 0, socks5AddressDomain, 11}
	connectRequest = append(connectRequest, []byte("example.com")...)
	connectRequest = append(connectRequest, 1, 187)
	if _, err := conn.Write(connectRequest); err != nil {
		t.Fatal(err)
	}
	var replyHeader [4]byte
	if _, err := io.ReadFull(conn, replyHeader[:]); err != nil {
		t.Fatal(err)
	}
	if replyHeader != [4]byte{5, socks5ReplySucceeded, 0, socks5AddressIPv4} {
		t.Fatalf("unexpected CONNECT reply header: %v", replyHeader)
	}
	var replyTail [6]byte
	if _, err := io.ReadFull(conn, replyTail[:]); err != nil {
		t.Fatal(err)
	}

	if _, err := conn.Write([]byte("relay-check")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("relay-check"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "relay-check" {
		t.Fatalf("unexpected relayed payload %q", got)
	}

	_ = conn.Close()
	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 listener did not stop after context cancellation")
	}
}

func TestSOCKS5UDPDatagramRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		address string
		payload []byte
	}{
		{name: "IPv4", address: "1.1.1.1:53", payload: []byte{1, 2, 3}},
		{name: "domain", address: "dns.google:53", payload: []byte{4, 5}},
		{name: "IPv6", address: "[2606:4700:4700::1111]:53", payload: []byte{6}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			packet, err := marshalSOCKS5UDPDatagram(test.address, test.payload)
			if err != nil {
				t.Fatal(err)
			}
			address, payload, err := parseSOCKS5UDPDatagram(packet)
			if err != nil {
				t.Fatal(err)
			}
			if address != test.address {
				t.Fatalf("address mismatch: got %q, want %q", address, test.address)
			}
			if string(payload) != string(test.payload) {
				t.Fatalf("payload mismatch: got %v, want %v", payload, test.payload)
			}
		})
	}
}

func TestSOCKS5UDPRejectsFragmentation(t *testing.T) {
	packet, err := marshalSOCKS5UDPDatagram("1.1.1.1:53", []byte("dns"))
	if err != nil {
		t.Fatal(err)
	}
	packet[2] = 1
	if _, _, err := parseSOCKS5UDPDatagram(packet); err == nil {
		t.Fatal("expected non-zero FRAG field to be rejected")
	}
}
