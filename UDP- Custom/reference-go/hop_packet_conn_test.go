package udpcustom

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeHopPacket struct {
	data []byte
	addr net.Addr
}

type fakeHopPacketConn struct {
	mu     sync.Mutex
	reads  []fakeHopPacket
	writes []fakeHopPacket
	closed bool
	local  net.Addr
}

func newFakeHopPacketConn() *fakeHopPacketConn {
	return &fakeHopPacketConn{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 49000}}
}

func (f *fakeHopPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, nil, net.ErrClosed
	}
	if len(f.reads) == 0 {
		return 0, nil, errors.New("no queued packet")
	}
	packet := f.reads[0]
	f.reads = f.reads[1:]
	return copy(p, packet.data), packet.addr, nil
}

func (f *fakeHopPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	f.writes = append(f.writes, fakeHopPacket{data: append([]byte(nil), p...), addr: addr})
	return len(p), nil
}

func (f *fakeHopPacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeHopPacketConn) LocalAddr() net.Addr { return f.local }
func (f *fakeHopPacketConn) SetDeadline(time.Time) error { return nil }
func (f *fakeHopPacketConn) SetReadDeadline(time.Time) error { return nil }
func (f *fakeHopPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestHoppingPacketConnRoundRobinAndXPlus(t *testing.T) {
	underlying := newFakeHopPacketConn()
	endpoints := []net.UDPAddr{
		{IP: net.ParseIP("203.0.113.1"), Port: 3121},
		{IP: net.ParseIP("203.0.113.1"), Port: 3122},
		{IP: net.ParseIP("203.0.113.1"), Port: 3123},
	}
	conn, err := NewHoppingPacketConn(underlying, endpoints, 1)
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{[]byte("first"), []byte("second"), []byte("third"), []byte("fourth")}
	for _, payload := range payloads {
		if n, err := conn.WriteTo(payload, &endpoints[0]); err != nil || n != len(payload) {
			t.Fatalf("WriteTo() = %d, %v; want %d, nil", n, err, len(payload))
		}
	}
	wantPorts := []int{3122, 3123, 3121, 3122}
	for i, packet := range underlying.writes {
		addr, ok := packet.addr.(*net.UDPAddr)
		if !ok || addr.Port != wantPorts[i] {
			t.Fatalf("write %d destination = %v, want port %d", i, packet.addr, wantPorts[i])
		}
		plain, err := NewXPlus().Open(packet.data)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(plain, payloads[i]) {
			t.Fatalf("write %d payload = %q, want %q", i, plain, payloads[i])
		}
	}
}

func TestHoppingPacketConnReadUnwrapAndKeepLogicalPeer(t *testing.T) {
	underlying := newFakeHopPacketConn()
	endpoints := []net.UDPAddr{
		{IP: net.ParseIP("203.0.113.1"), Port: 3121},
		{IP: net.ParseIP("203.0.113.1"), Port: 3122},
	}
	conn, err := NewHoppingPacketConn(underlying, endpoints, 0)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("quic datagram")
	wrapped, err := NewXPlus().Seal(payload)
	if err != nil {
		t.Fatal(err)
	}
	physicalSource := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 3122}
	underlying.reads = append(underlying.reads, fakeHopPacket{
		data: wrapped,
		addr: physicalSource,
	})
	buffer := make([]byte, 128)
	n, source, err := conn.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer[:n], payload) {
		t.Fatalf("payload = %q, want %q", buffer[:n], payload)
	}

	// QUIC sees the stable peer used by Dial, not the physical source port.
	wantLogical := &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 3121}
	got, ok := source.(*net.UDPAddr)
	if !ok || got.String() != wantLogical.String() {
		t.Fatalf("ReadFrom source = %v, want stable logical peer %v", source, wantLogical)
	}

	stats := conn.Stats()
	if stats.LastInboundSource != physicalSource.String() {
		t.Fatalf("physical source = %q, want %q", stats.LastInboundSource, physicalSource.String())
	}
	if stats.LastInboundLogical != wantLogical.String() {
		t.Fatalf("logical source = %q, want %q", stats.LastInboundLogical, wantLogical.String())
	}
	if stats.LastInboundHopIndex != 2 {
		t.Fatalf("hop index = %d, want 2", stats.LastInboundHopIndex)
	}
}

func TestHoppingPacketConnLoopbackAcrossPortsKeepsOneLogicalPeer(t *testing.T) {
	serverA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverA.Close()
	serverB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverB.Close()

	endpoints := []net.UDPAddr{*serverA.LocalAddr().(*net.UDPAddr), *serverB.LocalAddr().(*net.UDPAddr)}
	clientSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientSocket.Close()

	client, err := NewHoppingPacketConn(clientSocket, endpoints, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	clientPorts := make(chan int, 2)
	serverErrors := make(chan error, 2)
	for _, server := range []net.PacketConn{serverA, serverB} {
		go func(server net.PacketConn) {
			buf := make([]byte, maxUDPDatagramSize)
			_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, source, err := server.ReadFrom(buf)
			if err == nil {
				udp, ok := source.(*net.UDPAddr)
				if !ok {
					serverErrors <- errors.New("client source is not UDP")
					return
				}
				clientPorts <- udp.Port
				plain, openErr := NewXPlus().Open(buf[:n])
				if openErr != nil {
					err = openErr
				} else {
					wrapped, sealErr := NewXPlus().Seal(append([]byte("echo:"), plain...))
					if sealErr != nil {
						err = sealErr
					} else {
						_, err = server.WriteTo(wrapped, source)
					}
				}
			}
			serverErrors <- err
		}(server)
	}

	for i, endpoint := range endpoints {
		payload := []byte{byte('A' + i)}
		if n, err := client.WriteTo(payload, &endpoint); err != nil || n != len(payload) {
			t.Fatalf("WriteTo = %d, %v", n, err)
		}
	}

	logicalPeer := endpoints[0].String()
	seenPayloads := map[string]bool{}
	for i := 0; i < 2; i++ {
		buf := make([]byte, 64)
		n, source, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if source.String() != logicalPeer {
			t.Fatalf("ReadFrom source = %v, want stable peer %s", source, logicalPeer)
		}
		seenPayloads[string(buf[:n])] = true
	}
	if !seenPayloads["echo:A"] || !seenPayloads["echo:B"] {
		t.Fatalf("received payloads = %#v, want echo:A and echo:B", seenPayloads)
	}

	p1, p2 := <-clientPorts, <-clientPorts
	if p1 == 0 || p1 != p2 {
		t.Fatalf("client source ports differ across hops: %d and %d", p1, p2)
	}
	for i := 0; i < 2; i++ {
		if err := <-serverErrors; err != nil {
			t.Fatal(err)
		}
	}
	stats := client.Stats()
	if stats.InboundDatagrams != 2 || stats.XPlusUnwrappedDatagrams != 2 {
		t.Fatalf("packet stats = %+v, want 2 inbound XPlus packets", stats)
	}
}

func TestHoppingPacketConnDiscardsTruncatedXPlusPacketAndContinues(t *testing.T) {
	underlying := newFakeHopPacketConn()
	conn, err := NewHoppingPacketConn(underlying, []net.UDPAddr{{Port: 3121}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	validPayload := []byte("valid QUIC packet")
	validPacket, err := NewXPlus().Seal(validPayload)
	if err != nil {
		t.Fatal(err)
	}
	underlying.reads = append(underlying.reads,
		fakeHopPacket{data: []byte("short"), addr: &net.UDPAddr{Port: 3121}},
		fakeHopPacket{data: validPacket, addr: &net.UDPAddr{Port: 3121}},
	)
	buffer := make([]byte, 64)
	n, _, err := conn.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("ReadFrom() after invalid packet = %v", err)
	}
	if !bytes.Equal(buffer[:n], validPayload) {
		t.Fatalf("ReadFrom() = %q, want %q", buffer[:n], validPayload)
	}

	var nilConn *HoppingPacketConn
	if _, err := nilConn.WriteTo([]byte("x"), nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo error = %v, want net.ErrClosed", err)
	}
}

var _ net.PacketConn = (*fakeHopPacketConn)(nil)

func TestHoppingPacketConnRecentOutboundPortsPreservesSendOrder(t *testing.T) {
	underlying := newFakeHopPacketConn()
	endpoints := []net.UDPAddr{
		{IP: net.ParseIP("203.0.113.1"), Port: 3101},
		{IP: net.ParseIP("203.0.113.1"), Port: 3102},
		{IP: net.ParseIP("203.0.113.1"), Port: 3103},
	}
	conn, err := NewHoppingPacketConn(underlying, endpoints, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []byte("abcdef") {
		if _, err := conn.WriteTo([]byte{value}, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := conn.RecentOutboundPorts()
	want := []int{3103, 3101, 3102, 3103, 3101, 3102}
	if len(got) != len(want) {
		t.Fatalf("RecentOutboundPorts() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("RecentOutboundPorts()[%d] = %d, want %d (all=%v)", i, got[i], want[i], got)
		}
	}
}
