package udpcustom

import (
	"context"
	"net"
	"strconv"
	"testing"
)

func TestListenHoppingPacketConnBindsOneSocket(t *testing.T) {
	serverA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer serverA.Close()
	serverB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer serverB.Close()
	portA := serverA.LocalAddr().(*net.UDPAddr).Port
	portB := serverB.LocalAddr().(*net.UDPAddr).Port
	spec := strconv.Itoa(portA)+","+strconv.Itoa(portB)
	conn, remote, err := ListenHoppingPacketConn(context.Background(), ":0", "127.0.0.1", spec)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.Port == 0 { t.Fatalf("local address = %v, want bound UDP socket", conn.LocalAddr()) }
	want := &net.UDPAddr{IP:net.ParseIP("127.0.0.1"), Port:portA}
	got, ok := remote.(*net.UDPAddr)
	if !ok || got.String() != want.String() { t.Fatalf("logical remote = %v, want %v", remote, want) }
}

func TestListenHoppingPacketConnRejectsInvalidInput(t *testing.T) {
	if _, _, err := ListenHoppingPacketConn(context.Background(), ":0", "", "1-2"); err == nil { t.Fatal("expected empty-host error") }
	if _, _, err := ListenHoppingPacketConn(context.Background(), ":0", "127.0.0.1", "0"); err == nil { t.Fatal("expected invalid-port error") }
}
