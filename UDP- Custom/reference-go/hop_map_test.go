package udpcustom

import (
	"net"
	"reflect"
	"testing"
)

type stringAddr string

func (a stringAddr) Network() string { return "udp" }
func (a stringAddr) String() string  { return string(a) }

func TestHopAddressMapResolvesBySourcePort(t *testing.T) {
	configured := []net.UDPAddr{
		{IP: net.ParseIP("203.0.113.10"), Port: 3121},
		{IP: net.ParseIP("203.0.113.10"), Port: 3122},
		{IP: net.ParseIP("203.0.113.10"), Port: 3123},
	}
	m, err := NewHopAddressMap(configured)
	if err != nil {
		t.Fatal(err)
	}

	// A different source IP with a known source port still maps to the
	// corresponding configured endpoint. The native key is the port only.
	source := &net.UDPAddr{IP: net.ParseIP("198.51.100.77"), Port: 3122}
	resolved, index := m.Resolve(source)
	want := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 3122}
	if index != 2 {
		t.Fatalf("hop index = %d, want 2", index)
	}
	if !reflect.DeepEqual(resolved, want) {
		t.Fatalf("resolved = %#v, want %#v", resolved, want)
	}
}

func TestHopAddressMapUnknownPortPreservesSource(t *testing.T) {
	m, err := NewHopAddressMap([]net.UDPAddr{{IP: net.ParseIP("203.0.113.10"), Port: 3121}})
	if err != nil {
		t.Fatal(err)
	}

	source := &net.UDPAddr{IP: net.ParseIP("198.51.100.77"), Port: 40000}
	resolved, index := m.Resolve(source)
	if resolved != source {
		t.Fatalf("unknown address should be preserved: got %#v, want original %#v", resolved, source)
	}
	if index != 0 {
		t.Fatalf("unknown hop index = %d, want 0", index)
	}
}

func TestHopAddressMapSupportsHostPortFallback(t *testing.T) {
	m, err := NewHopAddressMap([]net.UDPAddr{{IP: net.ParseIP("203.0.113.10"), Port: 3124}})
	if err != nil {
		t.Fatal(err)
	}

	resolved, index := m.Resolve(stringAddr("198.51.100.5:3124"))
	want := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 3124}
	if index != 1 || !reflect.DeepEqual(resolved, want) {
		t.Fatalf("got resolved=%#v index=%d, want %#v index=1", resolved, index, want)
	}
}

func TestHopAddressMapUsesLastDuplicatePort(t *testing.T) {
	m, err := NewHopAddressMap([]net.UDPAddr{
		{IP: net.ParseIP("203.0.113.10"), Port: 3121},
		{IP: net.ParseIP("203.0.113.20"), Port: 3121},
	})
	if err != nil {
		t.Fatal(err)
	}

	resolved, index := m.Resolve(&net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 3121})
	want := &net.UDPAddr{IP: net.ParseIP("203.0.113.20"), Port: 3121}
	if index != 2 || !reflect.DeepEqual(resolved, want) {
		t.Fatalf("got resolved=%#v index=%d, want %#v index=2", resolved, index, want)
	}
}

func TestHopAddressMapReturnsIndependentAddress(t *testing.T) {
	m, err := NewHopAddressMap([]net.UDPAddr{{IP: net.ParseIP("203.0.113.10"), Port: 3121}})
	if err != nil {
		t.Fatal(err)
	}

	first, _ := m.Resolve(&net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 3121})
	first.(*net.UDPAddr).Port = 9999
	second, _ := m.Resolve(&net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 3121})
	if second.(*net.UDPAddr).Port != 3121 {
		t.Fatalf("mutating a resolved address changed internal map state: %#v", second)
	}
}
