package udpcustom

import (
	"fmt"
	"net"
	"strconv"
)

// HopAddressMap reproduces the receive-side lookup used by the native
// ObfsUDPHopClientPacketConn. The native wrapper indexes the configured
// server-address slice by the source UDP port and stores a one-based index.
// It does not use the source IP as part of this lookup key.
type HopAddressMap struct {
	addresses   []net.UDPAddr
	indexByPort map[int]int
}

// NewHopAddressMap builds the receive-side source-port map from the same
// ordered endpoint list used by PortHopper. If a port occurs more than once,
// the last entry wins, matching ordinary map assignment in the native code.
func NewHopAddressMap(addresses []net.UDPAddr) (*HopAddressMap, error) {
	if len(addresses) == 0 {
		return nil, fmt.Errorf("hop address list is empty")
	}

	m := &HopAddressMap{
		addresses:   make([]net.UDPAddr, len(addresses)),
		indexByPort: make(map[int]int, len(addresses)),
	}
	for i := range addresses {
		if addresses[i].Port < 1 || addresses[i].Port > 65535 {
			return nil, fmt.Errorf("invalid UDP port at index %d: %d", i, addresses[i].Port)
		}
		m.addresses[i] = cloneUDPAddr(addresses[i])
		m.indexByPort[addresses[i].Port] = i + 1
	}
	return m, nil
}

// Resolve maps a received source address back to the configured endpoint
// associated with its UDP source port. The returned index is one-based, as in
// the native hop log. An unknown or unusable source port returns the original
// address and index 0.
func (m *HopAddressMap) Resolve(source net.Addr) (net.Addr, int) {
	if m == nil || source == nil {
		return source, 0
	}

	port, ok := sourcePort(source)
	if !ok {
		return source, 0
	}

	index, found := m.indexByPort[port]
	if !found || index < 1 || index > len(m.addresses) {
		return source, 0
	}

	resolved := cloneUDPAddr(m.addresses[index-1])
	return &resolved, index
}

// HopIndex returns the native one-based hop index for a received source port,
// or 0 when the port is not present in the configured hop list.
func (m *HopAddressMap) HopIndex(source net.Addr) int {
	_, index := m.Resolve(source)
	return index
}

func sourcePort(source net.Addr) (int, bool) {
	if source == nil {
		return 0, false
	}
	if udp, ok := source.(*net.UDPAddr); ok {
		if udp == nil || udp.Port < 1 || udp.Port > 65535 {
			return 0, false
		}
		return udp.Port, true
	}

	// The native helper also has a fallback for non-*net.UDPAddr net.Addr
	// implementations: parse the port from addr.String() as host:port.
	_, portText, err := net.SplitHostPort(source.String())
	if err != nil {
		return 0, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, false
	}
	return int(port), true
}

func cloneUDPAddr(addr net.UDPAddr) net.UDPAddr {
	clone := addr
	if addr.IP != nil {
		clone.IP = append(net.IP(nil), addr.IP...)
	}
	return clone
}
