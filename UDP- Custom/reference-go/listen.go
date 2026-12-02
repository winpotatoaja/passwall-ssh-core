package udpcustom

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// ListenHoppingPacketConn resolves serverHost, expands portSpec, and binds a
// single local UDP socket. All hop endpoints use the first resolved server IP
// because receive-side mapping is keyed by source port.
func ListenHoppingPacketConn(ctx context.Context, localAddress, serverHost, portSpec string) (*HoppingPacketConn, net.Addr, error) {
	if ctx == nil { return nil, nil, errors.New("context is nil") }
	if serverHost == "" { return nil, nil, errors.New("server host is empty") }
	if localAddress == "" { localAddress = ":0" }

	ports, err := ParsePortSpec(portSpec)
	if err != nil { return nil, nil, fmt.Errorf("parse UDP hop ports: %w", err) }
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", serverHost)
	if err != nil { return nil, nil, fmt.Errorf("resolve UDP server %q: %w", serverHost, err) }
	if len(ips) == 0 { return nil, nil, fmt.Errorf("server host %q resolved to no IP addresses", serverHost) }

	ip := append(net.IP(nil), ips[0]...)
	network := "udp6"
	if ip.To4() != nil { ip = append(net.IP(nil), ip.To4()...); network = "udp4" }
	endpoints := make([]net.UDPAddr, len(ports))
	for i, port := range ports { endpoints[i] = net.UDPAddr{IP:append(net.IP(nil), ip...), Port:port} }

	packetConn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, localAddress)
	if err != nil { return nil, nil, fmt.Errorf("bind local UDP socket: %w", err) }
	wrapped, err := NewHoppingPacketConnRandom(packetConn, endpoints)
	if err != nil { _ = packetConn.Close(); return nil, nil, err }
	remote := cloneUDPAddr(endpoints[0])
	return wrapped, &remote, nil
}
