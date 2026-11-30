package udpcustom

import (
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"time"
)

const maxUDPDatagramSize = 65535

// HoppingPacketStats contains packet metadata only. It deliberately excludes
// packet payloads, usernames, passwords, and TLS contents.
type HoppingPacketStats struct {
	OutboundPackets         uint64
	OutboundPayloadBytes    uint64
	InboundDatagrams        uint64
	InboundWireBytes        uint64
	XPlusUnwrappedDatagrams uint64
	DiscardedDatagrams      uint64
	LastOutboundDestination string
	LastInboundSource       string
	LastInboundLogical      string
	LastInboundPlainBytes   int
}

func (s HoppingPacketStats) String() string {
	return fmt.Sprintf(
		"tx_packets=%d tx_payload_bytes=%d last_tx=%q rx_datagrams=%d rx_wire_bytes=%d xplus_unwrapped=%d discarded=%d last_rx_source=%q last_rx_logical=%q last_rx_plain_bytes=%d",
		s.OutboundPackets, s.OutboundPayloadBytes, s.LastOutboundDestination,
		s.InboundDatagrams, s.InboundWireBytes, s.XPlusUnwrappedDatagrams,
		s.DiscardedDatagrams, s.LastInboundSource, s.LastInboundLogical,
		s.LastInboundPlainBytes,
	)
}

// HoppingPacketConn adapts one local UDP socket to net.PacketConn. Outbound
// QUIC packets are XPlus-wrapped and sent to the next configured endpoint.
// Inbound packets are unwrapped and their source address is mapped by port.
type HoppingPacketConn struct {
	conn       net.PacketConn
	hopper     *PortHopper
	addressMap *HopAddressMap
	xplus      *XPlus

	writeMu sync.Mutex
	readMu  sync.Mutex
	readBuf []byte

	statsMu sync.Mutex
	stats   HoppingPacketStats
}

func NewHoppingPacketConn(conn net.PacketConn, endpoints []net.UDPAddr, startIndex int) (*HoppingPacketConn, error) {
	if conn == nil {
		return nil, errors.New("underlying packet connection is nil")
	}
	hopper, err := NewPortHopperAt(endpoints, startIndex)
	if err != nil {
		return nil, err
	}
	addressMap, err := NewHopAddressMap(endpoints)
	if err != nil {
		return nil, err
	}
	return &HoppingPacketConn{
		conn:       conn,
		hopper:     hopper,
		addressMap: addressMap,
		xplus:      NewXPlus(),
		readBuf:    make([]byte, maxUDPDatagramSize),
	}, nil
}

func NewHoppingPacketConnRandom(conn net.PacketConn, endpoints []net.UDPAddr) (*HoppingPacketConn, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("hop endpoint list is empty")
	}
	return NewHoppingPacketConn(conn, endpoints, rand.Intn(len(endpoints)))
}

// WriteTo ignores addr because the configured hop list owns the physical
// destination. One lock covers index selection and socket write to preserve
// the native sequential send order under concurrent QUIC writers.
func (c *HoppingPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c == nil || c.conn == nil {
		return 0, net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	endpoint := c.hopper.Next()
	wrapped, err := c.xplus.Seal(p)
	if err != nil {
		return 0, fmt.Errorf("XPlus wrap outbound packet: %w", err)
	}
	written, err := c.conn.WriteTo(wrapped, &endpoint)
	if err != nil {
		return 0, err
	}
	if written != len(wrapped) {
		return 0, io.ErrShortWrite
	}

	c.statsMu.Lock()
	c.stats.OutboundPackets++
	c.stats.OutboundPayloadBytes += uint64(len(p))
	c.stats.LastOutboundDestination = endpoint.String()
	c.statsMu.Unlock()

	return len(p), nil
}

// ReadFrom discards packets without a valid XPlus envelope. quic-go treats a
// non-temporary PacketConn read error as fatal, so unrelated UDP traffic on
// wide port ranges must not terminate the QUIC receive loop.
func (c *HoppingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c == nil || c.conn == nil {
		return 0, nil, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		n, source, err := c.conn.ReadFrom(c.readBuf)
		if err != nil {
			return 0, nil, err
		}

		plain, openErr := c.xplus.Open(c.readBuf[:n])
		logicalSource, _ := c.addressMap.Resolve(source)

		c.statsMu.Lock()
		c.stats.InboundDatagrams++
		c.stats.InboundWireBytes += uint64(n)
		c.stats.LastInboundSource = source.String()
		if openErr != nil || len(plain) == 0 {
			c.stats.DiscardedDatagrams++
			c.stats.LastInboundLogical = ""
			c.stats.LastInboundPlainBytes = 0
			c.statsMu.Unlock()
			continue
		}
		c.stats.XPlusUnwrappedDatagrams++
		c.stats.LastInboundLogical = logicalSource.String()
		c.stats.LastInboundPlainBytes = len(plain)
		c.statsMu.Unlock()

		if len(plain) > len(p) {
			copy(p, plain[:len(p)])
			return len(p), logicalSource, nil
		}
		copy(p, plain)
		return len(plain), logicalSource, nil
	}
}

// Stats returns a concurrency-safe snapshot of packet metadata counters.
func (c *HoppingPacketConn) Stats() HoppingPacketStats {
	if c == nil {
		return HoppingPacketStats{}
	}
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.stats
}

func (c *HoppingPacketConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *HoppingPacketConn) LocalAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

func (c *HoppingPacketConn) SetDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetDeadline(t)
}

func (c *HoppingPacketConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetReadDeadline(t)
}

func (c *HoppingPacketConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetWriteDeadline(t)
}

var _ net.PacketConn = (*HoppingPacketConn)(nil)
