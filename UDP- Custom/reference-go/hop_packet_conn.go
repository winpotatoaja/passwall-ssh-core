package udpcustom

import (
	"encoding/hex"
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
	OutboundPackets           uint64
	OutboundPayloadBytes      uint64
	InboundDatagrams          uint64
	InboundWireBytes          uint64
	XPlusUnwrappedDatagrams   uint64
	DiscardedDatagrams        uint64
	InboundQUICFixedBit       uint64
	InboundQUICLongHeader     uint64
	InboundQUICShortHeader    uint64
	InboundQUICInvalidHeader  uint64
	LastOutboundDestination   string
	LastInboundSource         string
	LastInboundLogical        string
	LastInboundHopIndex       int
	LastInboundPlainBytes     int
	LastInboundQUICHeader     string
	LastInboundQUICPrefix     string
}

func (s HoppingPacketStats) String() string {
	return fmt.Sprintf(
		"tx_packets=%d tx_payload_bytes=%d last_tx=%q rx_datagrams=%d rx_wire_bytes=%d xplus_unwrapped=%d discarded=%d last_rx_source=%q last_rx_logical=%q last_rx_hop_index=%d last_rx_plain_bytes=%d rx_quic_fixed=%d rx_quic_long=%d rx_quic_short=%d rx_quic_invalid=%d last_rx_quic=%q last_rx_prefix=%q",
		s.OutboundPackets, s.OutboundPayloadBytes, s.LastOutboundDestination,
		s.InboundDatagrams, s.InboundWireBytes, s.XPlusUnwrappedDatagrams,
		s.DiscardedDatagrams, s.LastInboundSource, s.LastInboundLogical,
		s.LastInboundHopIndex, s.LastInboundPlainBytes,
		s.InboundQUICFixedBit, s.InboundQUICLongHeader, s.InboundQUICShortHeader,
		s.InboundQUICInvalidHeader, s.LastInboundQUICHeader, s.LastInboundQUICPrefix,
	)
}

// HoppingPacketConn adapts one local UDP socket to net.PacketConn. Outbound
// QUIC packets are XPlus-wrapped and sent to the next configured endpoint.
// Inbound packets are unwrapped, but are always reported to QUIC as coming
// from the same logical peer used when the QUIC connection was dialed. The
// physical source port is retained separately for hop diagnostics.
type HoppingPacketConn struct {
	conn        net.PacketConn
	hopper      *PortHopper
	addressMap  *HopAddressMap
	logicalAddr net.UDPAddr
	xplus       *XPlus

	writeMu sync.Mutex
	readMu  sync.Mutex
	readBuf []byte

	statsMu sync.Mutex
	stats   HoppingPacketStats

	outboundPortHistory      [16]int
	outboundPortHistoryCount uint64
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
	// QUIC is dialed against endpoints[0] by ListenHoppingPacketConn. Keep
	// that logical peer stable even though the underlying UDP port changes.
	logicalAddr := cloneUDPAddr(endpoints[0])

	return &HoppingPacketConn{
		conn:        conn,
		hopper:      hopper,
		addressMap:  addressMap,
		logicalAddr: logicalAddr,
		xplus:       NewXPlus(),
		readBuf:     make([]byte, maxUDPDatagramSize),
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
	historySlot := c.outboundPortHistoryCount % uint64(len(c.outboundPortHistory))
	c.outboundPortHistory[historySlot] = endpoint.Port
	c.outboundPortHistoryCount++
	c.statsMu.Unlock()

	return len(p), nil
}

// ReadFrom discards packets shorter than the XPlus salt. All accepted packets
// are returned with the stable logical peer address used by QUIC Dial. The
// actual source UDP port is recorded separately as a hop index.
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
		_, hopIndex := c.addressMap.Resolve(source)
		header := inspectQUICHeader(plain)
		prefixLen := len(plain)
		if prefixLen > 12 {
			prefixLen = 12
		}
		prefix := hex.EncodeToString(plain[:prefixLen])

		c.statsMu.Lock()
		c.stats.InboundDatagrams++
		c.stats.InboundWireBytes += uint64(n)
		c.stats.LastInboundSource = source.String()
		if openErr != nil || len(plain) == 0 {
			c.stats.DiscardedDatagrams++
			c.stats.LastInboundLogical = ""
			c.stats.LastInboundHopIndex = hopIndex
			c.stats.LastInboundPlainBytes = 0
			c.statsMu.Unlock()
			continue
		}
		c.stats.XPlusUnwrappedDatagrams++
		if header.FixedBit {
			c.stats.InboundQUICFixedBit++
		}
		if header.Form == "long" {
			c.stats.InboundQUICLongHeader++
		} else if header.Form == "short" {
			c.stats.InboundQUICShortHeader++
		}
		if !header.StructurallyValid {
			c.stats.InboundQUICInvalidHeader++
		}
		c.stats.LastInboundLogical = c.logicalAddr.String()
		c.stats.LastInboundHopIndex = hopIndex
		c.stats.LastInboundPlainBytes = len(plain)
		c.stats.LastInboundQUICHeader = header.String()
		c.stats.LastInboundQUICPrefix = prefix
		c.statsMu.Unlock()

		if len(plain) > len(p) {
			copy(p, plain[:len(p)])
			logical := cloneUDPAddr(c.logicalAddr)
			return len(p), &logical, nil
		}
		copy(p, plain)
		logical := cloneUDPAddr(c.logicalAddr)
		return len(plain), &logical, nil
	}
}

// RecentOutboundPorts returns the most recent physical destination ports in
// actual send order. The bounded history contains port numbers only.
func (c *HoppingPacketConn) RecentOutboundPorts() []int {
	if c == nil {
		return nil
	}
	c.statsMu.Lock()
	defer c.statsMu.Unlock()

	count := c.outboundPortHistoryCount
	if count > uint64(len(c.outboundPortHistory)) {
		count = uint64(len(c.outboundPortHistory))
	}
	ports := make([]int, int(count))
	start := uint64(0)
	if c.outboundPortHistoryCount > count {
		start = c.outboundPortHistoryCount - count
	}
	for i := uint64(0); i < count; i++ {
		slot := (start + i) % uint64(len(c.outboundPortHistory))
		ports[i] = c.outboundPortHistory[slot]
	}
	return ports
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
