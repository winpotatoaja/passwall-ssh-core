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
		plain, err := c.xplus.Open(c.readBuf[:n])
		if err != nil || len(plain) == 0 {
			continue
		}
		logicalSource, _ := c.addressMap.Resolve(source)
		if len(plain) > len(p) {
			copy(p, plain[:len(p)])
			return len(p), logicalSource, nil
		}
		copy(p, plain)
		return len(plain), logicalSource, nil
	}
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
