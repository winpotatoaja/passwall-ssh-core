// Package udpcustom contains the first, transport-independent protocol layer for
// an independent HTTP Custom UDP Custom client.
//
// The codecs below are intentionally limited to structures confirmed during
// native-binary analysis. QUIC dialing, TLS setup, reconnect logic, and the
// end-to-end UDP receive loop are not implemented in this stage.
package udpcustom

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
)

const (
	ProtocolVersion = byte(0x03)
	XPlusSaltSize   = 16
	XPlusSecret     = "2023@ePro.Dev.Team"
)

// ClientHello mirrors the native cs.clientRequest struct recovered from
// HTTP Custom 8.1.5 libaio.so. The two length fields precede both byte slices.
type ClientHello struct {
	SendBPS uint64
	RecvBPS uint64
	User    []byte
	Auth    []byte
}

func (h ClientHello) MarshalBinary() ([]byte, error) {
	if len(h.User) > math.MaxUint16 {
		return nil, fmt.Errorf("user field too long: %d", len(h.User))
	}
	if len(h.Auth) > math.MaxUint16 {
		return nil, fmt.Errorf("auth field too long: %d", len(h.Auth))
	}

	// Native stream order:
	// Version | SendBPS | RecvBPS | UserLen | AuthLen | User | Auth
	out := make([]byte, 1+8+8+2+2+len(h.User)+len(h.Auth))
	out[0] = ProtocolVersion
	binary.BigEndian.PutUint64(out[1:9], h.SendBPS)
	binary.BigEndian.PutUint64(out[9:17], h.RecvBPS)
	binary.BigEndian.PutUint16(out[17:19], uint16(len(h.User)))
	binary.BigEndian.PutUint16(out[19:21], uint16(len(h.Auth)))
	copy(out[21:21+len(h.User)], h.User)
	copy(out[21+len(h.User):], h.Auth)
	return out, nil
}

// MarshalClientHelloAuthBinary encodes the stock single-AuthLen Hysteria
// request. It is retained only as a comparison probe; it is not the native
// HTTP Custom 8.1.5 request recovered from libaio.so.
func MarshalClientHelloAuthBinary(sendBPS, recvBPS uint64, auth []byte) ([]byte, error) {
	if len(auth) > math.MaxUint16 {
		return nil, fmt.Errorf("auth data too long: %d", len(auth))
	}
	out := make([]byte, 1+8+8+2+len(auth))
	out[0] = ProtocolVersion
	binary.BigEndian.PutUint64(out[1:9], sendBPS)
	binary.BigEndian.PutUint64(out[9:17], recvBPS)
	binary.BigEndian.PutUint16(out[17:19], uint16(len(auth)))
	copy(out[19:], auth)
	return out, nil
}

// ServerHello is the control-stream reply to ClientHello.
type ServerHello struct {
	Accepted bool
	SendBPS  uint64
	RecvBPS  uint64
	Message  string
}

func ReadServerHello(r io.Reader) (ServerHello, error) {
	var h ServerHello
	var head [19]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return h, fmt.Errorf("read server hello header: %w", err)
	}
	h.Accepted = head[0] != 0
	h.SendBPS = binary.BigEndian.Uint64(head[1:9])
	h.RecvBPS = binary.BigEndian.Uint64(head[9:17])
	msgLen := int(binary.BigEndian.Uint16(head[17:19]))
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		return h, fmt.Errorf("read server hello message: %w", err)
	}
	h.Message = string(msg)
	return h, nil
}

// UDPAssociationRequest opens the Hysteria UDP forwarding stream. The
// discovered ePro client uses an empty target host and port in this request.
func UDPAssociationRequest() []byte {
	return []byte{1, 0, 0, 0, 0}
}

// UDPAssociationResponse is returned by the server after opening the UDP
// forwarding stream.
type UDPAssociationResponse struct {
	Accepted  bool
	SessionID uint32
	Message   string
}

func ReadUDPAssociationResponse(r io.Reader) (UDPAssociationResponse, error) {
	var resp UDPAssociationResponse
	var head [7]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return resp, fmt.Errorf("read UDP association response: %w", err)
	}
	resp.Accepted = head[0] != 0
	resp.SessionID = binary.BigEndian.Uint32(head[1:5])
	msgLen := int(binary.BigEndian.Uint16(head[5:7]))
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		return resp, fmt.Errorf("read UDP association message: %w", err)
	}
	resp.Message = string(msg)
	return resp, nil
}

// UDPDatagram is one Hysteria UDP datagram carried inside QUIC DATAGRAM.
type UDPDatagram struct {
	SessionID uint32
	Host      string
	Port      uint16
	MessageID uint16
	Fragment  uint8
	Fragments uint8
	Data      []byte
}

func (p UDPDatagram) HeaderSize() int {
	return 14 + len(p.Host)
}

func (p UDPDatagram) Size() int {
	return p.HeaderSize() + len(p.Data)
}

func (p UDPDatagram) MarshalBinary() ([]byte, error) {
	if len(p.Host) > math.MaxUint16 {
		return nil, fmt.Errorf("target host too long: %d", len(p.Host))
	}
	if len(p.Data) > math.MaxUint16 {
		return nil, fmt.Errorf("UDP payload too long: %d", len(p.Data))
	}
	if p.Fragments == 0 {
		return nil, errors.New("fragment count must not be zero")
	}
	if p.Fragment >= p.Fragments {
		return nil, fmt.Errorf("fragment index %d is outside fragment count %d", p.Fragment, p.Fragments)
	}
	if p.Fragments > 1 && p.MessageID == 0 {
		return nil, errors.New("fragmented UDP message ID must not be zero")
	}
	out := make([]byte, p.Size())
	binary.BigEndian.PutUint32(out[0:4], p.SessionID)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(p.Host)))
	pos := 6
	copy(out[pos:], p.Host)
	pos += len(p.Host)
	binary.BigEndian.PutUint16(out[pos:pos+2], p.Port)
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], p.MessageID)
	pos += 2
	out[pos] = p.Fragment
	out[pos+1] = p.Fragments
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(p.Data)))
	pos += 2
	copy(out[pos:], p.Data)
	return out, nil
}

func ParseUDPDatagram(data []byte) (UDPDatagram, error) {
	var p UDPDatagram
	if len(data) < 14 {
		return p, fmt.Errorf("UDP datagram header too short: %d", len(data))
	}
	p.SessionID = binary.BigEndian.Uint32(data[0:4])
	hostLen := int(binary.BigEndian.Uint16(data[4:6]))
	pos := 6
	if len(data) < pos+hostLen+8 {
		return p, errors.New("truncated UDP datagram host/header")
	}
	p.Host = string(data[pos : pos+hostLen])
	pos += hostLen
	p.Port = binary.BigEndian.Uint16(data[pos : pos+2])
	pos += 2
	p.MessageID = binary.BigEndian.Uint16(data[pos : pos+2])
	pos += 2
	p.Fragment = data[pos]
	p.Fragments = data[pos+1]
	pos += 2
	if p.Fragments == 0 {
		return p, errors.New("fragment count must not be zero")
	}
	if p.Fragment >= p.Fragments {
		return p, fmt.Errorf("fragment index %d is outside fragment count %d", p.Fragment, p.Fragments)
	}
	if p.Fragments > 1 && p.MessageID == 0 {
		return p, errors.New("fragmented UDP message ID must not be zero")
	}
	payloadLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if len(data) != pos+payloadLen {
		return p, fmt.Errorf("UDP datagram length mismatch: declared=%d actual=%d", payloadLen, len(data)-pos)
	}
	p.Data = append([]byte(nil), data[pos:]...)
	return p, nil
}

// NewMessageID returns a non-zero random 16-bit message ID.
func NewMessageID() (uint16, error) {
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint16(b[:])
		if id != 0 {
			return id, nil
		}
	}
}

// XPlus implements the outer ePro UDP obfuscation layer: 16 random salt bytes
// followed by QUIC bytes XORed with SHA256(secret || salt), repeated.
type XPlus struct {
	Secret []byte
}

func NewXPlus() *XPlus { return &XPlus{Secret: []byte(XPlusSecret)} }

func (x *XPlus) Seal(plain []byte) ([]byte, error) {
	secret := x.Secret
	if len(secret) == 0 {
		return nil, errors.New("XPlus secret is empty")
	}
	out := make([]byte, XPlusSaltSize+len(plain))
	salt := out[:XPlusSaltSize]
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate XPlus salt: %w", err)
	}
	seed := make([]byte, 0, len(secret)+len(salt))
	seed = append(seed, secret...)
	seed = append(seed, salt...)
	mask := sha256.Sum256(seed)
	for i, b := range plain {
		out[XPlusSaltSize+i] = b ^ mask[i%len(mask)]
	}
	return out, nil
}

func (x *XPlus) Open(packet []byte) ([]byte, error) {
	if len(packet) < XPlusSaltSize {
		return nil, fmt.Errorf("XPlus packet shorter than salt: %d", len(packet))
	}
	if len(x.Secret) == 0 {
		return nil, errors.New("XPlus secret is empty")
	}
	salt := packet[:XPlusSaltSize]
	seed := make([]byte, 0, len(x.Secret)+len(salt))
	seed = append(seed, x.Secret...)
	seed = append(seed, salt...)
	mask := sha256.Sum256(seed)
	plain := make([]byte, len(packet)-XPlusSaltSize)
	for i, b := range packet[XPlusSaltSize:] {
		plain[i] = b ^ mask[i%len(mask)]
	}
	return plain, nil
}

// PortHopper selects one destination per outgoing datagram. The first index
// is supplied by the caller (the native client chooses it randomly), then the
// cursor advances sequentially and wraps around.
type PortHopper struct {
	mu    sync.Mutex
	addrs []net.UDPAddr
	index int
}

func NewPortHopper(addrs []net.UDPAddr) (*PortHopper, error) {
	if len(addrs) == 0 {
		return nil, errors.New("port list is empty")
	}
	start := mrand.Intn(len(addrs))
	return NewPortHopperAt(addrs, start)
}

func NewPortHopperAt(addrs []net.UDPAddr, start int) (*PortHopper, error) {
	if len(addrs) == 0 {
		return nil, errors.New("port list is empty")
	}
	if start < 0 || start >= len(addrs) {
		return nil, fmt.Errorf("initial hop index out of range: %d", start)
	}
	copyAddrs := make([]net.UDPAddr, len(addrs))
	for i := range addrs {
		copyAddrs[i] = cloneUDPAddr(addrs[i])
		if addrs[i].Port < 1 || addrs[i].Port > 65535 {
			return nil, fmt.Errorf("invalid UDP port at index %d: %d", i, addrs[i].Port)
		}
	}
	return &PortHopper{addrs: copyAddrs, index: start}, nil
}

func (h *PortHopper) Next() net.UDPAddr {
	h.mu.Lock()
	defer h.mu.Unlock()
	addr := cloneUDPAddr(h.addrs[h.index])
	h.index++
	if h.index == len(h.addrs) {
		h.index = 0
	}
	return addr
}

// ParsePortSpec expands comma-separated ports and inclusive ranges.
func ParsePortSpec(spec string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty port item")
		}
		rangeParts := strings.Split(part, "-")
		if len(rangeParts) > 2 {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
		if err != nil || start < 1 || start > 65535 {
			return nil, fmt.Errorf("invalid UDP port %q", rangeParts[0])
		}
		end := start
		if len(rangeParts) == 2 {
			end, err = strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil || end < start || end > 65535 {
				return nil, fmt.Errorf("invalid UDP port range %q", part)
			}
		}
		for p := start; p <= end; p++ {
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// NumericSpeedBPS mirrors the native integer fallback: value * 100,000.
func NumericSpeedBPS(value uint64) (uint64, error) {
	const multiplier = uint64(100_000)
	if value > math.MaxUint64/multiplier {
		return 0, errors.New("numeric speed overflows uint64")
	}
	return value * multiplier, nil
}

// ParseSpeedBPS mirrors the native string speed parser for integer values with
// optional binary K/M/G/T units and an optional lowercase 'b' bit suffix.
func ParseSpeedBPS(value string) (uint64, error) {
	if value == "" {
		return 0, errors.New("empty speed")
	}
	bits := strings.HasSuffix(value, "b")
	if bits {
		value = strings.TrimSuffix(value, "b")
	}
	if value == "" {
		return 0, errors.New("missing speed number")
	}

	multiplier := uint64(1)
	last := value[len(value)-1]
	switch last {
	case 'K':
		multiplier = 1 << 10
		value = value[:len(value)-1]
	case 'M':
		multiplier = 1 << 20
		value = value[:len(value)-1]
	case 'G':
		multiplier = 1 << 30
		value = value[:len(value)-1]
	case 'T':
		multiplier = 1 << 40
		value = value[:len(value)-1]
	}
	if value == "" {
		return 0, errors.New("missing speed number")
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid speed %q: %w", value, err)
	}
	if n > math.MaxUint64/multiplier {
		return 0, errors.New("speed overflows uint64")
	}
	bps := n * multiplier
	if bits {
		bps /= 8
	}
	return bps, nil
}
