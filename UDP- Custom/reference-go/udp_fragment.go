package udpcustom

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

const udpFragmentAssemblyTimeout = 5 * time.Second

// FragmentUDPDatagram applies the native Hysteria v1 fragmentation rule:
// preserve the UDP message header in each fragment and divide only Data.
func FragmentUDPDatagram(message UDPDatagram, maxSize int) ([]UDPDatagram, error) {
	if maxSize <= 0 {
		return nil, fmt.Errorf("maximum datagram size must be positive: %d", maxSize)
	}
	if message.Fragments != 1 || message.Fragment != 0 {
		return nil, errors.New("only an unfragmented UDP message can be fragmented")
	}
	if len(message.Data) > math.MaxUint16 {
		return nil, fmt.Errorf("UDP payload too long: %d", len(message.Data))
	}
	headerSize := message.HeaderSize()
	if headerSize > maxSize {
		return nil, fmt.Errorf("UDP message header (%d bytes) exceeds QUIC DATAGRAM payload limit (%d bytes)", headerSize, maxSize)
	}
	if message.Size() <= maxSize {
		return []UDPDatagram{message}, nil
	}
	maxPayloadSize := maxSize - headerSize
	if maxPayloadSize <= 0 {
		return nil, errors.New("QUIC DATAGRAM payload limit leaves no room for UDP data")
	}
	fragmentCount := (len(message.Data) + maxPayloadSize - 1) / maxPayloadSize
	if fragmentCount < 2 {
		return nil, fmt.Errorf("invalid fragment count for oversized UDP message: %d", fragmentCount)
	}
	if fragmentCount > math.MaxUint8 {
		return nil, fmt.Errorf("UDP payload requires %d fragments; protocol maximum is %d", fragmentCount, math.MaxUint8)
	}
	if message.MessageID == 0 {
		id, err := NewMessageID()
		if err != nil {
			return nil, fmt.Errorf("generate fragmented UDP message ID: %w", err)
		}
		message.MessageID = id
	}

	fragments := make([]UDPDatagram, 0, fragmentCount)
	for offset, fragmentID := 0, 0; offset < len(message.Data); fragmentID++ {
		payloadSize := len(message.Data) - offset
		if payloadSize > maxPayloadSize {
			payloadSize = maxPayloadSize
		}
		fragment := message
		fragment.Fragment = uint8(fragmentID)
		fragment.Fragments = uint8(fragmentCount)
		fragment.Data = append([]byte(nil), message.Data[offset:offset+payloadSize]...)
		if fragment.Size() > maxSize {
			return nil, fmt.Errorf("internal fragmentation error: fragment size %d exceeds limit %d", fragment.Size(), maxSize)
		}
		fragments = append(fragments, fragment)
		offset += payloadSize
	}
	return fragments, nil
}

type udpFragmentAssembly struct {
	base       UDPDatagram
	parts      [][]byte
	received   int
	totalBytes int
	updatedAt  time.Time
}

// UDPDefragger reassembles one fragmented UDP message at a time, matching the
// native client's single-message defragger while bounding stale/incomplete state.
type UDPDefragger struct {
	mu      sync.Mutex
	pending *udpFragmentAssembly
}

// Feed returns the complete UDP message only when every fragment has arrived.
// A false ready result means the fragment was accepted but more are required.
func (d *UDPDefragger) Feed(message UDPDatagram) (complete UDPDatagram, ready bool, err error) {
	if message.Fragments == 0 {
		return UDPDatagram{}, false, errors.New("fragment count must not be zero")
	}
	if message.Fragment >= message.Fragments {
		return UDPDatagram{}, false, fmt.Errorf("fragment index %d is outside fragment count %d", message.Fragment, message.Fragments)
	}
	if message.Fragments == 1 {
		return message, true, nil
	}
	if message.MessageID == 0 {
		return UDPDatagram{}, false, errors.New("fragmented UDP message ID must not be zero")
	}
	if len(message.Data) > math.MaxUint16 {
		return UDPDatagram{}, false, fmt.Errorf("UDP fragment payload too long: %d", len(message.Data))
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.pending != nil && now.Sub(d.pending.updatedAt) > udpFragmentAssemblyTimeout {
		d.pending = nil
	}
	if d.pending == nil ||
		d.pending.base.SessionID != message.SessionID ||
		d.pending.base.Host != message.Host ||
		d.pending.base.Port != message.Port ||
		d.pending.base.MessageID != message.MessageID ||
		d.pending.base.Fragments != message.Fragments {
		base := message
		base.Data = nil
		d.pending = &udpFragmentAssembly{
			base:      base,
			parts:     make([][]byte, int(message.Fragments)),
			updatedAt: now,
		}
	}

	assembly := d.pending
	assembly.updatedAt = now
	index := int(message.Fragment)
	if assembly.parts[index] != nil {
		return UDPDatagram{}, false, nil
	}
	if len(message.Data) > math.MaxUint16-assembly.totalBytes {
		d.pending = nil
		return UDPDatagram{}, false, errors.New("reassembled UDP payload exceeds 65535 bytes")
	}
	assembly.parts[index] = append([]byte(nil), message.Data...)
	assembly.received++
	assembly.totalBytes += len(message.Data)
	if assembly.received != len(assembly.parts) {
		return UDPDatagram{}, false, nil
	}

	complete = assembly.base
	complete.Data = make([]byte, 0, assembly.totalBytes)
	for _, part := range assembly.parts {
		if part == nil {
			d.pending = nil
			return UDPDatagram{}, false, errors.New("fragment assembly is incomplete")
		}
		complete.Data = append(complete.Data, part...)
	}
	complete.Fragment = 0
	complete.Fragments = 1
	d.pending = nil
	return complete, true, nil
}
