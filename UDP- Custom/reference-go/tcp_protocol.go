package udpcustom

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
)

// TCPConnectionResponse is the Hysteria v1 serverResponse returned after a
// TCP stream request. UDPSessionID is present in the wire header but is zero
// for a TCP request.
type TCPConnectionResponse struct {
	Accepted bool
	Message  string
}

// MarshalTCPRequest encodes the native Hysteria v1 clientRequest for TCP:
// UDP=false | HostLen:uint16 | Host | Port:uint16.
func MarshalTCPRequest(address string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return nil, fmt.Errorf("invalid TCP destination %q: %w", address, err)
	}
	if host == "" {
		return nil, errors.New("TCP destination host is empty")
	}
	if len(host) > math.MaxUint16 {
		return nil, fmt.Errorf("TCP destination host is too long: %d", len(host))
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid TCP destination port %q", portText)
	}

	out := make([]byte, 1+2+len(host)+2)
	out[0] = 0 // clientRequest.UDP = false
	binary.BigEndian.PutUint16(out[1:3], uint16(len(host)))
	copy(out[3:3+len(host)], host)
	binary.BigEndian.PutUint16(out[3+len(host):], uint16(port))
	return out, nil
}

// ReadTCPConnectionResponse reads the seven-byte serverResponse header used
// by Hysteria v1's TCP client, followed by its length-prefixed message.
func ReadTCPConnectionResponse(r io.Reader) (TCPConnectionResponse, error) {
	var response TCPConnectionResponse
	var header [7]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return response, fmt.Errorf("read TCP connection response header: %w", err)
	}
	if header[0] > 1 {
		return response, fmt.Errorf("invalid TCP connection response status byte %d", header[0])
	}
	response.Accepted = header[0] == 1
	messageLength := int(binary.BigEndian.Uint16(header[5:7]))
	if messageLength > 0 {
		message := make([]byte, messageLength)
		if _, err := io.ReadFull(r, message); err != nil {
			return response, fmt.Errorf("read TCP connection response message: %w", err)
		}
		response.Message = string(message)
	}
	return response, nil
}
