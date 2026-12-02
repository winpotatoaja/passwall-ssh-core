package udpcustom

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMarshalTCPRequestMatchesHysteriaV1ClientRequest(t *testing.T) {
	got, err := MarshalTCPRequest("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 11}
	want = append(want, []byte("example.com")...)
	want = append(want, 1, 187)
	if !bytes.Equal(got, want) {
		t.Fatalf("TCP request mismatch:\n got %v\nwant %v", got, want)
	}
}

func TestReadTCPConnectionResponse(t *testing.T) {
	message := []byte("Connected")
	packet := make([]byte, 7+len(message))
	packet[0] = 1
	binary.BigEndian.PutUint16(packet[5:7], uint16(len(message)))
	copy(packet[7:], message)

	response, err := ReadTCPConnectionResponse(bytes.NewReader(packet))
	if err != nil {
		t.Fatal(err)
	}
	if !response.Accepted || response.Message != string(message) {
		t.Fatalf("unexpected response: %+v", response)
	}
}
