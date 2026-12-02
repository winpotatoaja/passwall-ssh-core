package udpcustom

import (
	"bytes"
	"testing"
)

func TestFragmentUDPDatagramAndReassembleOutOfOrder(t *testing.T) {
	original := UDPDatagram{
		SessionID: 7,
		Host:      "1.2.3.4",
		Port:      53,
		MessageID: 99,
		Fragments: 1,
		Data:      []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-udp-fragment-test"),
	}
	const maxSize = 50
	fragments, err := FragmentUDPDatagram(original, maxSize)
	if err != nil {
		t.Fatal(err)
	}
	if len(fragments) != 3 {
		t.Fatalf("fragment count=%d, want 3", len(fragments))
	}
	for i, fragment := range fragments {
		if fragment.Fragment != uint8(i) || fragment.Fragments != uint8(len(fragments)) {
			t.Fatalf("fragment metadata[%d]=%d/%d", i, fragment.Fragment, fragment.Fragments)
		}
		if fragment.Size() > maxSize {
			t.Fatalf("fragment %d size=%d exceeds %d", i, fragment.Size(), maxSize)
		}
		if _, err := fragment.MarshalBinary(); err != nil {
			t.Fatalf("marshal fragment %d: %v", i, err)
		}
	}

	var defragger UDPDefragger
	order := []int{2, 0, 1}
	var got UDPDatagram
	for n, index := range order {
		assembled, ready, err := defragger.Feed(fragments[index])
		if err != nil {
			t.Fatalf("feed fragment %d: %v", index, err)
		}
		if n != len(order)-1 && ready {
			t.Fatalf("message completed after %d fragments", n+1)
		}
		if n == len(order)-1 {
			if !ready {
				t.Fatal("message did not complete after all fragments")
			}
			got = assembled
		}
	}
	if got.SessionID != original.SessionID || got.Host != original.Host ||
		got.Port != original.Port || got.MessageID != original.MessageID ||
		got.Fragment != 0 || got.Fragments != 1 || !bytes.Equal(got.Data, original.Data) {
		t.Fatalf("reassembled message mismatch")
	}
}

func TestUDPDefraggerIgnoresDuplicateFragment(t *testing.T) {
	original := UDPDatagram{SessionID: 1, Host: "1.1.1.1", Port: 53, MessageID: 12, Fragments: 1, Data: bytes.Repeat([]byte("x"), 80)}
	fragments, err := FragmentUDPDatagram(original, 50)
	if err != nil {
		t.Fatal(err)
	}
	var d UDPDefragger
	for _, index := range []int{0, 0, 1, 2} {
		assembled, ready, err := d.Feed(fragments[index])
		if err != nil {
			t.Fatal(err)
		}
		if index != 2 && ready {
			t.Fatal("duplicate fragment incorrectly completed message")
		}
		if index == 2 && (!ready || !bytes.Equal(assembled.Data, original.Data)) {
			t.Fatal("message was not reassembled after unique fragments arrived")
		}
	}
}

func TestFragmentUDPDatagramRejectsImpossibleLimits(t *testing.T) {
	message := UDPDatagram{SessionID: 1, Host: "1.2.3.4", Port: 53, Fragments: 1, Data: []byte("payload")}
	if _, err := FragmentUDPDatagram(message, 0); err == nil {
		t.Fatal("zero size limit should fail")
	}
	if _, err := FragmentUDPDatagram(message, 10); err == nil {
		t.Fatal("header larger than size limit should fail")
	}
	tooMany := message
	tooMany.Data = bytes.Repeat([]byte("x"), 256)
	if _, err := FragmentUDPDatagram(tooMany, tooMany.HeaderSize()+1); err == nil {
		t.Fatal("more than 255 fragments should fail")
	}
}

func TestUDPDefraggerRejectsInvalidFragmentMetadata(t *testing.T) {
	var d UDPDefragger
	bad := UDPDatagram{SessionID: 1, Host: "1.1.1.1", Port: 53, MessageID: 1, Fragment: 2, Fragments: 2}
	if _, _, err := d.Feed(bad); err == nil {
		t.Fatal("out-of-range fragment index should fail")
	}
	bad.Fragment = 0
	bad.MessageID = 0
	if _, _, err := d.Feed(bad); err == nil {
		t.Fatal("zero fragmented message ID should fail")
	}
}
