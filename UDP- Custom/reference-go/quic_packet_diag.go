package udpcustom

import "fmt"

// quicHeaderDiagnostic inspects only the unprotected QUIC header structure.
// It does not authenticate a packet or prove that quic-go will accept it.
type quicHeaderDiagnostic struct {
	Form               string
	FixedBit           bool
	StructurallyValid  bool
	Version            uint32
	DCIDLen            int
	SCIDLen            int
	Reason             string
}

func inspectQUICHeader(packet []byte) quicHeaderDiagnostic {
	d := quicHeaderDiagnostic{Form: "empty", Reason: "empty-packet"}
	if len(packet) == 0 {
		return d
	}

	first := packet[0]
	d.FixedBit = first&0x40 != 0
	if first&0x80 == 0 {
		d.Form = "short"
		if !d.FixedBit {
			d.Reason = "fixed-bit-clear"
			return d
		}
		d.StructurallyValid = true
		d.Reason = "short-header-fixed-bit-set"
		return d
	}

	d.Form = "long"
	if len(packet) < 6 {
		d.Reason = "truncated-long-header"
		return d
	}
	d.Version = uint32(packet[1])<<24 | uint32(packet[2])<<16 | uint32(packet[3])<<8 | uint32(packet[4])
	pos := 5
	d.DCIDLen = int(packet[pos])
	pos++
	if d.DCIDLen > 20 {
		d.Reason = "dcid-too-long"
		return d
	}
	if len(packet) < pos+d.DCIDLen+1 {
		d.Reason = "truncated-dcid"
		return d
	}
	pos += d.DCIDLen
	d.SCIDLen = int(packet[pos])
	pos++
	if d.SCIDLen > 20 {
		d.Reason = "scid-too-long"
		return d
	}
	if len(packet) < pos+d.SCIDLen {
		d.Reason = "truncated-scid"
		return d
	}
	if !d.FixedBit && d.Version != 0 {
		d.Reason = "fixed-bit-clear"
		return d
	}

	d.StructurallyValid = true
	if d.Version == 0 {
		d.Reason = "version-negotiation-candidate"
	} else {
		d.Reason = "long-header-structure-valid"
	}
	return d
}

func (d quicHeaderDiagnostic) String() string {
	if d.Form == "long" {
		return fmt.Sprintf("%s fixed=%t version=0x%08x dcid=%d scid=%d valid=%t reason=%s",
			d.Form, d.FixedBit, d.Version, d.DCIDLen, d.SCIDLen, d.StructurallyValid, d.Reason)
	}
	return fmt.Sprintf("%s fixed=%t valid=%t reason=%s",
		d.Form, d.FixedBit, d.StructurallyValid, d.Reason)
}
