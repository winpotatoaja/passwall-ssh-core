package udpcustom

import (
	"crypto/tls"
	"reflect"
	"testing"
)

func TestNewTLSConfigAutoSNI(t *testing.T) {
	got, err := NewTLSConfig("udp-custom.example", "", false)
	if err != nil { t.Fatal(err) }
	if got.ServerName != "udp-custom.example" { t.Fatalf("ServerName=%q", got.ServerName) }
	if got.MinVersion != tls.VersionTLS13 { t.Fatalf("MinVersion=%#x", got.MinVersion) }
	if !reflect.DeepEqual(got.NextProtos, []string{"h3"}) { t.Fatalf("NextProtos=%v", got.NextProtos) }
	if got.InsecureSkipVerify { t.Fatal("verification unexpectedly disabled") }
}

func TestNewTLSConfigManualSNIAndAllowInsecure(t *testing.T) {
	got, err := NewTLSConfig("udp-custom.example", "cdn.example", true)
	if err != nil { t.Fatal(err) }
	if got.ServerName != "cdn.example" { t.Fatalf("ServerName=%q", got.ServerName) }
	if !got.InsecureSkipVerify { t.Fatal("expected explicit allow-insecure flag") }
}

func TestNewTLSConfigEmptyHost(t *testing.T) {
	if _, err := NewTLSConfig(" ", "", false); err == nil { t.Fatal("expected empty host error") }
}
