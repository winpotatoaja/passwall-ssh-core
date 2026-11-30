package udpcustom

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type shortWriter struct {
	buf strings.Builder
	max int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.buf.Write(p)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriteAllHandlesShortWrites(t *testing.T) {
	w := &shortWriter{max: 2}
	input := []byte("abcdef")
	if err := writeAll(w, input); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != string(input) {
		t.Fatalf("writeAll output = %q, want %q", got, input)
	}
}

func TestWriteAllRejectsZeroProgress(t *testing.T) {
	if err := writeAll(zeroWriter{}, []byte("x")); !errors.Is(err, errors.New("EOF")) && err == nil {
		t.Fatal("writeAll should reject a writer that makes no progress")
	}
}

func TestDialClientValidatesConfigBeforeNetwork(t *testing.T) {
	_, err := DialClient(context.Background(), ClientConfig{})
	if err == nil || !strings.Contains(err.Error(), "server host is empty") {
		t.Fatalf("DialClient with empty config error = %v", err)
	}

	_, err = DialClient(context.Background(), ClientConfig{
		ServerHost: "127.0.0.1",
		PortSpec:   "1-65535",
	})
	if err == nil || !strings.Contains(err.Error(), "username and password are required") {
		t.Fatalf("DialClient without credentials error = %v", err)
	}
}
