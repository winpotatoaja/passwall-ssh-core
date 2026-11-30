package udpcustom

import (
	"testing"
	"time"
)

func TestEffectiveKeepAlivePeriodMatchesHysteriaDefault(t *testing.T) {
	tests := []struct {
		name       string
		configured time.Duration
		idle       time.Duration
		want       time.Duration
	}{
		{name: "default thirty second idle timeout", idle: 30 * time.Second, want: 12 * time.Second},
		{name: "custom idle timeout", idle: 60 * time.Second, want: 24 * time.Second},
		{name: "explicit keepalive preserved", configured: 5 * time.Second, idle: 30 * time.Second, want: 5 * time.Second},
		{name: "invalid idle timeout uses default", idle: 0, want: 12 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := effectiveKeepAlivePeriod(tt.configured, tt.idle); got != tt.want {
				t.Fatalf("effectiveKeepAlivePeriod(%s, %s) = %s, want %s", tt.configured, tt.idle, got, tt.want)
			}
		})
	}
}

import (
	"context"
	"errors"
	"io"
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
	if err := writeAll(zeroWriter{}, []byte("x")); !errors.Is(err, io.ErrShortWrite) {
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
