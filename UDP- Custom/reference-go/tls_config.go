package udpcustom

import (
	"crypto/tls"
	"errors"
	"strings"
)

// NewTLSConfig reproduces the ePro UDP Custom TLS settings. A blank manual
// serverName falls back to serverHost (Auto SNI). Certificate verification
// remains enabled unless allowInsecure is explicitly true.
func NewTLSConfig(serverHost, serverName string, allowInsecure bool) (*tls.Config, error) {
	host := strings.TrimSpace(serverHost)
	if host == "" { return nil, errors.New("server host is empty") }
	sni := strings.TrimSpace(serverName)
	if sni == "" { sni = host }
	if sni == "" { return nil, errors.New("TLS server name is empty") }
	return &tls.Config{
		ServerName:sni,
		NextProtos:[]string{"h3"},
		MinVersion:tls.VersionTLS13,
		InsecureSkipVerify:allowInsecure,
	}, nil
}
