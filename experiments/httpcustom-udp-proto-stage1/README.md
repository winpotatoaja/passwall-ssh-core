# HTTP Custom UDP Custom – protocol and transport foundation

This isolated Go prototype is based on reverse-engineering observations from HTTP Custom 8.1.5's native libaio.so. It does not modify the production Passwall SSH core.

## Implemented

- ClientHello / ServerHello codecs, including separate username and password fields.
- UDP association request/response codecs.
- Hysteria-style UDP datagram codec.
- XPlus salt + SHA-256 XOR wrapping.
- Random initial UDP hop index followed by sequential round-robin sends.
- Receive-side source-port-to-endpoint mapping (one-based hop index).
- HoppingPacketConn implementing net.PacketConn over one local UDP socket.
- Host resolution, port-list/range expansion, and local UDP socket binding.
- TLS settings observed in the native client: TLS 1.3 minimum, ALPN h3, manual SNI or Auto SNI fallback to server host, and explicit allow-insecure flag.
- Native bandwidth conversion behavior.

## Not implemented / not proven

- QUIC connection establishment and Hysteria control-stream lifecycle.
- SOCKS5 UDP ASSOCIATE relay and DNS/application traffic relay.
- UDP fragment reassembly and all edge cases.
- Reconnection, idle timeout, receive-window and MTU-discovery parity.
- Live interoperability with a FastSSH endpoint.

HoppingPacketConn is ready to be supplied as a net.PacketConn to a compatible QUIC transport. It selects physical UDP destination ports and applies XPlus outside the QUIC packets, while exposing the logical hop endpoint on receive.

## QUIC dependency compatibility

The analyzed HTTP Custom binary reports github.com/apernet/quic-go v0.59.1-0.20260425001925-6c6cc9bcb716 and was built with Go 1.26.8. This prototype intentionally does not add a different quic-go version or claim an unverified QUIC handshake. The local build environment used for this stage is Go 1.23.2.

## Native bandwidth behavior

The native integer fallback multiplies UpMbps and DownMbps by 100000 to obtain B/s. The text parser uses binary K/M/G/T multipliers and divides by 8 when the suffix ends with lowercase b. ClientConfig.Fill() sets numeric fallbacks to 100 when the corresponding text and numeric values are both unset. This behavior is preserved rather than reinterpreting the names as standard decimal Mbps conversion.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```
