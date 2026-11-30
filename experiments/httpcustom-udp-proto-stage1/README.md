# HTTP Custom UDP Custom – protocol stage 1

This is a transport-independent Go prototype built from reverse-engineering observations of HTTP Custom 8.1.5's native `libaio.so`.

## Implemented

- ClientHello serialization (version `0x03`, SendBPS, RecvBPS, username, password).
- ServerHello reader.
- UDP association request and response reader.
- UDP datagram serialization/parsing.
- XPlus salt + SHA-256 XOR obfuscation.
- Initial-random-index, sequential round-robin UDP port hopper.
- Receive-side source-port mapping to the configured hop endpoint list (one-based hop index).
- Port range/list expansion.
- Native speed conversion behavior.

## Not implemented or not proven in this stage

- QUIC/TLS connection establishment and reconnect lifecycle.
- Full UDP relay integration with a local SOCKS5 UDP associate socket.
- End-to-end receive path through QUIC and real UDP sockets.
- Fragment reassembly behavior and edge cases.
- Live FastSSH server interoperability.

## Important bandwidth behavior

The native integer fallback multiplies both upload (`UpMbps`) and download (`DownMbps`) values by `100000` to obtain B/s. The text parser uses binary K/M/G/T multipliers and divides by 8 when the suffix ends with lowercase `b`. `ClientConfig.Fill()` sets both numeric fallbacks to `100` only when the corresponding text and numeric values are unset.

This prototype preserves the observed conversion; it does not reinterpret the field names as standard decimal Mbps conversion.

## Receive-side hop mapping

The native receive wrapper extracts the UDP source port, looks it up in an integer port-to-index map, and uses the one-based index to select the configured endpoint from the ordered hop-address list. The source IP is not part of this lookup key. Unknown ports preserve the original source address and produce hop index 0. Duplicate ports use the last configured entry, matching map assignment behavior.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```

This code is an isolated research prototype. The production Passwall SSH core remains unchanged.
