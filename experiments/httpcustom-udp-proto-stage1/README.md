# HTTP Custom UDP Custom – protocol stage 1

This is a transport-independent Go prototype built from reverse-engineering observations of HTTP Custom 8.1.5's native `libaio.so`.

## Implemented

- ClientHello serialization (version `0x03`, SendBPS, RecvBPS, username, password).
- ServerHello reader.
- UDP association request and response reader.
- UDP datagram serialization/parsing.
- XPlus salt + SHA-256 XOR obfuscation.
- Initial-random-index, sequential round-robin UDP port hopper.
- Port range/list expansion.
- Native speed conversion behavior.

## Not implemented or not proven in this stage

- QUIC/TLS connection establishment and reconnect lifecycle.
- Full UDP relay integration with a local SOCKS5 UDP associate socket.
- Receive-side mapping from hopped source ports back to the original logical endpoint.
- Fragment reassembly behavior and edge cases.
- Live FastSSH server interoperability.

## Important bandwidth behavior

The native integer fallback multiplies both upload (`UpMbps`) and download (`DownMbps`) values by `100000` to obtain B/s. The text parser uses binary K/M/G/T multipliers and divides by 8 when the suffix ends with lowercase `b`. `ClientConfig.Fill()` sets both numeric fallbacks to `100` only when the corresponding text and numeric values are unset.

This prototype preserves the observed conversion; it does not reinterpret the field names as standard decimal Mbps conversion.

## Build and test

```sh
go test ./...
go build ./...
```

This directory is an isolated research prototype. It does not modify the production Passwall SSH core or add an automatic GitHub Actions workflow.
