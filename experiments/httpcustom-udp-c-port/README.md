# HTTP Custom UDP Custom — C port (Stage 1)

This directory starts a C migration of the existing Go prototype. It is kept
separate from the Go reference implementation so protocol behavior can be
compared without risking the working experiment.

## Ported in this stage

- Native ClientHello encoding and ServerHello decoding.
- Hysteria v1 UDP-association request/response.
- UDP datagram wire encoding/decoding.
- Hysteria-compatible UDP fragmentation and bounded single-message reassembly.
- XPlus salt + SHA-256 XOR wrapping.
- Comma/range UDP port parsing and sequential port hopping.
- Hysteria v1 TCP request and response codecs.

The Go implementation remains the behavioral reference. These C functions are
not yet a replacement client and do not establish a network tunnel by
themselves.

## Build and test on Linux

Requirements: C11 compiler, Make, and OpenSSL development headers/library
(libcrypto).

    make clean test

The test executable covers protocol framing, TCP framing, UDP fragment
round-trip including out-of-order arrival, XPlus compatibility using a fixed
golden vector, and port-range hopping.

## What remains before a full Go-to-C replacement

The largest missing component is the QUIC/TLS 1.3 client. The current Go
version uses the Apernet quic-go fork, including QUIC DATAGRAM, bidirectional
streams, ALPN h3, TLS verification/Auto-SNI, keepalive, and connection
lifecycle. C needs a QUIC implementation with equivalent capabilities (for
example an ngtcp2-based backend and TLS crypto adapter), then the existing
hopping UDP socket, stream I/O, UDP association receive loop, SOCKS5 server,
and live checker must be connected to it.

No C QUIC backend is selected in this stage. Picking one without proving its
OpenWrt MT7621 toolchain/runtime support would create another untested path.
The Go version is retained until a C backend passes byte-for-byte protocol
checks and the same live FastSSH tests.

## Compatibility constraints

- Protocol version remains 0x03.
- Native ClientHello field order remains Version | SendBPS | RecvBPS | UserLen | AuthLen | User | Auth.
- QUIC settings still need TLS 1.3, ALPN h3, QUIC DATAGRAM, stream control, and current keepalive behavior.
- UDP port hopping advances sequentially after a chosen starting index.
- XPlus remains an outer obfuscation wrapper; it is not encryption or authentication.

Do not deploy this Stage 1 library as a router tunnel. It is a protocol-codec
port only.
