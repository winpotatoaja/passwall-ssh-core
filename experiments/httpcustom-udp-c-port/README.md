# HTTP Custom UDP Custom — C port (Stage 3: QUIC transport handshake)

This branch is a staged C migration. The Go prototype remains the protocol
reference and must not be replaced until the C client passes the same live
FastSSH payload and SOCKS5 tests.

## Backend decision

The target is OpenWrt 24.10.x / MT7621. Stock OpenSSL 3.0.x does not provide
the QUIC-TLS API expected by ngtcp2's OpenSSL crypto backend. OpenWrt 24.10
provides ngtcp2 1.7.0 and GnuTLS 3.8.x; ngtcp2's GnuTLS crypto helper supports
GnuTLS 3.7.5+. This branch pins ngtcp2 1.7.0 and builds the GnuTLS helper.
The OpenWrt package recipe for libngtcp2 builds the core library only, so the
crypto helper is built and installed alongside it.

## Implemented

- Native Hysteria/ePro control-message and UDP datagram codecs.
- UDP fragmentation and bounded reassembly.
- XPlus SHA-256 XOR wrapping and sequential UDP port hopping.
- GnuTLS TLS 1.3 client setup, mandatory ALPN h3, Auto-SNI input, normal
  certificate validation, and explicit Allow Insecure behavior.
- ngtcp2 client connection setup with QUIC v1, timers, UDP socket receive and
  send, XPlus wrapping/unwrapping, and source-port filtering for a configured
  UDP port range.
- A standalone udpc-quic-handshake diagnostic which reports success only
  after ngtcp2 signals the QUIC handshake complete and ALPN/certificate checks
  pass.

## Build and test on Linux

Requirements: C11 compiler, CMake, curl, pkg-config, OpenSSL libcrypto,
GnuTLS development headers and library.

    ./scripts/build-ngtcp2-gnutls.sh
    make test
    make -f quic.mk test-quic
    make -f quic-runtime.mk build-quic-handshake test-quic-transport

Run the handshake diagnostic against a test endpoint:

    .build/udpc-quic-handshake SERVER UDP_PORTS - true

Example:

    .build/udpc-quic-handshake 23.158.72.132 1-65535 - true

A blank SNI is represented by a dash; the TLS module applies Auto-SNI using
the server host. The true argument enables certificate bypass for comparison
with the known-good HTTP Custom profile. It does not disable QUIC packet
protection.

## What this proves — and what it does not

A successful diagnostic proves the C client can establish QUIC v1 with TLS
1.3 and ALPN h3 through the UDP port-hopping and XPlus wrapper. It does not
yet prove Hysteria authentication, Hysteria UDP association, DATAGRAM payload
compatibility, TCP forwarding, SOCKS5 operation, or long-duration stability.

## Remaining work

- Hysteria ClientHello / ServerHello over a bidirectional QUIC control stream.
- Open the Hysteria UDP association stream and parse its session ID.
- Implement QUIC DATAGRAM send/receive and connect it to the UDP codec and
  fragmentation layer.
- Implement Hysteria TCP streams.
- Build the local SOCKS5 frontend and on-device checker in C.
- Cross-build all C dependencies and the executable for MT7621.
- Run the existing FastSSH live tests and then validate on the physical router.

Do not deploy this stage into Passwall or replace the Go prototype.
