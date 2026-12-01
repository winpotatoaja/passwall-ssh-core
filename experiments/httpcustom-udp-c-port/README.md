# HTTP Custom UDP Custom — C port (Stage 2: QUIC TLS backend)

This stage selects and integrates the TLS backend needed by a native C QUIC
client. It does not yet establish a QUIC session or replace the Go service.

## Backend decision

The target is OpenWrt 24.10.x / MT7621. Its OpenSSL 3.0.x package is not the
QUIC-TLS API expected by the ngtcp2 OpenSSL backend. The OpenWrt 24.10 package
feed provides ngtcp2 1.7.0 and GnuTLS 3.8.x. ngtcp2 1.7.0 supports the GnuTLS
3.7.5+ crypto helper; its CMake build can produce
libngtcp2_crypto_gnutls.

This branch therefore pins ngtcp2 1.7.0 and uses GnuTLS. The helper library is
built locally rather than assuming that the stock OpenWrt libngtcp2 package
includes it: the 24.10 package recipe builds only the ngtcp2 core library.
The helper build is configured with ENABLE_GNUTLS=ON and OpenSSL disabled.

## Implemented in this stage

- GnuTLS client context and certificate credentials.
- TLS 1.3-only priority.
- Mandatory ALPN h3.
- Auto-SNI input: callers pass the server hostname when manual SNI is blank.
- IP-literal handling: IP addresses are not sent as DNS SNI names.
- Normal certificate verification against system CA trust.
- Explicit Allow Insecure mode that skips certificate verification only.
- ngtcp2 GnuTLS crypto hook registration and connection binding API.
- Post-handshake ALPN and certificate verification check.

## Build the pinned QUIC dependencies and run the C test

Requirements: C compiler, CMake, curl, pkg-config, GnuTLS development headers
and library.

    ./scripts/build-ngtcp2-gnutls.sh
    make -f quic.mk test-quic

The script verifies the pinned ngtcp2 1.7.0 archive hash before building it.

## Not implemented yet

- The ngtcp2 UDP event loop and socket/port-hopping adapter.
- The QUIC Initial/Handshake packet state machine.
- Hysteria ClientHello/ServerHello over the control stream.
- Hysteria UDP association stream and QUIC DATAGRAM send/receive.
- Hysteria TCP stream open/relay.
- SOCKS5 listener and on-device test utility.
- OpenWrt MT7621 cross-build, IPK packaging, and physical-router validation.

Until those pieces are implemented and the same FastSSH live tests pass, the
Go version remains the reference and deployable prototype. Do not use this
Stage 2 TLS module as a standalone tunnel.
