# HTTP Custom UDP Custom — C port (Stage 4: Hysteria authentication and UDP association)

This branch is a staged C migration. The Go prototype remains the protocol
reference and must not be replaced until the C client passes the same live
FastSSH payload and SOCKS5 tests.

## Backend

The target is OpenWrt 24.10.x / MT7621. This port uses ngtcp2 1.7.0 with its
GnuTLS crypto helper because stock OpenSSL 3.0.x does not expose the QUIC-TLS
API expected by ngtcp2's OpenSSL backend.

## Implemented

- Native Hysteria/ePro ClientHello and ServerHello codecs.
- UDP association request/response codec.
- UDP datagram wire codec, fragmentation and bounded reassembly.
- XPlus SHA-256 XOR wrapping and sequential UDP port hopping.
- GnuTLS TLS 1.3, mandatory ALPN h3, Auto-SNI input, normal certificate
  validation, and explicit Allow Insecure behavior.
- ngtcp2 QUIC v1 client, UDP port hopping, XPlus packet wrapping, timers,
  QUIC stream receive handling, and 12-second keepalive.
- Native ClientHello on the first bidirectional stream with separate username
  and password fields.
- ServerHello acceptance check.
- A second bidirectional stream carrying the Hysteria UDP association request.
- UDP association acceptance check and SessionID extraction.

## Build and run tests on Linux

Requirements: C11 compiler, CMake, curl, pkg-config, OpenSSL libcrypto,
GnuTLS development headers and library.

    ./scripts/build-ngtcp2-gnutls.sh
    make test
    make -f quic.mk test-quic
    make -f quic-runtime.mk build-quic-handshake test-quic-transport
    make -f quic-runtime.mk build-hysteria-connect test-hysteria-client

For a live authentication and association test, set these environment
variables without putting credentials in command history:

    HC_UDP_SERVER
    HC_UDP_PORTS
    HC_UDP_USERNAME
    HC_UDP_PASSWORD
    HC_UDP_ALLOW_INSECURE=true
    HC_UDP_SNI              (optional; blank uses Auto-SNI)
    HC_UDP_SEND_BPS         (optional; default 10000000)
    HC_UDP_RECV_BPS         (optional; default 10000000)

Then run:

    .build/udpc-hysteria-connect

The command prints only the authentication result, negotiated limits,
SessionID, packet counters, and elapsed time. It does not print credentials.

## What this stage proves — and does not prove

A successful live Hysteria test proves the C client:
1. establishes QUIC v1 and TLS 1.3 with ALPN h3;
2. sends the native ClientHello framing;
3. receives an accepted ServerHello;
4. opens the Hysteria UDP association stream and receives an accepted
   association response with a SessionID.

It does not yet prove UDP DATAGRAM send/receive, large packet fragmentation
over the live server, TCP forwarding, SOCKS5 operation, or long-duration
stability.

## Remaining work

- QUIC DATAGRAM send/receive using the returned SessionID.
- Live DNS, NTP, and STUN round-trips through the C association.
- TCP Hysteria streams and bidirectional relay.
- Local SOCKS5 frontend in C.
- OpenWrt MT7621 cross-build and runtime packaging.
- Physical-router tests after CI and x86 runtime checks pass.

Do not deploy this stage into Passwall or replace the Go prototype.
