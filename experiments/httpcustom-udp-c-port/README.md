# HTTP Custom UDP Custom — C port (Stage 5: QUIC DATAGRAM)

This branch is a staged C migration. The Go prototype remains the protocol
reference and must not be replaced until the C client passes the same live
FastSSH payload and SOCKS5 tests.

## Backend

The target is OpenWrt 24.10.x / MT7621. This port uses ngtcp2 1.7.0 with its
GnuTLS crypto helper because stock OpenSSL 3.0.x does not expose the QUIC-TLS
API expected by ngtcp2's OpenSSL backend.

## Implemented

- Native Hysteria/ePro ClientHello and ServerHello codecs.
- UDP association request/response codec and accepted SessionID.
- UDP DATAGRAM frame codec, fragmentation, and bounded reassembly.
- XPlus SHA-256 XOR wrapping and sequential UDP port hopping.
- GnuTLS TLS 1.3, mandatory ALPN h3, Auto-SNI input, normal certificate
  validation, and explicit Allow Insecure behavior.
- ngtcp2 QUIC v1 client, UDP port hopping, XPlus packet wrapping, timers,
  QUIC stream receive handling, and 12-second keepalive.
- Native ClientHello on the first bidirectional stream with separate username
  and password fields, followed by the second UDP association stream.
- Outbound Hysteria UDP DATAGRAM frames using the negotiated peer
  max_datagram_frame_size; large payloads are fragmented before QUIC send.
- Inbound QUIC DATAGRAM callback with a bounded queue, SessionID filtering,
  and Hysteria fragment reassembly.
- Live DNS probes through the UDP association to 8.8.8.8:53, including a 512-byte DNS payload diagnostic and a 1,177-byte fragmented request.

## Build and test

From this directory:

    ./scripts/build-ngtcp2-gnutls.sh
    make test
    make -f quic.mk test-quic
    make -f quic-runtime.mk build-quic-handshake test-quic-transport
    make -f quic-runtime.mk build-hysteria-connect build-hello-dump build-hysteria-dns
    make -f quic-runtime.mk test-hysteria-client test-hysteria-datagram

For the live DNS probe, set HC_UDP_SERVER, HC_UDP_PORTS, HC_UDP_USERNAME,
HC_UDP_PASSWORD, HC_UDP_ALLOW_INSECURE=true, optional HC_UDP_SNI,
HC_UDP_SEND_BPS, and HC_UDP_RECV_BPS. Then run:

    .build/udpc-hysteria-dns

The probe authenticates, opens the UDP association, validates a normal DNS A
round-trip, then sends a TXT query for google.com with EDNS 4096. The response
must exceed 1,176 bytes so the client must reassemble multiple inbound Hysteria
DATAGRAM fragments. It validates the DNS transaction ID, response bit, opcode,
and truncation bit. It does not print
credentials. The receive API returns owned host/data buffers; callers must
release them with udpc_udp_datagram_free().

## What Stage 5 proves — and does not prove

A successful live DNS run proves one real Hysteria UDP DATAGRAM round-trip
through the selected FastSSH endpoint, including authentication, association,
SessionID matching, and DNS response validation. It does not prove general
UDP interoperability for every destination, larger inbound fragmentation from the live peer, TCP forwarding, SOCKS5 operation, throughput, or
long-duration stability.

## Remaining work

- Outbound client-to-server Hysteria fragmentation for payloads larger than one DATAGRAM (not yet live-verified), plus NTP/STUN round-trips.
- TCP Hysteria streams and bidirectional relay.
- Local SOCKS5 frontend in C.
- OpenWrt MT7621 cross-build, runtime packaging, and x86 runtime checks.
- Physical-router tests after CI checks pass.

Do not deploy this stage into Passwall or replace the Go prototype.
