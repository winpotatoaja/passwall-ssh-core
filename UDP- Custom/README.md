# HTTP Custom UDP Custom — native C client

This directory contains the standalone native C implementation of HTTP Custom UDP Custom.
The Go protocol reference is retained under `reference-go/` for interoperability tests.
This project is separate from the production Passwall-SSH core and is not integrated into Passwall.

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
- Live DNS probes through the UDP association to 1.1.1.1:53, including a fragmented 1,187-byte TXT response and `google.com A` comparisons without EDNS and with EDNS but no options.
- A public UDP echo diagnostic comparing the Go reference with C using deterministic printable-ASCII payloads.
- A configurable Hysteria UDP wire-size cap for controlled fragmentation tests; zero retains the conservative default cap.
- Native Hysteria TCP forwarding on independent QUIC bidirectional streams, with bounded receive buffering, ACK-owned send buffers, and a write-side FIN API.
- Native no-auth SOCKS5 TCP CONNECT and UDP ASSOCIATE frontend, sharing one QUIC session and event loop.

## Build and test

From this directory:

    ./scripts/build-ngtcp2-gnutls.sh
    make test
    make -f quic.mk test-quic
    make -f quic-runtime.mk build-quic-handshake test-quic-transport
    make -f quic-runtime.mk build-hysteria-connect build-hello-dump build-hysteria-dns build-hysteria-tcp-echo build-hysteria-socks5 build-hysteria-socks5-check
    make -f quic-runtime.mk test-hysteria-client test-hysteria-datagram test-socks5

For the live DNS probe, set HC_UDP_SERVER, HC_UDP_PORTS, HC_UDP_USERNAME,
HC_UDP_PASSWORD, HC_UDP_ALLOW_INSECURE=true, optional HC_UDP_SNI,
HC_UDP_SEND_BPS, and HC_UDP_RECV_BPS. Then run:

    .build/udpc-hysteria-dns

The probe authenticates, opens the UDP association, validates a small DNS A
warm-up and a TXT response for google.com larger than 1,176 bytes, then tests
google.com A queries without EDNS and with EDNS but no options. Both queries
must return a matching DNS transaction ID and RCODE. The probe does not print
credentials. The receive API returns owned host/data buffers; callers must
release them with udpc_udp_datagram_free().

Do not use EDNS Padding on the plain UDP/53 DNS test path. RFC 7830 section 6
says DNS EDNS Padding MUST NOT be used when the DNS transport is not encrypted.
The earlier 1,000-byte and 1,300-byte padding probes were sent to a plaintext
DNS resolver and timed out under both Go and C; those outcomes are invalid
evidence about Hysteria fragmentation. See
https://www.rfc-editor.org/rfc/rfc7830.html.

## What Stage 7 proves — and does not prove

The C SOCKS5 frontend supports no-auth TCP CONNECT and one active UDP ASSOCIATE
per QUIC client. TCP peers use separate Hysteria bidirectional streams, while
UDP packets use QUIC DATAGRAM. The local UDP relay binds to the TCP connection's
local interface and accepts only a client source IP matching the SOCKS5 control
peer. SOCKS5 UDP fragmentation (FRAG != 0) is rejected. The live CI probe checks
an HTTP HEAD request to example.com:80 and DNS A lookup through 1.1.1.1:53.
It does not yet prove NTP/STUN interoperability, high concurrency, throughput,
or long-duration stability.

## Stage 8 — OpenWrt MT7621 cross-build

The `.github/workflows/httpcustom-udp-c-build.yml` workflow uses the
official OpenWrt 24.10.6 SDK for `ramips/mt7621` (`mipsel_24kc`). It builds the
target GnuTLS and OpenSSL development dependencies, compiles pinned ngtcp2
1.7.0 with its GnuTLS crypto backend, then cross-compiles the native C SOCKS5
frontend. The workflow verifies the resulting ELF architecture and dynamic
dependencies and publishes the binary as a CI artifact.

The build also emits an installable `udp-custom` IPK.
The package includes the pinned ngtcp2 1.7.0 GnuTLS backend shared libraries
and declares OpenWrt `libgnutls` and `libopenssl` runtime dependencies.
The workflow checks the IPK archive/control metadata and runs the compiled
MIPS binary under QEMU user-mode against the live test endpoint via both
SOCKS5 TCP CONNECT and UDP ASSOCIATE. QEMU success is emulated runtime evidence,
not a physical MT7621 router test.

For a local SDK build, extract the matching official SDK and run:

    OPENWRT_SDK_ROOT=/path/to/openwrt-sdk-24.10.6-ramips-mt7621 \\
      ./scripts/build-openwrt-mt7621.sh

This is a cross-compilation check only. It does not execute the binary on
MT7621 hardware, prove the runtime libraries are installed on a router, or
replace physical-router validation. No Passwall integration is made here.

## Previous UDP stage — scope

A successful live DNS run proves one real Hysteria UDP DATAGRAM round-trip
through the selected FastSSH endpoint, including authentication, association,
SessionID matching, and DNS response validation. It does not prove general
UDP interoperability for every destination, larger inbound fragmentation from the live peer, TCP forwarding, SOCKS5 operation, throughput, or
long-duration stability.

## Receive-window and abort-recovery validation

The tested x86_64 build includes the following changes:

- Client-advertised receive window for locally initiated bidirectional TCP
  streams: 1 MiB.
- Connection-level receive window: 4 MiB.
- Application receive-buffer limits matched to 1 MiB per stream and 4 MiB total.
- ngtcp2 receive-window auto-tuning remains disabled for this fixed-window test.
- TCP stream receive buffering uses a read offset and compacts only when required.
- When a SOCKS client aborts a download, unread bytes already transferred into
  the application-owned stream buffer are accounted for and returned as
  connection-level flow-control credit before the stream state is released.
- The runtime diagnostic `quic_abandoned_rx_bytes` reports bytes discarded
  during aborted streams.

### OpenWrt x86_64 runtime evidence

Testing was performed on OpenWrt 25.12.5 x86_64 using FastSSH Account A and
the same 10 MiB download endpoint:

- Single-stream throughput reached approximately 1.27 MB/s (about 10.2 Mbps).
- Ten sequential 10 MiB downloads completed in one process (100 MiB total),
  averaging approximately 9.5 Mbps. All ten transfers succeeded and final
  diagnostics reported zero active TCP streams and empty receive/pending buffers.
- The abort-recovery endurance test completed three rounds, each with five
  intentional 3-second aborts followed by one complete 10 MiB recovery
  download. All 15 aborts and all three recovery downloads behaved as expected.
- Final endurance diagnostics reported zero active streams, zero QUIC receive
  buffer, zero pending SOCKS bytes, and matching received/read/abandoned byte
  accounting.

These are runtime results for the tested x86_64 device and FastSSH endpoint.
They do not establish physical MT7621 performance or compatibility. JantitVPN
Account B also showed substantially lower throughput to the same mirror during
a separate test; that result is treated as an endpoint/path performance
difference, not evidence of a C build or protocol failure.

## Remaining work

- Outbound client-to-server Hysteria fragmentation is live-verified for a
900-byte UDP Echo payload forced into two fragments. NTP/STUN tests remain pending.
- C TCP forwarding and native SOCKS5 TCP CONNECT/UDP ASSOCIATE have live CI
coverage. IPv6 local UDP relay and broader multi-peer concurrency remain to be
validated.
- The receive-window and abort-recovery changes passed the described x86_64
runtime tests; these results do not replace OpenWrt MT7621 cross-build checks
or physical-router runtime validation.
- Physical MT7621 tests remain pending.

Do not deploy this stage into Passwall or replace the Go prototype.


## Public UDP Echo fragmentation diagnostic

The workflow also uses the Nordic Developer Academy public UDP echo service:

    udp-echo.nordicsemi.academy:2444

The service is third-party infrastructure, not a project-owned server. Its published
server implementation reads at most 1,024 bytes per received UDP datagram and
decodes the message as UTF-8 before echoing it with a timestamp and a
`Message: ` prefix. Therefore these probes use printable ASCII only and a
900-byte maximum request payload. They validate the echoed suffix rather than
expecting the entire response to equal the original request.

The Go reference sends 64-byte and 900-byte payloads using its normal packet
budget. The C diagnostic sends the same deterministic payloads, but caps each
Hysteria UDP wire fragment at 500 bytes. This intentionally forces the 900-byte
C request into two Hysteria fragments while the 64-byte C request stays
unfragmented. A response containing the exact 900-byte payload is evidence
that the server accepted and reassembled the two-fragment C message before
forwarding it to the echo service.

This third-party test has no server-side packet capture or logs available to
us. A timeout is inconclusive if the public service or the route to it is
unavailable; it is not, by itself, proof of a C fragmentation defect.
