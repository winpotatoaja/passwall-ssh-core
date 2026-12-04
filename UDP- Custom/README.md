# HTTP Custom UDP Custom — native C client

This directory contains the standalone native C implementation of HTTP Custom UDP Custom.
The Go protocol reference is retained under `reference-go/` for interoperability tests.
This project is separate from the production Passwall-SSH core and is not integrated into Passwall.

## Backend and build targets

The implementation uses ngtcp2 1.7.0 with its GnuTLS crypto helper because
stock OpenSSL 3.0.x does not expose the QUIC-TLS API expected by ngtcp2's
OpenSSL backend.

The repository contains build workflows for OpenWrt 24.10.6 / MT7621
(`mipsel_24kc`) and OpenWrt 25.12.5 / x86_64. The x86_64 runtime results below
are from the BenQ OpenWrt test VM. They are not a physical MT7621 pass.

## Implemented

- Native Hysteria/ePro ClientHello and ServerHello codecs.
- UDP association request/response codec and accepted SessionID.
- UDP DATAGRAM frame codec, fragmentation, and bounded reassembly.
- XPlus SHA-256 XOR wrapping and sequential UDP port hopping.
- GnuTLS TLS 1.3, mandatory ALPN h3, Auto-SNI input, normal certificate
  validation, and explicit Allow Insecure behavior.
- ngtcp2 QUIC v1 client, UDP port hopping, XPlus packet wrapping, timers,
  configurable QUIC idle timeout, and keepalive based on the negotiated
  client/server idle timeout.
- Configurable TCP receive flow control with independent per-stream and
  connection-level limits. The HTTP Custom native defaults are 16 MiB per
  stream / 40 MiB per connection; application buffers grow on demand.
- Optional Path MTU Discovery disable switch; when enabled, QUIC transmit
  packets use a conservative 1200-byte UDP payload ceiling.
- Native ClientHello on the first bidirectional stream with separate username
  and password fields, followed by the second UDP association stream.
- Outbound Hysteria UDP DATAGRAM frames using the negotiated peer
  max_datagram_frame_size; large payloads are fragmented before QUIC send.
- Inbound QUIC DATAGRAM callback with a bounded queue, SessionID filtering,
  and Hysteria fragment reassembly.
- Live DNS probes through the UDP association to 1.1.1.1:53, including a fragmented 1,187-byte TXT response and `google.com A` comparisons without EDNS and with EDNS but no options.
- A public UDP echo diagnostic comparing the Go reference with C using deterministic printable-ASCII payloads.
- A configurable Hysteria UDP wire-size cap for controlled fragmentation tests; zero retains the conservative default cap.
- Native Hysteria TCP forwarding on independent QUIC bidirectional streams,
  with bounded receive buffering and ACK-owned send buffers.
- Nonblocking TCP upload queue with per-stream and connection-wide backpressure.
  QUIC STREAM output advances one packet at a time in round-robin order so a
  stream blocked by peer flow control does not hold the shared SOCKS5 loop.
- Asynchronous TCP half-close; FIN is emitted after queued stream data has
  been accepted by ngtcp2.
- Native no-auth SOCKS5 TCP CONNECT and multi-UDP-ASSOCIATE frontend, sharing one QUIC connection and event loop.
- Up to 64 active local UDP associations, each backed by a dedicated Hysteria UDP
  request stream and server-issued SessionID. Incoming QUIC DATAGRAM frames are
  demultiplexed by SessionID; closing one SOCKS5 control connection closes only
  its matching Hysteria UDP stream.
- Bounded shared QUIC DATAGRAM receive queue with per-session fragment
  reassembly, unknown-session filtering, and queued-datagram cleanup when a
  local association closes.

### Non-blocking SOCKS5 TCP CONNECT and UDP ASSOCIATE

TCP CONNECT starts a Hysteria bidirectional stream asynchronously. UDP
ASSOCIATE now follows the same event-loop model: its local relay is prepared,
then stream-credit acquisition, request transmission, and SessionID response
processing advance across normal QUIC poll iterations. The SOCKS5 success
reply is queued only after the Hysteria server accepts the UDP association.
Timeouts, stream-credit exhaustion, and server rejection return a failure
reply and release the pending association without parking the event loop.

The QUIC connection remains owned by the single event loop. TCP CONNECT keeps
its initial request buffer alive until QUIC acknowledges it; UDP ASSOCIATE
retains its session state until the association response is accepted. The
local TCP stream and UDP association limits are 64, subject to the stream
credit granted by the remote peer.

Optional diagnostics for stream-open failures and local capacity rejection
are emitted only when the process environment contains `UDPC_DEBUG=1`.

## Build and test

From this directory:

    ./scripts/build-ngtcp2-gnutls.sh
    make test
    make -f quic.mk test-quic
    make -f quic-runtime.mk build-quic-handshake test-quic-transport
    make -f quic-runtime.mk build-hysteria-connect build-hello-dump build-hysteria-dns build-hysteria-udp-echo build-raw-udp-echo-server build-hysteria-tcp-echo build-hysteria-socks5 build-hysteria-socks5-check
    make -f quic-runtime.mk test-hysteria-client test-hysteria-datagram test-socks5

For the live DNS probe, set HC_UDP_SERVER, HC_UDP_PORTS, HC_UDP_USERNAME,
HC_UDP_PASSWORD, HC_UDP_ALLOW_INSECURE=true, optional HC_UDP_SNI,
HC_UDP_SEND_BPS, and HC_UDP_RECV_BPS. The standalone SOCKS5 runtime config
also accepts receive_window_mib (1-16, default 16),
connection_receive_window_mib (1-64, default 40; must be >= the stream
window), udp_idle_timeout_sec (30-300, default 30), and disable_pmtud
(true/false, default false). Then run:

    .build/udpc-hysteria-dns

The probe authenticates, opens the UDP association, validates a small DNS A
warm-up and a TXT response for google.com larger than 1,176 bytes, then tests
google.com A queries without EDNS and with EDNS but no options. Both queries
must return a matching DNS transaction ID and RCODE. The probe does not print
credentials. The receive API returns owned host/data buffers; callers must
release them with udpc_udp_datagram_free().

For the native C UDP echo size sweep, set the same connection variables and
build/run:

    make -f quic-runtime.mk build-hysteria-udp-echo
    .build/udpc-hysteria-udp-echo

The C probe checks 64, 128, 256, 384, 512, 700, and 900-byte payloads against
the public echo endpoint. It uses a 500-byte diagnostic fragment cap and
validates both the fragment count and the returned payload.

Do not use EDNS Padding on the plain UDP/53 DNS test path. RFC 7830 section 6
says DNS EDNS Padding MUST NOT be used when the DNS transport is not encrypted.
The earlier 1,000-byte and 1,300-byte padding probes were sent to a plaintext
DNS resolver and timed out under both Go and C; those outcomes are invalid
evidence about Hysteria fragmentation. See
https://www.rfc-editor.org/rfc/rfc7830.html.

## SOCKS5 behavior and validation scope

The C SOCKS5 frontend supports no-auth TCP CONNECT and up to 64 concurrent UDP
ASSOCIATE sessions per QUIC client. Each local association has its own UDP
relay socket, TCP control connection, Hysteria bidirectional request stream,
and server-issued SessionID. All associations share the same authenticated QUIC
connection; inbound QUIC DATAGRAM frames are routed by SessionID so simultaneous
DNS, STUN/WebRTC, and other UDP flows cannot consume one another's replies.
Closing one SOCKS5 control connection closes only its corresponding Hysteria
UDP stream and purges queued datagrams for that SessionID. The local UDP relay
binds to the TCP connection's local interface and accepts only the first UDP
client source port from the control peer's IP. SOCKS5 UDP fragmentation
(FRAG != 0) is rejected. The native live UDP integration test opens two
associations simultaneously, verifies concurrent DNS and STUN replies in
reverse receive order, then closes one association and confirms the other
continues to work.

The Go reference implementation has separate live DNS, NTP, and STUN coverage.
The native C implementation has live TCP forwarding, SOCKS5 CONNECT, UDP
fragmentation/echo, and the x86_64 throughput and abort-recovery tests described
below. Broader IPv6 relay, multi-client UDP ASSOCIATE, and physical MT7621
runtime behavior remain unverified.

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

## Receive-window and abort-recovery validation

The tested x86_64 build includes the following changes:

- Client-advertised receive window for locally initiated bidirectional TCP
  streams: 16 MiB.
- Connection-level receive window: 40 MiB.
- Application receive-buffer limits matched to 16 MiB per stream and 40 MiB total.
- ngtcp2 receive-window auto-tuning remains disabled for this fixed-window test.
- TCP stream receive buffering uses a read offset and compacts only when required.
- When a SOCKS client aborts a download, unread bytes already transferred into
  the application-owned stream buffer are accounted for and returned as
  connection-level flow-control credit before the stream state is released.
- The runtime diagnostic `quic_abandoned_rx_bytes` reports bytes discarded
  during aborted streams.

### OpenWrt x86_64 runtime evidence

Testing was performed on OpenWrt 25.12.5 x86_64 using UDP Custom account A and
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

These are runtime results for the tested x86_64 device and UDP Custom server.
They do not establish physical MT7621 performance or compatibility. JantitVPN
Account B also showed substantially lower throughput to the same mirror during
a separate test; that result is treated as an endpoint/path performance
difference, not evidence of a C build or protocol failure.

## Remaining work

- Outbound client-to-server Hysteria fragmentation is live-verified through
1,024-byte UDP Echo payloads forced into three fragments. The 950-, 1,000-,
and 1,024-byte cases all returned the exact payload in live testing. Native C
tests above 1,024 bytes are prepared for a separately controlled raw UDP echo
receiver; NTP/STUN interoperability remains outside this C-only validation.
- C TCP forwarding and native SOCKS5 TCP CONNECT/UDP ASSOCIATE have live CI
coverage. IPv6 local UDP relay and broader multi-peer concurrency remain to be
validated.
- The receive-window and abort-recovery changes passed the described x86_64
runtime tests; these results do not replace OpenWrt MT7621 cross-build checks
or physical-router runtime validation.
- Physical MT7621 tests remain pending.

Do not treat this standalone project as integrated into Passwall.


## Native C UDP Echo fragmentation diagnostic

The native C diagnostic targets the public Nordic Developer Academy UDP echo
service:

    udp-echo.nordicsemi.academy:2444

This is third-party infrastructure, not a project-owned server. Its published
server implementation reads at most 1,024 bytes per received UDP datagram and
decodes the message as UTF-8 before returning a timestamp and a
`Message: ` prefix. The diagnostic therefore uses deterministic printable
ASCII payloads and validates the echoed suffix, not the entire response.

The C-only public-endpoint size sweep sends payloads of 64, 128, 256, 384,
512, 700, 900, 950, 1,000, and 1,024 bytes. The diagnostic sets a 500-byte
Hysteria UDP wire-fragment cap, covering one-, two-, and three-fragment
datagrams. For each size, the client checks the expected fragment count and
verifies that the echo response contains the complete original payload.
The 1,024-byte case exercises the public receiver's documented maximum
receive size and requires three outbound Hysteria fragments. All ten sizes
passed the live native C sweep in GitHub Actions run 6 on 2026-12-03.

Payloads larger than 1,024 bytes are intentionally excluded from this public
endpoint test because of the server's receive limit. A 1,343-byte test requires
a separately controlled UDP echo receiver; it must not be inferred from a
DNS/EDNS Padding result.

This third-party service provides no server-side packet capture or logs. A
timeout is inconclusive if the service or route is unavailable; it is not, by
itself, proof of a C fragmentation defect.


Important variable distinction:

- `HC_UDP_SNI` is the TLS Server Name Indication sent to the Hysteria server.
  This is the value configured in the LuCI **SNI** field.
- `HC_UDP_ECHO_HOST` is only the destination host for the diagnostic UDP
  echo packet. It defaults to `udp-echo.nordicsemi.academy`; it is not a TLS
  SNI value and is not a LuCI setting. No VPS or custom echo host is needed
  for the standard public-endpoint sweep up to 1,024 bytes.
- The workflow separately tests manual SNI values `example.com`,
  `www.google.com`, and `www.cloudflare.com` with Allow Insecure enabled.
  These are diagnostic values, not recommended production SNI settings.

## Controlled raw UDP echo receiver for payloads above 1,024 bytes

The public Nordic echo service cannot validate payloads larger than its
1,024-byte receive buffer. For larger tests, the repository now includes a
small native C raw UDP echo receiver. It returns the received bytes unchanged
and **requires an IPv4 source allowlist**; it refuses to start without
`UDPC_ECHO_ALLOWED_SOURCE`, so it is not an unrestricted public reflector.

Build it on a Linux VPS that can receive UDP from the Hysteria server:

    cc -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror \
      "cmd/udpc-raw-udp-echo-server/main.c" \
      -o udpc-raw-udp-echo-server

Run it with the Hysteria server's public egress address allowed:

    UDPC_ECHO_BIND_ADDR=0.0.0.0 \
    UDPC_ECHO_ALLOWED_SOURCE=23.158.72.132 \
    UDPC_ECHO_PORT=2444 \
      ./udpc-raw-udp-echo-server

Allow inbound UDP port 2444 in the VPS firewall only from the Hysteria
server's actual egress IP. The allowed address may need adjustment if the
Hysteria server uses a different outbound/NAT address. The receiver logs
payload lengths and peer addresses, not packet contents.

To enable the extended live test in this repository, add these optional
Actions repository secrets:

- `HC_UDP_ECHO_HOST`: public IPv4 address or hostname of the controlled receiver
- `HC_UDP_ECHO_PORT`: receiver UDP port (optional; defaults to 2444)

The workflow always runs the public 64–1,024-byte sweep. When
`HC_UDP_ECHO_HOST` is configured, it additionally runs raw echo checks for
64, 512, 900, 1,024, 1,343, 1,500, and 2,048-byte payloads. The final three
sizes exercise three-, four-, and five-fragment messages without the public
service's receive-buffer limitation.
