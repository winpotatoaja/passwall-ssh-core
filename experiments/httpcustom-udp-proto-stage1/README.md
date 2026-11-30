# HTTP Custom UDP Custom – protocol and transport foundation

This isolated Go prototype is based on reverse-engineering observations from HTTP Custom 8.1.5's native libaio.so. It does not modify the production Passwall SSH core.

## Implemented

- Native ClientHello encoder recovered from the HTTP Custom 8.1.5 `cs.clientRequest` type metadata: version, SendBPS, RecvBPS, UserLen, AuthLen, User bytes, Auth bytes. Both lengths precede both payloads.
- Optional stock single-AuthLen Hysteria comparison encoder; it is not the native HTTP Custom request.
- UDP association request/response codecs.
- Hysteria-style UDP datagram codec.
- XPlus salt + SHA-256 XOR wrapping.
- Random initial UDP hop index followed by sequential round-robin sends.
- Receive-side source-port lookup retained for hop-index diagnostics, while `ReadFrom` consistently reports the logical QUIC peer used by `Dial`.
- HoppingPacketConn implementing net.PacketConn over one local UDP socket.
- Host resolution, port-list/range expansion, and local UDP socket binding.
- TLS settings observed in the native client: TLS 1.3 minimum, ALPN h3, manual SNI or Auto SNI fallback to server host, and explicit allow-insecure flag.
- Native bandwidth conversion behavior.
- QUIC client connection using the pinned Apernet quic-go fork.
- TLS handshake, control stream ClientHello / ServerHello authentication, and UDP association creation.
- Single, unfragmented UDP datagram send/receive using QUIC DATAGRAM.
- Bounded stream deadlines for authentication and UDP association setup.
- Truncated UDP packets shorter than the 16-byte XPlus salt are discarded before reaching quic-go.
- Inbound packet diagnostics inspect the post-XPlus QUIC header form, fixed bit, version, and connection-ID lengths. This is structural telemetry only, not cryptographic packet validation.
- QUIC qlog tracing can be emitted to a GitHub Actions artifact to inspect packet acceptance, ACKs, stream events, and connection-close reasons. qlog contains transport metadata, not account credentials or stream payload contents.

## Not implemented / not proven

- SOCKS5 UDP ASSOCIATE listener and DNS/application traffic relay.
- Native UDP fragmentation and reassembly; current send/receive path supports only unfragmented datagrams.
- Reconnection, full receive-window/MTU-discovery parity, and native congestion-control parity.
- Live interoperability with a FastSSH endpoint.

HoppingPacketConn is ready to be supplied as a net.PacketConn to a compatible QUIC transport. It selects physical UDP destination ports and applies XPlus outside the QUIC packets. Replies from changing physical source ports are exposed to QUIC as one stable logical peer; the physical source port and hop index are retained only for diagnostics.

## QUIC dependency compatibility

The analyzed HTTP Custom binary reports github.com/apernet/quic-go v0.59.1-0.20260425001925-6c6cc9bcb716. The exact dependency commit declares `go 1.24` in its go.mod; Go 1.24 is the minimum toolchain, while Go 1.26.8 is the compiler version recorded in the analyzed binary. This prototype pins that exact Apernet fork. The current local environment has Go 1.23.2, so it cannot compile this stage without a newer toolchain.

## Native bandwidth behavior

The native integer fallback multiplies UpMbps and DownMbps by 100000 to obtain B/s. The text parser uses binary K/M/G/T multipliers and divides by 8 when the suffix ends with lowercase b. ClientConfig.Fill() sets numeric fallbacks to 100 when the corresponding text and numeric values are both unset. This behavior is preserved rather than reinterpreting the names as standard decimal Mbps conversion.

## Current validation status

The qlog from runs #17 and #19 shows QUIC v1, TLS 1.3, ALPN `h3`, and a server ACK for the client control-stream packet, but no ServerHello. Run #18 tested a client FIN after ClientHello; the server then closed the QUIC connection with application error 1 (`protocol error`), so FIN remains disabled.

Raw native `libaio.so` analysis now recovers the Go function table and the actual control-stream call path: `ClientSession.StartConfig` → `StartClientContextWithReconnectHandler` → `cs.NewClientWithContext` → `cs.(*Client).connect` → `cs.(*Client).handleControlStream`. The native function writes version byte `0x03`, then serializes a five-field `clientRequest` using `struc.PackWithOptions`. Its recovered struct layout is a 16-byte rate pair, `UserLen:uint16`, `AuthLen:uint16`, `User:[]byte`, and `Auth:[]byte`. Consequently the wire order is `Version | SendBPS | RecvBPS | UserLen | AuthLen | User | Auth`; the two length values are adjacent and precede both byte strings. The native probe now defaults to this exact layout. The stock single-AuthLen format remains selectable only as a comparison experiment.

The prior run #17 split encoder interleaved each length with its payload, so it was not the native layout. Run #19's `username:password` single-AuthLen format was also not native. The corrected native length-first format passed the live FastSSH probe in Actions run #24 (commit `63f0a536`). The job completed successfully. Its qlog shows a 45-byte client control request on stream 0, a 26-byte server response on stream 0, a 5-byte UDP-association request on stream 4, and a 7-byte server association response on stream 4. Because the probe only exits successfully after ServerHello acceptance and an accepted UDP association, this confirms authentication and association interoperability with the tested endpoint/account. The test does not yet prove actual UDP DATAGRAM payload forwarding, fragmentation/reassembly, DNS behavior, or full SOCKS5 traffic. qlog artifacts are uploaded for every run. Native disassembly notes indicate per-datagram sequential port selection from a random starting index; the timer-based hopping found in older Hysteria v1.3.5 source is not substituted for that native evidence. The DNS destination setting was removed because it is not an HTTP Custom profile field.

## FastSSH account probe

The probe reads credentials from environment variables and never prints the username or password. It performs only these checks:

1. QUIC + TLS handshake.
2. Account authentication (ServerHello accepted).
3. UDP association creation (SessionID received).

It does not invent a DNS resolver or send a test DNS query. The actual UDP destination is selected by the application traffic that uses the tunnel; it is not a fixed HTTP Custom profile field.

Example on a POSIX shell with Go 1.24 or newer:

```sh
cd experiments/httpcustom-udp-proto-stage1
export HC_UDP_SERVER=23.158.72.132
export HC_UDP_PORTS=1-65535
export HC_UDP_USERNAME='YOUR_FASTSSH_USERNAME'
printf 'FastSSH password: '
stty -echo
read -r HC_UDP_PASSWORD
stty echo
printf '\n'
export HC_UDP_PASSWORD
# Set this only when HTTP Custom uses a manual SNI value:
# export HC_UDP_SNI='your-server-name'
go run ./cmd/udpc-probe
unset HC_UDP_PASSWORD
```

Optional settings: `HC_UDP_SNI`, `HC_UDP_ALLOW_INSECURE=true`, `HC_UDP_SEND_BPS`, and `HC_UDP_RECV_BPS`. The parent probe context is 30 seconds; QUIC/authentication setup has a default 10-second timeout. `HC_UDP_ALLOW_INSECURE=true` disables TLS certificate verification. Use it only when mirroring the known-good HTTP Custom profile with **Allow Insecure** enabled; this weakens protection against server impersonation.

## GitHub Actions FastSSH test

The workflow at `.github/workflows/httpcustom-udp-fastssh-test.yml` is restricted to branch `analysis/httpcustom-udp-prototype-stage1` and runs automatically on **every push** to that branch, including source-code changes. It does not run for pushes to other branches.

Before the first run, add these repository secrets:

- `HC_UDP_USERNAME`
- `HC_UDP_PASSWORD`

Open **Settings → Secrets and variables → Actions → New repository secret** for each value. The workflow checks that both exist without printing their values. It then downloads dependencies, runs unit tests, vet and build, and runs the FastSSH probe. It never writes credentials into the repository or command-line arguments.

The workflow defaults to server `23.158.72.132` and UDP ports `1-65535`. Leave SNI empty for Auto SNI. On every branch push, the workflow sets `HC_UDP_ALLOW_INSECURE=true` to match the working HTTP Custom profile. For manual `workflow_dispatch`, the Allow Insecure input defaults to true but can be unchecked. This bypasses TLS certificate verification, so use it only for this profile that was verified to connect with the same setting. The probe does not require a DNS target. No change to `main` is needed: the push trigger is scoped to the experiment branch.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```
