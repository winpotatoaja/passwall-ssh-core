# HTTP Custom UDP Custom – protocol and transport foundation

This isolated Go prototype is based on reverse-engineering observations from HTTP Custom 8.1.5's native libaio.so. It does not modify the production Passwall SSH core.

## Implemented

- ClientHello / ServerHello codecs, including separate username and password fields.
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

The latest completed diagnostic probe (run #17) shows QUIC v1 and TLS 1.3 handshake completion with negotiated ALPN `h3`. The server sends `HANDSHAKE_DONE`; the client sends the 45-byte ClientHello on bidirectional stream 0; and the server ACKs the packet carrying that stream data. However, the qlog contains no inbound STREAM frame or stream reset before the client times out after 10 seconds. This narrows the remaining issue to control-stream request/response semantics, rather than basic TLS, XPlus decoding, or QUIC packet acceptance. The next probe half-closes the control stream's sending direction after ClientHello while keeping its read direction open for ServerHello. This is an experiment to test whether the endpoint waits for request EOF; it is not yet confirmed as native HTTP Custom behavior. qlog artifacts are uploaded for every probe run. The stable logical peer behavior remains in place. Native disassembly notes indicate per-datagram sequential port selection from a random starting index; the timer-based hopping found in older Hysteria v1.3.5 source is not substituted for that native evidence. The DNS destination setting was removed because it is not an HTTP Custom profile field.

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
