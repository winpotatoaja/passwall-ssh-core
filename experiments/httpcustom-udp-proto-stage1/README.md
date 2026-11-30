# HTTP Custom UDP Custom – protocol and transport foundation

This isolated Go prototype is based on reverse-engineering observations from HTTP Custom 8.1.5's native libaio.so. It does not modify the production Passwall SSH core.

## Implemented

- ClientHello / ServerHello codecs, including separate username and password fields.
- UDP association request/response codecs.
- Hysteria-style UDP datagram codec.
- XPlus salt + SHA-256 XOR wrapping.
- Random initial UDP hop index followed by sequential round-robin sends.
- Receive-side source-port-to-endpoint mapping (one-based hop index).
- HoppingPacketConn implementing net.PacketConn over one local UDP socket.
- Host resolution, port-list/range expansion, and local UDP socket binding.
- TLS settings observed in the native client: TLS 1.3 minimum, ALPN h3, manual SNI or Auto SNI fallback to server host, and explicit allow-insecure flag.
- Native bandwidth conversion behavior.
- QUIC client connection using the pinned Apernet quic-go fork.
- TLS handshake, control stream ClientHello / ServerHello authentication, and UDP association creation.
- Single, unfragmented UDP datagram send/receive using QUIC DATAGRAM.
- Bounded stream deadlines for authentication and UDP association setup.
- Truncated UDP packets shorter than the 16-byte XPlus salt are discarded before reaching quic-go. Packets with a complete salt are decrypted and then validated by QUIC.

## Not implemented / not proven

- SOCKS5 UDP ASSOCIATE listener and DNS/application traffic relay.
- Native UDP fragmentation and reassembly; current send/receive path supports only unfragmented datagrams.
- Reconnection, full receive-window/MTU-discovery parity, and native congestion-control parity.
- Live interoperability with a FastSSH endpoint.

HoppingPacketConn is ready to be supplied as a net.PacketConn to a compatible QUIC transport. It selects physical UDP destination ports and applies XPlus outside the QUIC packets, while exposing the logical hop endpoint on receive.

## QUIC dependency compatibility

The analyzed HTTP Custom binary reports github.com/apernet/quic-go v0.59.1-0.20260425001925-6c6cc9bcb716. The exact dependency commit declares `go 1.24` in its go.mod; Go 1.24 is the minimum toolchain, while Go 1.26.8 is the compiler version recorded in the analyzed binary. This prototype pins that exact Apernet fork. The current local environment has Go 1.23.2, so it cannot compile this stage without a newer toolchain.

## Native bandwidth behavior

The native integer fallback multiplies UpMbps and DownMbps by 100000 to obtain B/s. The text parser uses binary K/M/G/T multipliers and divides by 8 when the suffix ends with lowercase b. ClientConfig.Fill() sets numeric fallbacks to 100 when the corresponding text and numeric values are both unset. This behavior is preserved rather than reinterpreting the names as standard decimal Mbps conversion.

## Current validation status

The latest CI run passed `go test -race ./...`, `go vet ./...`, and `go build ./...`. The first live probe then reached the QUIC TLS handshake but was rejected because certificate verification was enabled. The known-good HTTP Custom profile has **Allow Insecure** checked, so the automatic push workflow now mirrors that setting. A successful FastSSH authentication and UDP relay test are still required before claiming interoperability.

## FastSSH account probe

The probe reads credentials from environment variables and never prints the username or password. It performs these checks in order:

1. QUIC + TLS handshake.
2. Account authentication (ServerHello accepted).
3. UDP association creation (SessionID received).
4. An unfragmented DNS A query to `1.1.1.1:53`, then validates the returned DNS response.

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

Optional settings: `HC_UDP_SNI`, `HC_UDP_ALLOW_INSECURE=true`, `HC_UDP_DNS_TARGET=1.1.1.1:53`, `HC_UDP_SEND_BPS`, and `HC_UDP_RECV_BPS`. The parent probe context is 30 seconds; the QUIC/authentication setup has a default 10-second timeout, and the DNS reply wait is 7 seconds. `HC_UDP_ALLOW_INSECURE=true` disables TLS certificate verification. Use it only when mirroring the known-good HTTP Custom profile with **Allow Insecure** enabled; this weakens protection against server impersonation.

## GitHub Actions FastSSH test

The workflow at `.github/workflows/httpcustom-udp-fastssh-test.yml` is restricted to branch `analysis/httpcustom-udp-prototype-stage1` and runs automatically on **every push** to that branch, including source-code changes. It does not run for pushes to other branches.

Before the first run, add these repository secrets:

- `HC_UDP_USERNAME`
- `HC_UDP_PASSWORD`

Open **Settings → Secrets and variables → Actions → New repository secret** for each value. The workflow checks that both exist without printing their values. It then downloads dependencies, runs unit tests, vet and build, and runs the FastSSH probe. It never writes credentials into the repository or command-line arguments.

The workflow defaults to server `23.158.72.132` and UDP ports `1-65535`. Leave SNI empty for Auto SNI. On every branch push, the workflow sets `HC_UDP_ALLOW_INSECURE=true` to match the working HTTP Custom profile. For manual `workflow_dispatch`, the Allow Insecure input defaults to true but can be unchecked. This bypasses TLS certificate verification, so use it only for this profile that was verified to connect with the same setting. No change to `main` is needed: the push trigger is scoped to the experiment branch.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```
