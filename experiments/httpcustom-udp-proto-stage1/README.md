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

The source and tests were added against the public API signatures from the pinned Apernet quic-go commit. The first GitHub Actions run reached the compile/test step but failed because the root `go.sum` lacked checksums for QUIC's transitive dependencies (`x/crypto`, `x/net`, and `x/sys`). Those checksums have been added. A new branch-only run has been queued; a successful CI build and live FastSSH handshake are still required before claiming interoperability.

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

Optional settings: `HC_UDP_SNI`, `HC_UDP_ALLOW_INSECURE=true`, `HC_UDP_DNS_TARGET=1.1.1.1:53`, `HC_UDP_SEND_BPS`, and `HC_UDP_RECV_BPS`. The parent probe context is 30 seconds; the QUIC/authentication setup has a default 10-second timeout, and the DNS reply wait is 7 seconds. Do not enable `HC_UDP_ALLOW_INSECURE` unless the working HTTP Custom profile explicitly disables certificate verification.

## GitHub Actions FastSSH test

A separate workflow was added at `.github/workflows/httpcustom-udp-fastssh-test.yml`. It is restricted to this experiment branch. Because GitHub requires a `workflow_dispatch` workflow to also exist on the default branch, this workflow additionally uses a dedicated path-filtered push trigger so `main` does not need any changes. Ordinary source-code commits do not start the test.

Before running it, add these repository secrets:

- `HC_UDP_USERNAME`
- `HC_UDP_PASSWORD`

Open **Settings → Secrets and variables → Actions → New repository secret** for each value. The workflow checks that both exist without printing their values. It then builds/tests the Go package and runs the FastSSH probe. It never writes credentials into the repository or command-line arguments.

After adding the two secrets, start a run by editing `.github/fastssh-test-trigger.txt` on branch `analysis/httpcustom-udp-prototype-stage1` (change its text) and committing that edit. Only changes to this dedicated trigger file start the test; normal code commits do not. The workflow uses server `23.158.72.132` and UDP ports `1-65535` by default. Leave SNI empty for Auto SNI. Only enable certificate bypass when the working HTTP Custom profile also explicitly disables verification. The `workflow_dispatch` trigger remains configured for future use if this workflow is ever added to the default branch, but no change to `main` is required for the branch-only trigger.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```
