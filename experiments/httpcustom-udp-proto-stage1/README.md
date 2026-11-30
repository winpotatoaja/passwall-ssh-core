# HTTP Custom UDP Custom — protocol and transport foundation

This isolated Go prototype reimplements the UDP Custom transport behavior recovered from HTTP Custom 8.1.5's native `libaio.so`. It is an experiment and does not modify the production Passwall SSH core.

## Implemented

- Native ClientHello wire layout recovered from the `cs.clientRequest` type metadata: `Version | SendBPS | RecvBPS | UserLen | AuthLen | User | Auth`. Both 16-bit lengths precede both byte strings.
- ServerHello and UDP association request/response codecs.
- Hysteria v1-style UDP datagram wire format, including SessionID, host, port, message ID, fragment index/count, and payload length.
- UDP fragmentation and reassembly. Sending first attempts one QUIC DATAGRAM; when quic-go reports it is too large, the client fragments the UDP message. A conservative 64-byte allowance is reserved for the enclosing QUIC packet header, packet number, and AEAD overhead.
- A bounded receive-side fragment assembler that returns a UDP message only after all its fragments arrive.
- XPlus salt + SHA-256 XOR wrapping.
- One local UDP socket with a random initial hop index and sequential per-packet port rotation, wrapping at the end of the configured port list.
- Bounded metadata-only history of recent physical outbound hop ports; it records port numbers, not packet contents or credentials.
- Receive-side source-port lookup retained for hop diagnostics, while `ReadFrom` consistently reports the logical QUIC peer used by `Dial`.
- Host resolution, UDP port-list/range expansion, and local socket binding.
- TLS 1.3 minimum, ALPN `h3`, manual SNI or Auto SNI fallback to the server host, and explicit Allow Insecure handling.
- Native bandwidth conversion behavior.
- QUIC client pinned to the exact Apernet quic-go fork reported by the analyzed application.
- QUIC/TLS handshake, native control-stream authentication, and UDP association creation.
- QUIC DATAGRAM send/receive with live DNS payload probes in both directions.
- qlog tracing uploaded as a GitHub Actions artifact. qlog provides transport-frame and packet metadata; it does not contain application stream payloads or account credentials.

## Live interoperability evidence

The FastSSH probe has passed these distinct checks against the configured endpoint and test account:

| Actions run | Evidence |
|---|---|
| [#24](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46433654252) | Native ClientHello accepted; ServerHello and UDP association response received |
| [#28](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46437351371) | Small DNS UDP DATAGRAM round-trip: 61-byte DNS response, RCODE 0 |
| [#34](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46441242973) | Fragmented DNS request sent as two QUIC DATAGRAM frames; server reassembled it and returned a valid DNS response |
| [#38](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46443136439) | Large DNS TXT response of 1,187 bytes returned in two QUIC DATAGRAM frames and reassembled by the client |
| [#41](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46444348280) | Authentication, small payload, large response reassembly, and outbound sequential UDP port hopping passed together |

In run #34, the 1,177-byte DNS request required two outgoing datagram fragments; qlog recorded the two frames and server acknowledgements. In run #38, the 1,187-byte DNS TXT response arrived in two datagram frames and was returned by the client as one complete UDP payload. In run #41, the client recorded twelve consecutive physical destination ports in order (the starting port is randomized), then its sequence verifier passed.

These are successful live tests of the tested endpoint and packet sizes. They do not establish full protocol parity or stress behavior under arbitrary packet loss, concurrent large messages, every resolver, every FastSSH server, IPv6, or long-running network changes.

## Not yet implemented or proven

- SOCKS5 UDP ASSOCIATE listener and application/DNS traffic relay.
- TCP proxying or a complete local proxy service.
- Reconnection and session recovery after QUIC failure or network change.
- Full parity for receive-window sizing, MTU discovery, congestion control, and every native client option.
- Robust behavior under sustained load, packet loss, heavy concurrency, and long-running soak tests.
- Full validation across IPv4/IPv6 networks and multiple FastSSH endpoints.

The current prototype exposes one authenticated UDP association. A future SOCKS5 frontend must define how client associations are isolated: the upstream UDP Custom datagram identifies the destination, but does not carry a SOCKS client identifier. Multiple local clients therefore must not be multiplexed into one upstream association without an explicit routing design.

## Native reverse-engineering notes

The native control-stream call path recovered from `libaio.so` is:

`ClientSession.StartConfig` → `StartClientContextWithReconnectHandler` → `cs.NewClientWithContext` → `cs.(*Client).connect` → `cs.(*Client).handleControlStream`.

The native client writes version byte `0x03`, then serializes the `clientRequest` using `struc.PackWithOptions`. The recovered struct contains a 16-byte rate pair, `UserLen:uint16`, `AuthLen:uint16`, `User:[]byte`, and `Auth:[]byte`. The corrected native length-first layout passed the live FastSSH probe in run #24. The stock single-`AuthLen` Hysteria encoder remains available only as a comparison experiment.

The UDP datagram format and fragmentation APIs were cross-checked against the Hysteria v1 dependency functions recovered from the native binary, including `udpMessage.HeaderSize`, `udpMessage.Size`, `fragUDPMessage`, and `defragger.Feed`. The prototype does not substitute Hysteria v2's different address encoding.

Native port-hopping observations indicate one randomly selected starting index followed by sequential port selection for each outgoing datagram. The live run #41 recorded that sequential order. No timer-based hopping algorithm was substituted.

## QUIC dependency compatibility

The analyzed HTTP Custom binary reports `github.com/apernet/quic-go v0.59.1-0.20260425001925-6c6cc9bcb716`. That exact dependency declares Go 1.24 in its `go.mod`; Go 1.24 is the minimum toolchain, while Go 1.26.8 is the compiler version recorded in the analyzed binary. This prototype pins the same Apernet fork.

## FastSSH account probe

The probe reads credentials from environment variables and never prints the username or password. It performs:

1. QUIC + TLS handshake.
2. Account authentication (ServerHello accepted).
3. UDP association creation.
4. Small DNS UDP DATAGRAM request/response.
5. Large DNS TXT response and client-side fragment reassembly.
6. Sequential outbound physical UDP port-hop verification.

The diagnostic destination defaults to `1.1.1.1:53` and can be changed with `HC_UDP_PROBE_TARGET`. This is only a test destination used by the probe; it is **not** an HTTP Custom profile DNS field or a new DNS setting.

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
# Leave SNI empty for Auto SNI; set only when the working profile uses manual SNI.
# export HC_UDP_SNI='your-server-name'
go run ./cmd/udpc-probe
unset HC_UDP_PASSWORD
```

Optional settings: `HC_UDP_SNI`, `HC_UDP_ALLOW_INSECURE=true`, `HC_UDP_SEND_BPS`, `HC_UDP_RECV_BPS), and `HC_UDP_PROBE_TARGET`. The probe context is 30 seconds; QUIC/authentication setup has a default 10-second timeout. `HC_UDP_ALLOW_INSECURE=true` disables TLS certificate verification. Use it only when mirroring the known-good HTTP Custom profile with **Allow Insecure** enabled; this weakens protection against server impersonation.

## GitHub Actions FastSSH test

The workflow `.github/workflows/httpcustom-udp-fastssh-test.yml` runs automatically on pushes to branch `analysis/httpcustom-udp-prototype-stage1` only. It does not run for pushes to `main` or other branches.

The workflow uses these repository Actions secrets:

- `HC_UDP_USERNAME`
- `HC_UDP_PASSWORD`

The workflow checks that both exist without printing their values, downloads dependencies, runs race-enabled unit tests, `go vet`, and `go build`, then performs the live FastSSH probe. Credentials are not written into the repository or command-line arguments.

Defaults: server `23.158.72.132`, UDP ports `1-65535`, blank SNI (Auto SNI), and Allow Insecure enabled to match the known-good profile. For manual `workflow_dispatch`, Allow Insecure can be unchecked. No change to `main` is required for this experiment.

## Build and test

```sh
go test -race ./...
go vet ./...
go build ./...
```
