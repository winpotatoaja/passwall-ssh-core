# HTTP Custom UDP Custom — native transport and local SOCKS5 prototype

This isolated Go prototype reimplements the transport recovered from HTTP Custom 8.1.5's native libaio.so. It is an experiment and does not modify the production Passwall SSH core.

## Implemented

- Native ClientHello wire layout: Version | SendBPS | RecvBPS | UserLen | AuthLen | User | Auth.
- Hysteria v1 UDP association and UDP datagram wire formats.
- UDP fragmentation and reassembly, including a conservative 64-byte reserve for enclosing QUIC packet overhead.
- XPlus salt + SHA-256 XOR wrapping and native sequential UDP port hopping from a random starting port.
- TLS 1.3, ALPN h3, Auto SNI fallback, and Allow Insecure handling.
- QUIC/TLS authentication and live UDP DATAGRAM send/receive.
- Hysteria v1-compatible QUIC keepalive: default period is 2/5 of the configured idle timeout (12 seconds for the 30-second default), keeping the authenticated UDP association alive during application-idle periods.
- Native TCP forwarding through individual QUIC streams. Each request uses UDP=false, HostLen, Host, Port and reads the Hysteria v1 serverResponse before relaying data.
- A local SOCKS5 frontend supporting TCP CONNECT and UDP ASSOCIATE.
- A standalone SOCKS5 service command. Its default listener is 127.0.0.1:1080 and it does not provide local SOCKS username/password authentication.
- A live SOCKS5 TCP CONNECT smoke test to example.com:80 and a single HTTPS 10 MiB download through SOCKS5.

## Live UDP interoperability evidence

The FastSSH probe has passed these distinct checks against the configured endpoint and test account:

| Actions run | Evidence |
|---|---|
| [#24](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46433654252) | Native ClientHello accepted; ServerHello and UDP association response received |
| [#28](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46437351371) | Small DNS UDP DATAGRAM round-trip: 61-byte DNS response, RCODE 0 |
| [#34](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46441242973) | Fragmented DNS request sent as two QUIC DATAGRAM frames; server returned a valid DNS response |
| [#38](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46443136439) | 1,187-byte DNS TXT answer returned in two datagram frames and reassembled by the client |
| [#41](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46444348280) | Authentication, UDP payload tests, reassembly, and sequential UDP port hopping passed together |
| [#47](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46456925850) | SOCKS5 CONNECT returned HTTP 200; one HTTPS GET delivered exactly 10,485,760 bytes in 1.749 s (5.72 MiB/s) |
| [#48](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46457231748) | Repeat 10 MiB HTTPS GET via SOCKS5: 1.670 s (5.99 MiB/s) |
| [#49](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46466026195) | SOCKS5 UDP ASSOCIATE relayed a DNS query and returned a valid 61-byte answer; same run completed a 10 MiB HTTPS GET in 1.969 s (5.08 MiB/s) |
| [#50](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46467052795) | One SOCKS5 UDP ASSOCIATE relayed DNS and NTP sequentially; NTP domain target `time.cloudflare.com:123` returned a valid 48-byte NTP server response from `162.159.200.123:123` (stratum 3); same run completed a 10 MiB HTTPS GET in 1.884 s (5.31 MiB/s) |
| [#51](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46467644246) | One SOCKS5 UDP ASSOCIATE relayed DNS, NTP, and STUN sequentially; STUN Binding Success returned 32 bytes from `74.125.250.129:19302` with mapped address `23.158.72.132:34720`; same run completed a 10 MiB HTTPS GET in 2.744 s (3.64 MiB/s) |

These runs validate the tested endpoint and packet sizes. Run #50 validated DNS and NTP sequentially through one SOCKS5 UDP association; run #51 expanded that same association to DNS, NTP, and STUN. The STUN response passed Binding Success, transaction ID, magic-cookie, and mapped-address validation. The mapped address is the address observed by the STUN server through this test path, not a claim about the OpenWrt device's own public address. These results do not prove all-network parity, arbitrary packet-loss recovery, heavy concurrency, IPv6 operation, or long-duration stability.

## OpenWrt deployment build candidates

Actions run [#52](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46469453980) successfully cross-compiled and packaged two standalone binaries:

- OpenWrt x86_64: linux/amd64, statically linked ELF 64-bit.
- MT7621 candidate: linux/mipsle with GOMIPS=softfloat, statically linked ELF 32-bit MIPS.

The MT7621 build was reported by the runner as MIPS32 version 1. This is a cross-compile result only; the binary has not yet been executed on a physical MT7621 router. The actual device test must confirm that it starts, authenticates, forwards TCP and UDP, and remains stable under its available RAM and CPU limits.

The run uploaded artifact httpcustom-udp-socks5-openwrt-46469453980 with both tar.gz archives, a README, and SHA256SUMS. The archive checksums were independently verified after download. Artifact retention is seven days.

Use [OPENWRT-TEST.md](OPENWRT-TEST.md) for device checks and deployment commands. Do not install this prototype into Passwall until the physical-device test passes.

## OpenWrt deployment build candidates

Actions run [#53](https://github.com/winpotatoaja/passwall-ssh-core/actions/runs/46470492109) built and packaged both the standalone SOCKS5 service (udpc-socks5) and an on-device checker (udpc-socks5-check) for two targets:

- OpenWrt x86_64: linux/amd64, statically linked ELF 64-bit.
- MT7621 candidate: linux/mipsle with GOMIPS=softfloat, statically linked ELF 32-bit MIPS.

The runner verified all four executables with file. The MT7621 build was reported as MIPS32 version 1. It is a cross-compiled candidate only; it has not yet been executed on a physical MT7621 router.

The checker connects to the local SOCKS5 service at 127.0.0.1:1080 by default. Its DNS check automatically reads the router's upstream WAN resolver list from /tmp/resolv.conf.d/resolv.conf.auto (OpenWrt 24.10/25.12), with /tmp/resolv.conf.auto as a legacy fallback. It ignores localhost dnsmasq entries and does not require a manually entered DNS address. It verifies a TCP CONNECT to example.com:80 and then sends DNS, NTP, and STUN over one local UDP ASSOCIATE. The response fields are validated and a PASS line is printed for each check. If the ISP supplies a private resolver reachable only on the local WAN, the remote tunnel server may be unable to reach it; the checker reports that failure instead of silently switching to a public resolver.

The run uploaded artifact httpcustom-udp-socks5-openwrt-46470492109 containing x86_64 and MT7621 tar.gz archives, a README, and SHA256SUMS. Both archive checksums were independently verified after download. Artifact retention is seven days.

Use [OPENWRT-TEST.md](OPENWRT-TEST.md) for device checks and the two-terminal test procedure. Do not integrate this prototype into Passwall until the physical-device test passes.

## SOCKS5 behavior and limits

TCP CONNECT opens one native Hysteria v1 QUIC stream per destination. The local SOCKS5 handler relays both directions and closes both endpoints when either direction finishes, matching the Hysteria v1 relay lifecycle so completed QUIC streams are released. Multiple TCP CONNECT sessions can use separate streams on the same authenticated QUIC connection.

UDP ASSOCIATE uses the UDP association already opened by the client. Live local SOCKS5-to-upstream-to-SOCKS5 DNS, NTP, and STUN relays passed in Actions run #51, sequentially over the same UDP ASSOCIATE. NTP uses the SOCKS5 domain-address target (`time.cloudflare.com:123`) and passes server-mode, stratum, originate-timestamp, and transmit-timestamp checks. STUN uses `stun.l.google.com:19302`; its Binding Success response passes transaction ID and XOR-MAPPED-ADDRESS validation. This initial implementation permits only one active local UDP ASSOCIATE at a time, because the current receive loop is bound to one upstream SessionID. SOCKS5 UDP fragmentation (the FRAG field) is rejected. It does not mix multiple local UDP clients into the same upstream association. The live test covers one IPv4 loopback client and three sequential UDP protocols; concurrent clients and sustained UDP load are not yet validated.

The SOCKS5 server offers the no-authentication method. The standalone command binds to loopback by default. Do not expose it on a LAN or public interface without adding a trusted access-control boundary.

Live TCP CONNECT and UDP ASSOCIATE checks passed in Actions run #51. The TCP check returned HTTP/1.1 200 OK from example.com:80. The UDP test relayed DNS, NTP, and STUN sequentially through one local SOCKS5 UDP association: DNS returned 61 bytes from 1.1.1.1:53 (RCODE 0), NTP returned 48 bytes from 162.159.200.123:123 (stratum 3), and STUN returned a valid 32-byte Binding Success from 74.125.250.129:19302.

## Native protocol notes

The native control-stream path recovered from libaio.so is:

ClientSession.StartConfig → StartClientContextWithReconnectHandler → cs.NewClientWithContext → cs.(*Client).connect → cs.(*Client).handleControlStream.

The native client writes version byte 0x03 and uses a length-first ClientHello layout. The UDP datagram structure and fragmentation functions were cross-checked against Hysteria v1 dependency metadata. The prototype does not substitute Hysteria v2's different framing.

The Hysteria v1 TCP request is serialized as:

UDP bool | HostLen:uint16 | Host | Port:uint16

For CONNECT, UDP is false. The server responds with the seven-byte serverResponse header (status, 32-bit UDP session ID field, message length), followed by the response message. This is the protocol used by the native Hysteria v1 DialTCP implementation.

## QUIC dependency compatibility

The analyzed HTTP Custom binary reports github.com/apernet/quic-go v0.59.1-0.20260425001925-6c6cc9bcb716. That dependency declares Go 1.24 in its go.mod; Go 1.24 is the minimum toolchain, while Go 1.26.8 is the compiler version recorded in the analyzed binary. This prototype pins the same Apernet fork.

## Run the live probe

The probe reads credentials from environment variables and never prints the username or password.

HC_UDP_SERVER must be supplied. The default port list is 1-65535. Leave SNI empty for Auto SNI and set HC_UDP_ALLOW_INSECURE=true only when mirroring the known-good profile.

Example:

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
export HC_UDP_ALLOW_INSECURE=true
go run ./cmd/udpc-probe
unset HC_UDP_PASSWORD
```

The probe performs QUIC authentication, direct UDP DNS round-trip, large DNS response reassembly, UDP hop-order verification, SOCKS5 TCP CONNECT + HTTP HEAD, one HTTPS GET of exactly 10 MiB through SOCKS5, and a local SOCKS5 UDP ASSOCIATE that relays DNS, NTP, and STUN sequentially. The NTP target is `time.cloudflare.com:123`; the STUN target is `stun.l.google.com:19302`. Both use SOCKS5 domain addressing, and both protocol responses are validated before the probe reports success. The download has a 50-second timeout and is not retried.

## Run the local SOCKS5 service

```sh
cd experiments/httpcustom-udp-proto-stage1
export HC_UDP_SERVER=23.158.72.132
export HC_UDP_PORTS=1-65535
export HC_UDP_USERNAME='YOUR_FASTSSH_USERNAME'
export HC_UDP_PASSWORD='YOUR_FASTSSH_PASSWORD'
export HC_UDP_ALLOW_INSECURE=true
go run ./cmd/udpc-socks5
```

Default listener: 127.0.0.1:1080. Optional HC_UDP_SOCKS5_LISTEN changes the bind address; the server has no local authentication, so keep it on loopback unless protected externally.

Other optional settings: HC_UDP_SNI, HC_UDP_AUTH_FORMAT, HC_UDP_SEND_BPS, and HC_UDP_RECV_BPS. The diagnostic DNS target HC_UDP_PROBE_TARGET is only a probe variable, not an HTTP Custom profile DNS field.

## GitHub Actions

The workflow .github/workflows/httpcustom-udp-fastssh-test.yml runs on pushes to analysis/httpcustom-udp-prototype-stage1 only. It uses repository secrets HC_UDP_USERNAME and HC_UDP_PASSWORD, verifies them without printing their values, runs race-enabled unit tests, go vet, go build, and the live probe. It does not run for pushes to main.

## Build and unit tests

```sh
go test -race ./...
go vet ./...
go build ./...
```
