# OpenWrt device test — HTTP Custom UDP SOCKS5 prototype

These instructions test the standalone prototype only. They do not install it
into Passwall and do not change any production service.

## 1. Check the target device

Run on the OpenWrt device:

~~~sh
uname -m
cat /etc/openwrt_release
free -h
df -h /tmp
command -v apk >/dev/null 2>&1 && apk --print-arch
~~~

Select the artifact only after checking the architecture:

- **OpenWrt x86_64:** udpc-socks5-openwrt-x86_64.tar.gz (linux/amd64).
- **MT7621 / mipsel_24kc candidate:** udpc-socks5-openwrt-mt7621-mipsel.tar.gz (linux/mipsle, GOMIPS=softfloat).

The MIPS artifact is a cross-compiled candidate. It must still pass the runtime
checks on the actual router; the architecture label alone is not proof that
the target kernel and CPU can execute it.

## 2. Verify and transfer

Download the Actions artifact on your computer. Verify the selected archive
against SHA256SUMS before transferring it. On a Windows PowerShell terminal,
use:

~~~powershell
Get-FileHash .\udpc-socks5-openwrt-mt7621-mipsel.tar.gz -Algorithm SHA256
~~~

Compare the result with the matching line in SHA256SUMS. Then transfer the
archive to /tmp on the router and extract it:

~~~sh
cd /tmp
tar -xzf udpc-socks5-openwrt-mt7621-mipsel.tar.gz
chmod 755 udpc-socks5 udpc-socks5-check
~~~

Change the archive name to the x86_64 archive when testing an x86_64 device.

## 3. Start the SOCKS5 prototype

Use the same server, username, password, port range, and TLS behavior as the
known-working HTTP Custom profile. Do not copy credentials into a public log.
The profile's SNI can remain empty for Auto SNI.

~~~sh
export HC_UDP_SERVER='23.158.72.132'
export HC_UDP_PORTS='1-65535'
export HC_UDP_USERNAME='YOUR_UDP_CUSTOM_USERNAME'
export HC_UDP_ALLOW_INSECURE='true'
export HC_UDP_SOCKS5_LISTEN='127.0.0.1:1080'
printf 'UDP Custom password: '
stty -echo
read -r HC_UDP_PASSWORD
stty echo
printf '\n'
export HC_UDP_PASSWORD
./udpc-socks5
~~~

The service listens on loopback port 1080 by default and offers SOCKS5
no-authentication locally. Keep it on loopback; do not bind it to LAN/WAN.
Stop it with Ctrl-C. Clear the password from the shell environment after
stopping the test:

~~~sh
unset HC_UDP_PASSWORD
~~~

## 4. Verify the live tunnel

Keep the service running in the first SSH terminal. Open a second SSH terminal
to the same router and run the companion checker:

~~~sh
cd /tmp
./udpc-socks5-check
~~~

The checker defaults to 127.0.0.1:1080. Set HC_UDP_SOCKS5_TARGET only when the
local SOCKS5 listener uses a different address. For DNS, it automatically reads
the router's upstream WAN resolver list from
/tmp/resolv.conf.d/resolv.conf.auto (OpenWrt 24.10/25.12), falling back to the
legacy /tmp/resolv.conf.auto path. It deliberately ignores 127.0.0.1 and ::1
from /etc/resolv.conf because those are local dnsmasq addresses, not upstream
ISP resolvers. No DNS address needs to be entered manually. Do not set the
HC_UDP_SOCKS5_CHECK_DNS_TARGET variable on the router; that override is only
for GitHub's CI runner, whose private resolver cannot be reached from the configured UDP Custom server. It verifies TCP
CONNECT and then sends DNS, NTP, and STUN requests sequentially through one
SOCKS5 UDP ASSOCIATE. Each response is checked before a PASS line is printed.

If the WAN resolver file contains a private modem/router address, the remote
Hysteria server may not be able to reach that address from outside the ISP
network. In that case the DNS test reports the resolver timeout; it does not
silently substitute a public DNS service.

Do not expose the no-auth listener on a LAN/WAN interface just to make it
reachable from another device. A second computer should use an SSH local
port-forward rather than changing the listener bind address.

Record:

- Device model, uname -m, APK architecture if present, and OpenWrt release.
- Whether the service starts and completes QUIC authentication.
- All four PASS lines from udpc-socks5-check, or the exact FAIL error.
- Process memory use and whether it remains stable for at least 10 minutes.

The GitHub-runner results are not a substitute for this device-side check.

Do not integrate this prototype into Passwall until the real-device test is
complete.

## Current limitations

- One active local UDP ASSOCIATE at a time.
- SOCKS5 UDP fragmentation (FRAG) is not supported.
- Multiple local UDP clients and sustained UDP load are not validated.
- The MT7621 build is a mipsle soft-float cross-build candidate, not a
  physically tested MT7621 binary.
