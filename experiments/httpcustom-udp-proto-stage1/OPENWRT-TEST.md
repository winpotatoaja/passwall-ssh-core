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
chmod 755 udpc-socks5
~~~

Change the archive name to the x86_64 archive when testing an x86_64 device.

## 3. Start the SOCKS5 prototype

Use the same server, username, password, port range, and TLS behavior as the
known-working HTTP Custom profile. Do not copy credentials into a public log.
The profile's SNI can remain empty for Auto SNI.

~~~sh
export HC_UDP_SERVER='23.158.72.132'
export HC_UDP_PORTS='1-65535'
export HC_UDP_USERNAME='YOUR_FASTSSH_USERNAME'
export HC_UDP_ALLOW_INSECURE='true'
export HC_UDP_SOCKS5_LISTEN='127.0.0.1:1080'
printf 'FastSSH password: '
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

Use a SOCKS5-capable client on the same router, or use an SSH local
port-forward from a second trusted computer. Do not expose the no-auth listener
on a LAN/WAN interface just to make it reachable from another device.

Test TCP CONNECT and UDP applications separately. The GitHub probe validates
DNS, NTP, and STUN sequentially through one UDP ASSOCIATE, but that does not
prove the binary has run on the OpenWrt device.

Record:

- Device model, uname -m, APK architecture if present, and OpenWrt release.
- Whether the binary starts and completes QUIC authentication.
- Whether TCP CONNECT works.
- DNS response status, NTP response, and STUN Binding Success.
- Memory use and whether the process remains stable for at least 10 minutes.

Do not integrate this prototype into Passwall until the real-device test is
complete.

## Current limitations

- One active local UDP ASSOCIATE at a time.
- SOCKS5 UDP fragmentation (FRAG) is not supported.
- Multiple local UDP clients and sustained UDP load are not validated.
- The MT7621 build is a mipsle soft-float cross-build candidate, not a
  physically tested MT7621 binary.
