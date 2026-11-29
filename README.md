# Passwall-SSH

Repository produksi untuk aplikasi OpenWrt Passwall-SSH, menggunakan branch upstream `slowdns` dengan `passwall-ssh-core` sebagai mesin SSH.

## Mode koneksi

- **SSH biasa**: passwall-ssh-core menangani TCP/TLS, SNI, HTTP payload, autentikasi SSH, satu sesi SSH, dan SOCKS5 lokal `127.0.0.1:1080`.
- **SlowDNS**: binary DNSTT Go membuat transport DNS ke server DNSTT, lalu passwall-ssh-core membuat koneksi SSH melalui endpoint TCP lokal `127.0.0.1:2222`. Core tetap membuat SOCKS5 lokal `127.0.0.1:1080`.
- **Router routing**: BadVPN tun2socks, DNSProxy, interface TUN, nftables dan aturan bypass resolver tetap dipakai untuk mengalirkan trafik perangkat.

## Komponen yang diganti

`passwall-ssh-http.lua`, stunnel, sshpass, OpenSSH client, dan netcat tidak lagi dipakai untuk membangun koneksi SSH. HTTP payload mentah tetap disimpan sebagai profil; translasi placeholder dan pengirimannya dilakukan oleh passwall-ssh-core. Klasifikasi error SSH yang sebelumnya dilakukan parser shell kini berjalan langsung di `ssh-core.c`; core menerbitkan marker `auth_failed`, `kex_failed`, atau `need_restart` dan watchdog hanya mengonsumsi marker tersebut.

SlowDNS masih membutuhkan `dnstt-client` karena komponen itu adalah transport DNS tersendiri. Yang diganti di mode SlowDNS hanyalah bagian SSH dari sshpass + OpenSSH menjadi passwall-ssh-core.

## Format paket sesuai versi OpenWrt

**OpenWrt 24.10.x menggunakan OPKG dan menghasilkan `.ipk`. OpenWrt 25.12.x menggunakan APK dan menghasilkan `.apk` (APKv3/ADB).** Kedua format berbeda secara internal; ekstensi file mengikuti format native SDK, bukan sekadar diganti nama.

| Versi OpenWrt | Package manager | Format | MT7621 | x86/64 |
|---|---|---|---|---|
| 24.10.7 | `opkg` | `.ipk` | `mipsel_24kc` | `x86_64` |
| 25.12.6 | `apk` | `.apk` | `mipsel_24kc` | `x86_64` |

Nama paket yang dihasilkan:

- `passwall-ssh_6.2.1-r10_openwrt-24.10.7_mipsel_24kc.ipk`
- `passwall-ssh_6.2.1-r10_openwrt-24.10.7_x86_64.ipk`
- `passwall-ssh_6.2.1-r10_openwrt-25.12.6_mipsel_24kc.apk`
- `passwall-ssh_6.2.1-r10_openwrt-25.12.6_x86_64.apk`

Pilih satu file sesuai **versi OpenWrt dan arsitektur** perangkat.

```sh
# OpenWrt 24.10.7 — MT7621
opkg install ./passwall-ssh_6.2.1-r10_openwrt-24.10.7_mipsel_24kc.ipk

# OpenWrt 24.10.7 — x86/64
opkg install ./passwall-ssh_6.2.1-r10_openwrt-24.10.7_x86_64.ipk

# OpenWrt 25.12.6 — MT7621
apk add --allow-untrusted ./passwall-ssh_6.2.1-r10_openwrt-25.12.6_mipsel_24kc.apk

# OpenWrt 25.12.6 — x86/64
apk add --allow-untrusted ./passwall-ssh_6.2.1-r10_openwrt-25.12.6_x86_64.apk
```

Satu paket berisi aplikasi Passwall-SSH/LuCI, konfigurasi SSH dan SlowDNS, init service, watchdog, skrip routing, `passwall-ssh-core`, runtime `libssh2.so.1` privat di `/usr/lib/passwall-ssh/`, DNSTT client, dan BadVPN tun2socks. Salinan libssh2 privat ini tidak menimpa `/usr/lib/libssh2.so.1` milik paket sistem `libssh2-1`. Core menggunakan RUNPATH ke direktori privat; OpenSSL dan zlib tetap memakai library sistem.

Dependensi runtime lain tetap dikelola package manager masing-masing, termasuk `libopenssl`, `zlib`, `ca-bundle`, `curl`, `resolveip`, `kmod-tun`, `dnsproxy`, `ip-full`, dan `luci-compat`. Feed yang sesuai harus tersedia di perangkat.

## Arsitektur build

SDK OpenWrt 24.10.7 dan 25.12.6 dibangun terpisah untuk setiap kombinasi rilis dan target. Matriks aktif menghasilkan empat paket:

| OpenWrt | Target | Subtarget | Package architecture | Go target | Format |
|---|---|---|---|---|---|
| 24.10.7 | ramips | mt7621 | `mipsel_24kc` | `linux/mipsle`, softfloat | `.ipk` |
| 24.10.7 | x86 | 64 | `x86_64` | `linux/amd64` | `.ipk` |
| 25.12.6 | ramips | mt7621 | `mipsel_24kc` | `linux/mipsle`, softfloat | `.apk` |
| 25.12.6 | x86 | 64 | `x86_64` | `linux/amd64` | `.apk` |

## Proses build

Setiap job matrix mengunduh dan memverifikasi SDK target, membangun OpenSSL/zlib, menerapkan patch produksi dan membangun libssh2 1.11.1, mengompilasi passwall-ssh-core, DNSTT client untuk target, dan BadVPN tun2socks. Feed OpenWrt 24.10 yang masih membawa libssh2 1.11.0 dinormalisasi ke 1.11.1; feed OpenWrt 25.12 yang sudah membawa 1.11.1 divalidasi menggunakan sumber dan checksum rilisnya.

Aplikasi Passwall-SSH adalah paket file-only: recipe OpenWrt-nya tidak memiliki tahap kompilasi. Untuk OpenWrt 24, helper SDK `scripts/ipkg-build` membuat base IPK. Untuk OpenWrt 25, helper `apk mkpkg` membuat base APKv3/ADB, termasuk file-list dan metadata conffiles yang diperlukan apk-tools.

Pada OpenWrt 24, `tools/merge-ipk.sh` mengekstrak dan menggabungkan base app, core, libssh2, dan BadVPN ke satu IPK tar-format. Pada OpenWrt 25, `tools/merge-apk.sh` mengekstrak paket sementara menggunakan apk-tools dari SDK, memindahkan libssh2 ke direktori privat, membangun ulang file-list dan metadata conffiles sebagai satu paket aplikasi, lalu menghasilkan APKv3/ADB melalui `apk mkpkg`. Kedua jalur memeriksa payload, arsitektur, private RUNPATH, tidak adanya benturan library sistem, dan checksum.

Paket core, libssh2, dan BadVPN hanya dibuat sebagai paket sementara di dalam SDK; hasil unduhan pengguna tetap satu paket aplikasi per versi OpenWrt dan arsitektur. Kelulusan build SDK bukan klaim bahwa router MT7621 fisik sudah diuji.

## Struktur produksi

- Source C SSH core dan header pendukung berada di `src/`; `src/ssh-core.c` adalah file utama.
- `package/passwall-ssh/files/` berisi UI LuCI, konfigurasi UCI SSH/SlowDNS, init service, watchdog, routing, serta binary DNSTT yang ditambahkan saat build.
- `package/passwall-ssh/Makefile` adalah sumber metadata aplikasi dan dependensi runtime.
- `package/badvpn/` berisi recipe BadVPN tun2socks.
- `go-dnstt/` berisi source DNSTT client.
- `tools/prepare-libssh2.sh` adalah entrypoint penerapan patch libssh2.
- `tools/libssh2/patches/` menyimpan patch secara modular.
- `tools/build-app-ipk.sh` dan `tools/merge-ipk.sh` menangani packaging OpenWrt 24.
- `tools/build-app-apk.sh` dan `tools/merge-apk.sh` menangani packaging OpenWrt 25.
- `.github/workflows/build-ipk.yml` adalah satu workflow build produksi untuk kedua format paket.

Workflow melakukan build dan pemeriksaan format, payload, serta checksum untuk IPK maupun APK. Pengujian kompilasi SDK tidak menggantikan uji instalasi pada router fisik.

