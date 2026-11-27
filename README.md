# Passwall-SSH

Repository produksi untuk aplikasi OpenWrt Passwall-SSH, menggunakan branch upstream `slowdns` dengan `passwall-ssh-core` sebagai mesin SSH.

## Mode koneksi

- **SSH biasa**: passwall-ssh-core menangani TCP/TLS, SNI, HTTP payload, autentikasi SSH, satu sesi SSH, dan SOCKS5 lokal `127.0.0.1:1080`.
- **SlowDNS**: binary DNSTT Go membuat transport DNS ke server DNSTT, lalu passwall-ssh-core membuat koneksi SSH melalui endpoint TCP lokal `127.0.0.1:2222`. Core tetap membuat SOCKS5 lokal `127.0.0.1:1080`.
- **Router routing**: BadVPN tun2socks, DNSProxy, interface TUN, nftables dan aturan bypass resolver tetap dipakai untuk mengalirkan trafik perangkat.

## Komponen yang diganti

`passwall-ssh-http.lua`, `passwall-ssh-client.sh`, stunnel, sshpass, OpenSSH client, dan netcat tidak lagi dipakai untuk membangun koneksi SSH. HTTP payload mentah tetap disimpan sebagai profil; translasi placeholder dan pengirimannya dilakukan oleh passwall-ssh-core.

SlowDNS masih membutuhkan `dnstt-client` karena komponen itu adalah transport DNS tersendiri. Yang diganti di mode SlowDNS hanyalah bagian SSH dari sshpass + OpenSSH menjadi passwall-ssh-core.

## Satu paket instalasi per versi OpenWrt dan arsitektur

Workflow menghasilkan satu IPK untuk setiap kombinasi versi OpenWrt dan arsitektur:

- `passwall-ssh_6.2.1-r6_openwrt-24.10.7_mipsel_24kc.ipk` — OpenWrt 24.10.7 ramips/mt7621.
- `passwall-ssh_6.2.1-r6_openwrt-24.10.7_x86_64.ipk` — OpenWrt 24.10.7 x86/64.
- `passwall-ssh_6.2.1-r6_openwrt-25.12.6_mipsel_24kc.ipk` — OpenWrt 25.12.6 ramips/mt7621.
- `passwall-ssh_6.2.1-r6_openwrt-25.12.6_x86_64.ipk` — OpenWrt 25.12.6 x86/64.

Satu IPK berisi aplikasi Passwall-SSH/LuCI, konfigurasi SSH dan SlowDNS, init service, watchdog, skrip routing, `passwall-ssh-core`, runtime `libssh2.so.1` privat di `/usr/lib/passwall-ssh/`, DNSTT client, dan BadVPN tun2socks. Salinan libssh2 privat ini tidak menimpa `/usr/lib/libssh2.so.1` milik paket `libssh2-1` yang mungkin sudah terpasang. Core menggunakan RUNPATH ke direktori privat; OpenSSL dan zlib tetap memakai library sistem.

Tidak perlu mengunduh atau memasang IPK core dan libssh2 secara terpisah. Dependensi sistem lain tetap dikelola OpenWrt, termasuk `libopenssl`, `zlib`, `ca-bundle`, `curl`, `resolveip`, `kmod-tun`, `dnsproxy`, `ip-full`, dan `luci-compat`. Feed yang sesuai harus tersedia di perangkat agar `opkg` dapat menyelesaikan dependensi runtime.

Contoh pemasangan MT7621:

```sh
# OpenWrt 24.10.7
opkg install passwall-ssh_6.2.1-r6_openwrt-24.10.7_mipsel_24kc.ipk

# OpenWrt 25.12.6
opkg install passwall-ssh_6.2.1-r6_openwrt-25.12.6_mipsel_24kc.ipk
```

Untuk x86/64 gunakan file berakhiran `_x86_64.ipk`. Pilih file sesuai versi OpenWrt dan arsitektur perangkat. Jangan memasang IPK dengan target versi atau arsitektur yang berbeda.

## Arsitektur build

SDK OpenWrt 24.10.7 dan 25.12.6 dibangun terpisah untuk setiap kombinasi rilis dan target. Matriks aktif menghasilkan empat IPK:

| OpenWrt | Target | Subtarget | Package architecture | Go target |
|---|---|---|---|---|
| 24.10.7 | ramips | mt7621 | `mipsel_24kc` | `linux/mipsle`, softfloat |
| 24.10.7 | x86 | 64 | `x86_64` | `linux/amd64` |
| 25.12.6 | ramips | mt7621 | `mipsel_24kc` | `linux/mipsle`, softfloat |
| 25.12.6 | x86 | 64 | `x86_64` | `linux/amd64` |

## Proses build

Setiap job matrix mengunduh dan memverifikasi SDK target, membangun OpenSSL/zlib, menerapkan patch produksi dan membangun libssh2 1.11.1, mengompilasi passwall-ssh-core, DNSTT client untuk target, dan BadVPN tun2socks. Feed OpenWrt 24.10 yang masih membawa libssh2 1.11.0 dinormalisasi ke 1.11.1; feed OpenWrt 25.12 yang sudah membawa 1.11.1 divalidasi menggunakan sumber dan checksum rilisnya.

Aplikasi Passwall-SSH adalah paket file-only: recipe OpenWrt-nya tidak memiliki tahap kompilasi. Karena itu base IPK aplikasi dibuat menggunakan helper resmi SDK `scripts/ipkg-build` dari file aplikasi dan metadata `DEPENDS`. Workflow tidak mengompilasi seluruh feed LuCI; paket LuCI, DNSProxy, dan library runtime lain dicatat sebagai dependensi final agar `opkg` di router menyelesaikannya dari feed yang dikonfigurasi.

Setelah base IPK tersedia, `tools/merge-ipk.sh` mengekstrak base app, core, libssh2, dan BadVPN tun2socks IPK format OpenWrt, menggabungkan payload aplikasi/core/BadVPN, lalu memindahkan library libssh2 hasil patch ke `/usr/lib/passwall-ssh/`. Script menyatukan dependency runtime eksternal, mempertahankan control metadata aplikasi, memperbarui Installed-Size, lalu membentuk satu IPK tar-format OpenWrt. Build memeriksa nama paket, versi, arsitektur, private RUNPATH, tidak adanya file libssh2 di system path, isi payload, SHA-256, dan manifest.

Paket core dan libssh2 tetap dibuat sebagai paket sementara dalam SDK untuk validasi, tetapi tidak diunggah sebagai paket instalasi terpisah.

## Struktur produksi

- Source C dan header SSH core berada di root.
- `package/passwall-ssh/files/` berisi UI LuCI, konfigurasi UCI SSH/SlowDNS, init service, watchdog, routing, serta binary DNSTT dan BadVPN yang ditambahkan saat build.
- `package/passwall-ssh/Makefile` adalah sumber metadata aplikasi dan daftar dependensi runtime.
- `package/badvpn/` berisi recipe BadVPN tun2socks.
- `go-dnstt/` berisi source DNSTT client.
- `tools/prepare-libssh2.sh` adalah entrypoint penerapan patch libssh2.
- `tools/libssh2/patches/` menyimpan patch secara modular.
- `tools/build-app-ipk.sh` membuat base IPK aplikasi menggunakan helper OpenWrt SDK.
- `tools/merge-ipk.sh` menggabungkan runtime core, libssh2, dan BadVPN tun2socks ke dalam IPK aplikasi, sambil membawa dependency runtime dari keempat paket.
- `.github/workflows/build-ipk.yml` adalah satu workflow build produksi.

Workflow hanya melakukan build dan pemeriksaan metadata/isi IPK serta checksum. Kelulusan build SDK bukan klaim bahwa router MT7621 fisik sudah diuji.
