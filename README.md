# Passwall-SSH

Repository produksi untuk aplikasi OpenWrt Passwall-SSH, menggunakan branch upstream slowdns dengan passwall-ssh-core sebagai mesin SSH.

## Mode koneksi

- **SSH biasa**: passwall-ssh-core menangani TCP/TLS, SNI, HTTP payload, autentikasi SSH, satu sesi SSH, dan SOCKS5 lokal 127.0.0.1:1080.
- **SlowDNS**: binary DNSTT Go membuat transport DNS ke server DNSTT, lalu passwall-ssh-core membuat koneksi SSH melalui endpoint TCP lokal 127.0.0.1:2222. Core tetap membuat SOCKS5 lokal 127.0.0.1:1080.
- **Router routing**: BadVPN tun2socks, DNSProxy, interface TUN, nftables dan aturan bypass resolver tetap dipakai untuk mengalirkan trafik perangkat.

## Komponen yang diganti

passwall-ssh-http.lua, passwall-ssh-client.sh, stunnel, sshpass, OpenSSH client, dan netcat tidak lagi dipakai untuk membangun koneksi SSH. HTTP payload mentah tetap disimpan sebagai profil; translasi placeholder dan pengirimannya dilakukan oleh passwall-ssh-core.

SlowDNS masih membutuhkan dnstt-client karena komponen itu adalah transport DNS tersendiri. Yang diganti di mode SlowDNS hanyalah bagian SSH dari sshpass + OpenSSH menjadi passwall-ssh-core.

## Paket hasil build

Workflow menghasilkan **satu IPK untuk setiap arsitektur**:

- `passwall-ssh_6.2.1-r3_mipsel_24kc.ipk` — OpenWrt ramips/mt7621.
- `passwall-ssh_6.2.1-r3_x86_64.ipk` — OpenWrt x86/64.

Satu IPK sudah berisi:

- Aplikasi Passwall-SSH dan UI LuCI.
- `/usr/bin/passwall-ssh-core`.
- Runtime library `/usr/lib/libssh2.so.1`.
- DNSTT client dan BadVPN tun2socks.

**Tidak perlu mengunduh atau memasang IPK core dan libssh2 secara terpisah.** Dependensi sistem lain tetap dikelola OpenWrt, termasuk `libopenssl`, `zlib`, `ca-bundle`, `curl`, `resolveip`, `kmod-tun`, `dnsproxy`, `ip-full`, dan `luci-compat`. Saat memasang IPK melalui opkg dengan feed yang tersedia, dependensi tersebut akan diselesaikan oleh package manager.

Contoh pemasangan untuk MT7621:

```sh
opkg install passwall-ssh_6.2.1-r3_mipsel_24kc.ipk
```

Untuk x86/64 gunakan file berakhiran `_x86_64.ipk`. Jangan memasang IPK dengan arsitektur yang berbeda dari perangkat.

## Arsitektur build

SDK OpenWrt 24.10.7 dibangun terpisah untuk setiap target. Untuk saat ini matriks hanya mengaktifkan:

| Target | Subtarget | Package architecture | Go target |
|---|---|---|---|
| ramips | mt7621 | `mipsel_24kc` | `linux/mipsle`, softfloat |
| x86 | 64 | `x86_64` | `linux/amd64` |

Workflow menggunakan daftar matriks agar arsitektur lain dapat ditambahkan kemudian tanpa mengubah proses packaging utama.

## Build

Buka Actions → Build OpenWrt Passwall-SSH Single IPK → Run workflow. Workflow juga berjalan otomatis saat source aplikasi, engine, patch, DNSTT, atau konfigurasi build di branch main berubah.

Setiap job matrix mengunduh dan memverifikasi SDK targetnya sendiri, membangun OpenSSL/zlib, membangun libssh2 1.11.1 dengan patch produksi, mengompilasi DNSTT untuk arsitektur target, membangun BadVPN tun2socks, lalu menghasilkan satu IPK gabungan.

Paket `passwall-ssh-core` dan `libssh2-1` tetap dibuat sebagai artefak internal sementara di dalam SDK agar hasil compile dapat divalidasi. Keduanya diekstrak dan digabungkan ke dalam IPK aplikasi; keduanya tidak diunggah sebagai paket instalasi terpisah.

## Struktur

- Source C dan header SSH core berada di root.
- package/passwall-ssh berisi LuCI, konfigurasi UCI SSH dan SlowDNS, init service, watchdog, routing, dan supervisor SlowDNS.
- package/badvpn berisi recipe BadVPN tun2socks.
- go-dnstt berisi source DNSTT upstream untuk binary dnstt-client.
- tools/prepare-libssh2.sh adalah satu-satunya entrypoint penerapan patch libssh2.
- tools/libssh2/patches/ menyimpan patch secara modular.
- tools/merge-ipk.sh menggabungkan payload core dan libssh2 ke dalam IPK aplikasi serta memvalidasi metadata/arsitektur.
- .github/workflows/build-ipk.yml adalah satu workflow build produksi.

Workflow hanya melakukan build dan pemeriksaan isi/metadata IPK serta checksum. Kelulusan build SDK bukan klaim bahwa router MT7621 fisik sudah diuji.
