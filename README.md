# Passwall-SSH

Repository produksi untuk aplikasi OpenWrt **Passwall-SSH**, dengan `passwall-ssh-core` sebagai mesin koneksi SSH.

## Arsitektur

- **LuCI application**: UI, daftar profil, pengaturan DNS, status, log, dan lifecycle layanan berada di `package/passwall-ssh`.
- **passwall-ssh-core**: satu proses C yang menangani TCP/TLS, SNI, HTTP payload, autentikasi SSH, satu sesi SSH, dan SOCKS5 lokal `127.0.0.1:1080`.
- **BadVPN tun2socks**: tetap dipakai untuk mengalirkan trafik router melalui SOCKS5 ke interface TUN.
- **DNSProxy + nftables**: tetap dipakai untuk DNS upstream dan routing penuh perangkat.

Komponen lama yang sudah digantikan oleh core tidak lagi dipaketkan atau dijalankan: `passwall-ssh-http.lua`, `passwall-ssh-client.sh`, stunnel, sshpass, OpenSSH client, dan netcat. File HTTP payload tetap disimpan sebagai profil; translasi dan pengirimannya dilakukan langsung oleh core.

## Paket hasil build

Target build saat ini adalah OpenWrt 24.10.7, `ramips/mt7621`, arsitektur `mipsel_24kc`.

Workflow menghasilkan:

- `passwall-ssh_5.3.0-r1_mipsel_24kc.ipk` — aplikasi LuCI dan BadVPN tun2socks.
- `passwall-ssh-core_1.0.1-r1_mipsel_24kc.ipk` — mesin SSH/TLS/SOCKS5.
- `libssh2-1_1.11.1-r1_mipsel_24kc.ipk` — libssh2 yang dibangun dengan patch produksi.
- `ipk.sha256` dan `build-manifest.txt`.

Paket aplikasi memiliki dependensi runtime ke `passwall-ssh-core`. Pasang IPK aplikasi, core, dan libssh2 dari satu hasil build yang sama.

## Build

Buka **Actions → Build OpenWrt Passwall-SSH IPKs → Run workflow**. Workflow juga berjalan otomatis saat source aplikasi, engine, atau build recipe pada branch `main` berubah.

Build mengunduh SDK OpenWrt 24.10.7, membangun OpenSSL/zlib/libssh2, menerapkan patch libssh2 melalui `tools/prepare-libssh2.sh`, membangun BadVPN tun2socks, lalu menghasilkan paket aplikasi dan core.

## Struktur

- Source C dan header mesin SSH berada di root.
- `Makefile` membangun paket `passwall-ssh-core`.
- `package/passwall-ssh` berisi paket LuCI dan skrip pengelolaan layanan.
- `package/badvpn` berisi recipe BadVPN tun2socks yang dibundel di paket aplikasi.
- `tools/prepare-libssh2.sh` adalah satu-satunya entrypoint penerapan patch libssh2.
- `tools/libssh2/patches/` menyimpan patch secara modular.
- `.github/workflows/build-ipk.yml` adalah workflow produksi tunggal.

Workflow hanya melakukan build dan pemeriksaan isi/metadata IPK serta checksum. Kelulusan build SDK bukan klaim bahwa router MT7621 fisik sudah diuji.
