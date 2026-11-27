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

Target build: OpenWrt 24.10.7, ramips/mt7621, mipsel_24kc.

Workflow menghasilkan:

- passwall-ssh_6.2.1-r2_mipsel_24kc.ipk — UI LuCI, skrip service, DNSTT client, dan BadVPN tun2socks.
- passwall-ssh-core_1.0.1-r1_mipsel_24kc.ipk — mesin SSH/TLS/SOCKS5.
- libssh2-1_1.11.1-r1_mipsel_24kc.ipk — libssh2 yang dibangun dengan patch produksi.
- ipk.sha256 dan build-manifest.txt.

Paket aplikasi bergantung pada passwall-ssh-core. Gunakan ketiga IPK dari satu hasil build yang sama.

## Build

Buka Actions → Build OpenWrt Passwall-SSH IPKs → Run workflow. Workflow juga berjalan otomatis saat source aplikasi, engine, patch, DNSTT, atau konfigurasi build di branch main berubah.

Build mengunduh OpenWrt 24.10.7 SDK, membangun OpenSSL/zlib/libssh2, menerapkan patch libssh2 melalui tools/prepare-libssh2.sh, mengompilasi DNSTT client untuk mipsel/softfloat, membangun BadVPN tun2socks, lalu menghasilkan paket aplikasi dan core.

## Struktur

- Source C dan header SSH core berada di root.
- package/passwall-ssh berisi LuCI, konfigurasi UCI SSH dan SlowDNS, init service, watchdog, routing, dan supervisor SlowDNS.
- package/badvpn berisi recipe BadVPN tun2socks.
- go-dnstt berisi source DNSTT upstream untuk binary dnstt-client.
- tools/prepare-libssh2.sh adalah satu-satunya entrypoint penerapan patch libssh2.
- tools/libssh2/patches/ menyimpan patch secara modular.
- .github/workflows/build-ipk.yml adalah satu workflow build produksi.

Workflow hanya melakukan build dan pemeriksaan isi/metadata IPK serta checksum. Kelulusan build SDK bukan klaim bahwa router MT7621 fisik sudah diuji.
