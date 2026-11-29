# Passwall-SSH

Passwall-SSH adalah aplikasi tunneling untuk **OpenWrt** yang menghubungkan router ke server SSH, kemudian meneruskan trafik internet router dan perangkat di jaringan lokal melalui koneksi tunnel. Pengaturan dan pemantauan dilakukan melalui antarmuka LuCI.

## Fungsi utama

- Membuat koneksi tunnel ke server SSH menggunakan akun yang dikonfigurasi.
- Menyediakan dua mode koneksi: **SSH** dan **SlowDNS**.
- Mengalirkan trafik melalui SOCKS5 lokal dan interface TUN agar dapat digunakan oleh router maupun perangkat LAN.
- Mengatur DNS sesuai mode koneksi.
- Menyediakan opsi SSH Host Key Pinning untuk memeriksa identitas server SSH.
- Menampilkan status koneksi, log layanan, dan pengelolaan profil melalui LuCI.

## Mode koneksi

### SSH

Menghubungkan router langsung ke server SSH. Profil dapat mengatur alamat dan port server, username/password, proxy HTTP, TLS, SNI, serta HTTP payload sesuai konfigurasi server.

### SlowDNS

Menggunakan DNSTT untuk membangun tunnel melalui jaringan DNS. Setelah jalur DNSTT terbentuk, koneksi SSH diteruskan melalui tunnel tersebut.

## Alur trafik

Trafik dari router atau perangkat LAN diarahkan ke interface TUN. BadVPN tun2socks meneruskannya ke SOCKS5 lokal `127.0.0.1:1080`, yang kemudian menggunakan koneksi SSH menuju server. Pada mode SlowDNS, jalur menuju SSH server terlebih dahulu melewati tunnel DNSTT.

## Pengaturan melalui LuCI

Melalui halaman Passwall-SSH, pengguna dapat memilih mode koneksi, mengaktifkan atau menghentikan layanan, memilih dan mengelola profil SSH, mengatur DNS, mengaktifkan SSH Host Key Pinning, serta melihat status dan log koneksi.
