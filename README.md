<div align="center">

# Passwall-SSH

**SSH tunneling untuk OpenWrt — dua pilihan jalur, satu kontrol dari LuCI.**

<p>
  <img src="https://img.shields.io/badge/OpenWrt-24.10.7%20%7C%2025.12.6-00A6A6?logo=openwrt&logoColor=white" alt="OpenWrt 24.10 dan 25.12">
  <img src="https://img.shields.io/badge/Target-MT7621%20%7C%20x86__64-blue" alt="MT7621 dan x86 64-bit">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

Kelola koneksi SSH atau SlowDNS langsung dari router. Passwall-SSH membuat tunnel dan mengarahkan trafik router maupun perangkat LAN melewatinya.

</div>

---

## Satu aplikasi, dua mode koneksi

| **SSH** | **SlowDNS** |
|:---:|:---:|
| <img src="https://img.shields.io/badge/SSH-TCP%20%2F%20TLS-2563EB?style=for-the-badge" alt="SSH TCP TLS"> | <img src="https://img.shields.io/badge/SlowDNS-DNSTT-7C3AED?style=for-the-badge" alt="SlowDNS DNSTT"> |
| Terhubung ke server SSH melalui koneksi langsung atau proxy HTTP. Profil mendukung TLS, SNI, dan HTTP payload. | Menggunakan DNSTT untuk membawa koneksi SSH melalui jaringan DNS. Berguna saat jalur koneksi biasa tidak dapat digunakan. |

## Cara kerja

Passwall-SSH tidak hanya membuat koneksi SSH untuk satu aplikasi. Tunnel dapat digunakan sebagai jalur trafik router dan perangkat yang terhubung ke jaringan lokal.

```mermaid
flowchart LR
    A["Router & perangkat LAN"] --> B["Interface TUN"]
    B --> C["BadVPN tun2socks"]
    C --> D["SOCKS5 lokal<br/>127.0.0.1:1080"]
    D --> E["passwall-ssh-core"]
    E -->|Mode SSH| F["Server SSH"]
    E -->|Mode SlowDNS| G["DNSTT client"]
    G --> H["Jaringan DNS"]
    H --> F
```

## Fitur

- **Manajemen profil SSH** — simpan beberapa profil server beserta username, password, port, proxy, TLS, SNI, dan payload.
- **SSH Host Key Pinning** — pin identitas host SSH untuk membantu mendeteksi perubahan kunci server.
- **Pengaturan DNS** — pilih resolver dan protokol DNS yang tersedia.
- **Pemantauan koneksi** — lihat status layanan, profil aktif, alamat IP, dan log langsung dari LuCI.
- **Watchdog layanan** — memantau kondisi koneksi dan menangani pemulihan saat layanan perlu dimulai ulang.
- **Kontrol dari LuCI** — aktifkan, hentikan, dan ubah konfigurasi tanpa perlu mengelola proses tunnel satu per satu.

## Dukungan perangkat

Paket disiapkan untuk OpenWrt **24.10.7** dan **25.12.6**, dengan target arsitektur berikut:

| Perangkat / target | Arsitektur |
|---|---|
| Router MT7621 | `mipsel_24kc` |
| OpenWrt x86 64-bit | `x86_64` |

> Kompatibilitas build untuk suatu target tidak menggantikan pengujian pada perangkat fisik.

---

<div align="center">

**Passwall-SSH**  
*Tunnel koneksi router melalui SSH atau SlowDNS, dikelola dari satu halaman LuCI.*

</div>
