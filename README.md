# passwall-ssh-core

Repository produksi untuk membangun paket OpenWrt `passwall-ssh-core`.

Isi repository dibatasi pada source runtime, recipe paket OpenWrt, patch libssh2 yang dibutuhkan, dan workflow build IPK. Pengujian QEMU, benchmark bandwidth, test fixture, hasil eksperimen, dan log runtime tidak disimpan di sini.

## Target build

- OpenWrt 24.10.7 SDK
- Target: `ramips/mt7621`
- Arsitektur paket: `mipsel_24kc`
- libssh2: upstream 1.11.1 dengan patch produksi
- Binary: `/usr/bin/passwall-ssh-core`
- Versi awal repository: `1.0.1-r1`

## Build IPK

Buka **Actions → Build OpenWrt IPK → Run workflow** untuk memulai build manual. Workflow juga berjalan saat file source atau konfigurasi build di branch `main` berubah.

Workflow mengunduh SDK OpenWrt 24.10.7, memverifikasi SHA-256 SDK, membangun OpenSSL/zlib/libssh2, menerapkan patch libssh2 melalui satu entrypoint, lalu membangun paket `passwall-ssh-core`.

## Artifact

Build yang berhasil menghasilkan:

- `passwall-ssh-core_1.0.1-r1_mipsel_24kc.ipk`
- `libssh2-1_1.11.1-r1_mipsel_24kc.ipk`
- `ipk.sha256`
- `build-manifest.txt`

## Struktur

- Source C dan header runtime berada di root.
- `Makefile` adalah recipe paket OpenWrt.
- `tools/prepare-libssh2.sh` adalah satu-satunya entrypoint penerapan patch libssh2.
- Implementasi patch disimpan modular di `tools/libssh2/patches/` agar setiap perubahan dapat diperiksa dan dipelihara.
- `tools/mips32/` berisi backend assembly dan generator yang diperlukan untuk target MIPS.
- `.github/workflows/build-ipk.yml` adalah satu-satunya workflow.

Workflow ini hanya membangun dan memvalidasi metadata IPK serta checksum. Workflow tidak menjalankan benchmark, QEMU, atau mengklaim validasi pada router MT7621 fisik.
