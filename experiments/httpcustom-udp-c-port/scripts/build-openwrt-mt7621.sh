#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
SDK_ROOT=${OPENWRT_SDK_ROOT:?Set OPENWRT_SDK_ROOT to the extracted OpenWrt 24.10.6 MT7621 SDK}
SDK_ROOT=$(CDPATH= cd -- "$SDK_ROOT" && pwd)
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
OUT_DIR="$ROOT_DIR/.build/openwrt-mt7621"
DEPS_DIR="$OUT_DIR/deps"
NGTCP2_VERSION=1.7.0
NGTCP2_SHA256=e07c79090f96f6738fabab2129657c53f0cc05164de3662592581ca5425617b1
NGTCP2_ARCHIVE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION.tar.xz"
NGTCP2_SOURCE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION"
NGTCP2_BUILD="$DEPS_DIR/ngtcp2-build"

TOOLCHAIN_DIR=
for candidate in "$SDK_ROOT"/staging_dir/toolchain-mipsel_24kc_*_musl; do
    if [ -d "$candidate" ]; then TOOLCHAIN_DIR=$candidate; break; fi
done
test -n "$TOOLCHAIN_DIR"
SYSROOT="$SDK_ROOT/staging_dir/target-mipsel_24kc_musl"
TARGET_PREFIX="$TOOLCHAIN_DIR/bin/mipsel-openwrt-linux-musl-"
TARGET_CC="${TARGET_PREFIX}gcc"
TARGET_AR="${TARGET_PREFIX}ar"
TARGET_RANLIB="${TARGET_PREFIX}ranlib"
TARGET_STRIP="${TARGET_PREFIX}strip"
TARGET_READELF="${TARGET_PREFIX}readelf"
HOST_PKG_CONFIG=$(command -v pkg-config)

test -x "$TARGET_CC"
test -x "$TARGET_READELF"
test -d "$SYSROOT"

mkdir -p "$OUT_DIR" "$DEPS_DIR"

printf '%s\n' "== OpenWrt SDK: 24.10.6 / ramips-mt7621 / mipsel_24kc =="
printf '%s\n' "== Enable target development libraries =="
if [ ! -f "$SDK_ROOT/package/feeds/packages/gnutls/Makefile" ]; then
    (cd "$SDK_ROOT" && ./scripts/feeds update packages && ./scripts/feeds install -p packages gnutls gettext-full)
fi

cat >> "$SDK_ROOT/.config" <<'CONFIG'
CONFIG_PACKAGE_libgmp=y
CONFIG_PACKAGE_libnettle=y
CONFIG_PACKAGE_libgnutls=y
CONFIG_GNUTLS_ALPN=y
CONFIG_PACKAGE_libopenssl=y
CONFIG_PACKAGE_libatomic=y
CONFIG_PACKAGE_libgcc=y
CONFIG_PACKAGE_libpthread=y
CONFIG_PACKAGE_libstdcpp=n
CONFIG_PACKAGE_libopenssl-conf=n
CONFIG_PACKAGE_libopenssl-util=n
CONFIG_OPENSSL_WITH_ASM=y
CONFIG_OPENSSL_WITH_TLS13=y
CONFIG_OPENSSL_WITH_CHACHA_POLY1305=y
CONFIG_OPENSSL_PREFER_CHACHA_OVER_GCM=y
CONFIG_LIBNETTLE_MINI=n
CONFIG_GNUTLS_PKCS11=n
CONFIG_GNUTLS_EXT_LIBTASN1=n
CONFIG_GNUTLS_TPM=n
CONFIG_GNUTLS_CRYPTODEV=n
CONFIG_PACKAGE_libgnutls-dane=n
CONFIG_PACKAGE_gnutls-utils=n
CONFIG_PACKAGE_certtool=n
CONFIG_PACKAGE_libgnutls-dane=n
CONFIG_PACKAGE_libopenssl-legacy=n
CONFIG_PACKAGE_libopenssl-conf=n
CONFIG_PACKAGE_openssl-util=n
CONFIG_PACKAGE_libopenssl-afalg=n
CONFIG_PACKAGE_libopenssl-devcrypto=n
CONFIG_PACKAGE_libopenssl-padlock=n
CONFIG_PACKAGE_libopenssl-conf=n
CONFIG_PACKAGE_libopenssl-legacy=n
CONFIG_PACKAGE_libopenssl-util=n
CONFIG_PACKAGE_libopenssl=n
CONFIG_PACKAGE_libgnutls=n
CONFIG_PACKAGE_libnettle=n
CONFIG_PACKAGE_libgmp=n
CONFIG_PACKAGE_libatomic=n
CONFIG_PACKAGE_libgcc=n
CONFIG_PACKAGE_libpthread=n
CONFIG_PACKAGE_libstdcpp=n
CONFIG_PACKAGE_libopenssl=y
CONFIG_PACKAGE_libgnutls=y
CONFIG_PACKAGE_libnettle=y
CONFIG_PACKAGE_libgmp=y
CONFIG_PACKAGE_libatomic=y
CONFIG_PACKAGE_libgcc=y
CONFIG_PACKAGE_libpthread=y
CONFIG_OPENSSL_ENGINE=n
CONFIG_OPENSSL_SMALL_FOOTPRINT=n
CONFIG_LIBNETTLE_MINI=n
CONFIG_GNUTLS_ALPN=y
CONFIG_PACKAGE_libgnutls-dane=n
CONFIG_PACKAGE_libgnutls=y
CONFIG_PACKAGE_libopenssl=y
CONFIG_PACKAGE_libnettle=y
CONFIG_PACKAGE_libgmp=y
CONFIG_PACKAGE_libatomic=y
CONFIG
(cd "$SDK_ROOT" && make defconfig)

printf '%s\n' "== Build target crypto dependencies into the SDK staging sysroot =="
make -C "$SDK_ROOT" -j"$JOBS" package/libs/gmp/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/nettle/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/openssl/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/feeds/packages/gnutls/compile V=s

test -f "$SYSROOT/usr/include/gnutls/gnutls.h"
test -f "$SYSROOT/usr/include/openssl/evp.h"
test -e "$SYSROOT/usr/lib/libgnutls.so"
test -e "$SYSROOT/usr/lib/libcrypto.so"

printf '%s\n' "== Download and cross-build pinned ngtcp2 with the GnuTLS crypto backend =="
if [ ! -f "$NGTCP2_ARCHIVE" ]; then
    curl -fL --retry 3 "https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.xz" -o "$NGTCP2_ARCHIVE"
fi
printf '%s  %s\n' "$NGTCP2_SHA256" "$NGTCP2_ARCHIVE" | sha256sum -c -
if [ ! -d "$NGTCP2_SOURCE" ]; then
    tar -xJf "$NGTCP2_ARCHIVE" -C "$DEPS_DIR"
fi

export CC="$TARGET_CC"
export AR="$TARGET_AR"
export RANLIB="$TARGET_RANLIB"
export PKG_CONFIG="$HOST_PKG_CONFIG"
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export PKG_CONFIG_LIBDIR="$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR"
export CFLAGS="-Os -pipe"
export LDFLAGS="-L$SYSROOT/usr/lib -Wl,-rpath-link,$SYSROOT/usr/lib"

cmake -S "$NGTCP2_SOURCE" -B "$NGTCP2_BUILD" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=mips \
    -DCMAKE_C_COMPILER="$TARGET_CC" \
    -DCMAKE_AR="$TARGET_AR" \
    -DCMAKE_RANLIB="$TARGET_RANLIB" \
    -DCMAKE_SYSROOT="$SYSROOT" \
    -DCMAKE_FIND_ROOT_PATH="$SYSROOT" \
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY \
    -DCMAKE_PREFIX_PATH="$SYSROOT/usr" \
    -DPKG_CONFIG_EXECUTABLE="$HOST_PKG_CONFIG" \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_INSTALL_PREFIX="$SYSROOT/usr" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_GNUTLS=ON \
    -DENABLE_OPENSSL=OFF \
    -DENABLE_BORINGSSL=OFF \
    -DENABLE_PICOTLS=OFF \
    -DENABLE_WOLFSSL=OFF \
    -DENABLE_SHARED_LIB=ON \
    -DENABLE_STATIC_LIB=ON \
    -DBUILD_TESTING=OFF
cmake --build "$NGTCP2_BUILD" --parallel "$JOBS"
cmake --install "$NGTCP2_BUILD"

printf '%s\n' "== Cross-compile the native C SOCKS5 frontend =="
mkdir -p "$OUT_DIR"
"$TARGET_CC" \
    -I"$ROOT_DIR/include" \
    -I"$SYSROOT/usr/include" \
    -Os -pipe -std=c11 -Wall -Wextra -Wpedantic -Werror \
    "$ROOT_DIR/src/wire.c" \
    "$ROOT_DIR/src/udp_frag.c" \
    "$ROOT_DIR/src/xplus_ports.c" \
    "$ROOT_DIR/src/quic_gnutls_tls.c" \
    "$ROOT_DIR/src/quic_transport.c" \
    "$ROOT_DIR/src/socks5.c" \
    "$ROOT_DIR/cmd/udpc-hysteria-socks5/main.c" \
    -L"$SYSROOT/usr/lib" \
    -Wl,-rpath-link,"$SYSROOT/usr/lib" \
    -Wl,-z,relro -Wl,-z,now \
    -lngtcp2_crypto_gnutls -lngtcp2 -lgnutls -lcrypto \
    -o "$OUT_DIR/udpc-hysteria-socks5"

"$TARGET_STRIP" --strip-unneeded "$OUT_DIR/udpc-hysteria-socks5"
"$TARGET_READELF" -h "$OUT_DIR/udpc-hysteria-socks5" | grep -q 'Class:.*ELF32'
"$TARGET_READELF" -h "$OUT_DIR/udpc-hysteria-socks5" | grep -q 'Machine:.*MIPS'
"$TARGET_READELF" -l "$OUT_DIR/udpc-hysteria-socks5" | grep -q 'Requesting program interpreter'
"$TARGET_READELF" -d "$OUT_DIR/udpc-hysteria-socks5" > "$OUT_DIR/dynamic-dependencies.txt"

{
    printf '%s\n' "OpenWrt release: 24.10.6"
    printf '%s\n' "Target: ramips/mt7621"
    printf '%s\n' "Architecture: mipsel_24kc"
    printf '%s\n' "Compiler: $TARGET_CC"
    printf '%s\n' "ngtcp2: $NGTCP2_VERSION (GnuTLS backend)"
    printf '%s\n' "Binary: udpc-hysteria-socks5"
    printf '%s\n' "Runtime: not executed by this cross-build workflow"
} > "$OUT_DIR/BUILD_INFO.txt"

printf '%s\n' "PASS: OpenWrt MT7621 cross-build produced an ELF32 MIPS SOCKS5 binary."
printf 'Binary size: '
wc -c < "$OUT_DIR/udpc-hysteria-socks5"
printf 'ELF interpreter and dependencies: '
grep -E 'interpreter|NEEDED' "$OUT_DIR/dynamic-dependencies.txt" || true
