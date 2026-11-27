#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
    echo "Usage: $0 <app.ipk> <core.ipk> <libssh2.ipk> <architecture> <output.ipk>" >&2
    exit 2
fi

APP_IPK=$1
CORE_IPK=$2
LIBSSH2_IPK=$3
EXPECTED_ARCH=$4
OUTPUT_IPK=$5

for package in "$APP_IPK" "$CORE_IPK" "$LIBSSH2_IPK"; do
    [ -s "$package" ] || {
        echo "Missing or empty package: $package" >&2
        exit 1
    }
done

command -v dpkg-deb >/dev/null 2>&1 || {
    echo "dpkg-deb is required to merge OpenWrt IPK files." >&2
    exit 1
}
command -v ar >/dev/null 2>&1 || {
    echo "ar is required to merge OpenWrt IPK files." >&2
    exit 1
}

check_package() {
    package=$1
    expected_name=$2
    name=$(dpkg-deb -f "$package" Package 2>/dev/null)
    arch=$(dpkg-deb -f "$package" Architecture 2>/dev/null)
    if [ "$name" != "$expected_name" ]; then
        echo "Unexpected package name in $package: $name (expected $expected_name)" >&2
        exit 1
    fi
    if [ "$arch" != "$EXPECTED_ARCH" ]; then
        echo "Architecture mismatch in $package: $arch (expected $EXPECTED_ARCH)" >&2
        exit 1
    fi
}

check_package "$APP_IPK" "passwall-ssh"
check_package "$CORE_IPK" "passwall-ssh-core"
check_package "$LIBSSH2_IPK" "libssh2-1"

APP_DEPENDS=$(dpkg-deb -f "$APP_IPK" Depends 2>/dev/null || true)
if printf '%s\n' "$APP_DEPENDS" | grep -Eiq 'passwall-ssh-core|libssh2'; then
    echo "The application IPK still declares a separate core/libssh2 dependency." >&2
    exit 1
fi

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/passwall-ssh-merge.XXXXXX")
trap 'rm -rf "$TMP_ROOT"' EXIT HUP INT TERM
DATA_ROOT="$TMP_ROOT/data"
CONTROL_ROOT="$TMP_ROOT/control"
mkdir -p "$DATA_ROOT" "$CONTROL_ROOT"

dpkg-deb -x "$APP_IPK" "$DATA_ROOT" 2>/dev/null
dpkg-deb -x "$CORE_IPK" "$DATA_ROOT" 2>/dev/null
dpkg-deb -x "$LIBSSH2_IPK" "$DATA_ROOT" 2>/dev/null
dpkg-deb -e "$APP_IPK" "$CONTROL_ROOT" 2>/dev/null

[ -x "$DATA_ROOT/usr/bin/passwall-ssh-core" ] || {
    echo "Merged package is missing /usr/bin/passwall-ssh-core." >&2
    exit 1
}
[ -e "$DATA_ROOT/usr/lib/libssh2.so.1" ] || {
    echo "Merged package is missing the libssh2.so.1 runtime library." >&2
    exit 1
}

if command -v readelf >/dev/null 2>&1; then
    readelf -d "$DATA_ROOT/usr/bin/passwall-ssh-core" 2>/dev/null | grep -Fq 'libssh2.so.1' || {
        echo "passwall-ssh-core is not dynamically linked against libssh2.so.1 as expected." >&2
        exit 1
    }
fi

if [ -f "$CONTROL_ROOT/control" ] && grep -q '^Installed-Size:' "$CONTROL_ROOT/control"; then
    INSTALLED_SIZE=$(du -sk "$DATA_ROOT" | awk '{print $1}')
    sed -i "s/^Installed-Size:.*/Installed-Size: $INSTALLED_SIZE/" "$CONTROL_ROOT/control"
fi

mkdir -p "$(dirname "$OUTPUT_IPK")"
(
    cd "$CONTROL_ROOT"
    tar --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
        --owner=0 --group=0 --numeric-owner -czf "$TMP_ROOT/control.tar.gz" .
)
(
    cd "$DATA_ROOT"
    tar --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" \
        --owner=0 --group=0 --numeric-owner -czf "$TMP_ROOT/data.tar.gz" .
)
printf '2.0\n' > "$TMP_ROOT/debian-binary"
rm -f "$OUTPUT_IPK"
ar crD "$OUTPUT_IPK" \
    "$TMP_ROOT/debian-binary" \
    "$TMP_ROOT/control.tar.gz" \
    "$TMP_ROOT/data.tar.gz"

[ "$(dpkg-deb -f "$OUTPUT_IPK" Package 2>/dev/null)" = "passwall-ssh" ]
[ "$(dpkg-deb -f "$OUTPUT_IPK" Architecture 2>/dev/null)" = "$EXPECTED_ARCH" ]
FINAL_DEPENDS=$(dpkg-deb -f "$OUTPUT_IPK" Depends 2>/dev/null || true)
if printf '%s\n' "$FINAL_DEPENDS" | grep -Eiq 'passwall-ssh-core|libssh2'; then
    echo "Merged package unexpectedly depends on a separate core/libssh2 package." >&2
    exit 1
fi

dpkg-deb -c "$OUTPUT_IPK" 2>/dev/null | grep -Fq './usr/bin/passwall-ssh-core'
dpkg-deb -c "$OUTPUT_IPK" 2>/dev/null | grep -Fq './usr/lib/libssh2.so.1'
echo "PASS: created single IPK: $OUTPUT_IPK"
