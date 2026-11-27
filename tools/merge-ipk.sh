#!/bin/sh
set -eu

if [ "$#" -ne 6 ]; then
    echo "Usage: $0 <app.ipk> <core.ipk> <libssh2.ipk> <badvpn-tun2socks.ipk> <architecture> <output.ipk>" >&2
    exit 2
fi

APP_IPK=$1
CORE_IPK=$2
LIBSSH2_IPK=$3
BADVPN_IPK=$4
EXPECTED_ARCH=$5
OUTPUT_IPK=$6

for package in "$APP_IPK" "$CORE_IPK" "$LIBSSH2_IPK" "$BADVPN_IPK"; do
    [ -s "$package" ] || { echo "Missing or empty package: $package" >&2; exit 1; }
done
command -v tar >/dev/null 2>&1 || { echo "tar is required." >&2; exit 1; }
command -v gzip >/dev/null 2>&1 || { echo "gzip is required." >&2; exit 1; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/passwall-ssh-merge.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

extract_ipk() {
    input=$1
    prefix=$2
    mkdir -p "$TMP/$prefix/outer" "$TMP/$prefix/control" "$TMP/$prefix/data"
    tar -xzf "$input" -C "$TMP/$prefix/outer"
    for member in debian-binary control.tar.gz data.tar.gz; do
        [ -s "$TMP/$prefix/outer/$member" ] || {
            echo "$input is not a valid OpenWrt tar-format IPK (missing $member)." >&2
            exit 1
        }
    done
    [ "$(cat "$TMP/$prefix/outer/debian-binary")" = "2.0" ] || {
        echo "Unsupported IPK format version in $input." >&2
        exit 1
    }
    tar -xzf "$TMP/$prefix/outer/control.tar.gz" -C "$TMP/$prefix/control"
    tar -xzf "$TMP/$prefix/outer/data.tar.gz" -C "$TMP/$prefix/data"
    [ -f "$TMP/$prefix/control/control" ] || {
        echo "$input has no control metadata." >&2
        exit 1
    }
}

control_field() {
    control=$1
    field=$2
    awk -F: -v key="$field" '$1 == key { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }' "$control"
}

check_meta() {
    control=$1
    expected_name=$2
    expected_version=$3
    package=$(control_field "$control" Package)
    version=$(control_field "$control" Version)
    arch=$(control_field "$control" Architecture)
    [ "$package" = "$expected_name" ] || {
        echo "Unexpected package name: $package (expected $expected_name)." >&2
        exit 1
    }
    [ "$version" = "$expected_version" ] || {
        echo "Unexpected version for $package: $version (expected $expected_version)." >&2
        exit 1
    }
    [ "$arch" = "$EXPECTED_ARCH" ] || {
        echo "Architecture mismatch for $package: $arch (expected $EXPECTED_ARCH)." >&2
        exit 1
    }
}

extract_ipk "$APP_IPK" app
extract_ipk "$CORE_IPK" core
extract_ipk "$LIBSSH2_IPK" libssh2
extract_ipk "$BADVPN_IPK" badvpn

APP_CONTROL="$TMP/app/control/control"
CORE_CONTROL="$TMP/core/control/control"
LIBSSH2_CONTROL="$TMP/libssh2/control/control"
BADVPN_CONTROL="$TMP/badvpn/control/control"
check_meta "$APP_CONTROL" passwall-ssh 6.2.1-r3
check_meta "$CORE_CONTROL" passwall-ssh-core 1.0.1-r1
check_meta "$LIBSSH2_CONTROL" libssh2-1 1.11.1-r1
check_meta "$BADVPN_CONTROL" badvpn-tun2socks 1.999.130-r5

APP_DEPENDS=$(control_field "$APP_CONTROL" Depends || true)
CORE_DEPENDS=$(control_field "$CORE_CONTROL" Depends || true)
LIBSSH2_DEPENDS=$(control_field "$LIBSSH2_CONTROL" Depends || true)
BADVPN_DEPENDS=$(control_field "$BADVPN_CONTROL" Depends || true)

DATA="$TMP/final-data"
CONTROL="$TMP/final-control"
mkdir -p "$DATA" "$CONTROL"
cp -a "$TMP/app/data/." "$DATA/"
cp -a "$TMP/core/data/." "$DATA/"
cp -a "$TMP/libssh2/data/." "$DATA/"
cp -a "$TMP/badvpn/data/." "$DATA/"
cp -a "$TMP/app/control/." "$CONTROL/"

# Preserve dependencies from every merged package, omitting only the two
# package names whose payload has been absorbed into this application IPK.
FINAL_DEPENDS=$(printf '%s\n' "$APP_DEPENDS" "$CORE_DEPENDS" "$LIBSSH2_DEPENDS" "$BADVPN_DEPENDS" \
    | tr ',' '\n' \
    | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
    | awk 'NF && $0 !~ /^(passwall-ssh-core|libssh2-1|badvpn-tun2socks)([[:space:]]|\(|$)/ && !seen[$0]++ { if (out) out=out ", " $0; else out=$0 } END { print out }')
if grep -q '^Depends:' "$CONTROL/control"; then
    if [ -n "$FINAL_DEPENDS" ]; then
        sed -i "s/^Depends:.*/Depends: $FINAL_DEPENDS/" "$CONTROL/control"
    else
        sed -i '/^Depends:/d' "$CONTROL/control"
    fi
elif [ -n "$FINAL_DEPENDS" ]; then
    printf 'Depends: %s\n' "$FINAL_DEPENDS" >> "$CONTROL/control"
fi

[ -x "$DATA/usr/bin/passwall-ssh-core" ] || {
    echo "Merged package is missing /usr/bin/passwall-ssh-core." >&2
    exit 1
}
[ -e "$DATA/usr/lib/libssh2.so.1" ] || {
    echo "Merged package is missing /usr/lib/libssh2.so.1." >&2
    exit 1
}
[ -x "$DATA/usr/bin/badvpn-tun2socks" ] || {
    echo "Merged package is missing /usr/bin/badvpn-tun2socks." >&2
    exit 1
}
if command -v readelf >/dev/null 2>&1; then
    readelf -d "$DATA/usr/bin/passwall-ssh-core" | grep -Fq 'libssh2.so.1' || {
        echo "passwall-ssh-core is not dynamically linked against libssh2.so.1." >&2
        exit 1
    }
fi

INSTALLED_SIZE=$(tar --format=gnu --numeric-owner -cf - -C "$DATA" . | wc -c | tr -d ' ')
if grep -q '^Installed-Size:' "$CONTROL/control"; then
    sed -i "s/^Installed-Size:.*/Installed-Size: $INSTALLED_SIZE/" "$CONTROL/control"
else
    printf '\nInstalled-Size: %s\n' "$INSTALLED_SIZE" >> "$CONTROL/control"
fi

mkdir -p "$(dirname "$OUTPUT_IPK")" "$TMP/final-outer"
printf '2.0\n' > "$TMP/final-outer/debian-binary"
(
    cd "$DATA"
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - . | gzip -n -c > "$TMP/final-outer/data.tar.gz"
)
(
    cd "$CONTROL"
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - . | gzip -n -c > "$TMP/final-outer/control.tar.gz"
)
(
    cd "$TMP/final-outer"
    tar --format=gnu --numeric-owner --owner=0 --group=0 \
        --mtime="@${SOURCE_DATE_EPOCH:-0}" -cf - \
        ./debian-binary ./data.tar.gz ./control.tar.gz | gzip -n -c > "$OUTPUT_IPK"
)

FINAL_OUTER="$TMP/final-check"
mkdir -p "$FINAL_OUTER"
tar -xzf "$OUTPUT_IPK" -C "$FINAL_OUTER"
test "$(cat "$FINAL_OUTER/debian-binary")" = "2.0"
tar -xOf "$FINAL_OUTER/control.tar.gz" ./control > "$TMP/final-check.control"
[ "$(control_field "$TMP/final-check.control" Package)" = "passwall-ssh" ]
[ "$(control_field "$TMP/final-check.control" Version)" = "6.2.1-r3" ]
[ "$(control_field "$TMP/final-check.control" Architecture)" = "$EXPECTED_ARCH" ]
FINAL_DEPENDS=$(control_field "$TMP/final-check.control" Depends || true)
if printf '%s\n' "$FINAL_DEPENDS" | grep -Eiq '(^|[,[:space:]])(passwall-ssh-core|libssh2-1|badvpn-tun2socks)([,[:space:]]|$)'; then
    echo "Final IPK unexpectedly depends on separate core/libssh2 packages." >&2
    exit 1
fi

tar -tzf "$FINAL_OUTER/data.tar.gz" | grep -Eq '^\./usr/bin/passwall-ssh-core$'
tar -tzf "$FINAL_OUTER/data.tar.gz" | grep -Eq '^\./usr/lib/libssh2\.so\.1
echo "Package: passwall-ssh"
echo "Version: 6.2.1-r3"
echo "Architecture: $EXPECTED_ARCH"
echo "Dependencies: ${FINAL_DEPENDS:-none}"

tar -tzf "$FINAL_OUTER/data.tar.gz" | grep -Eq '^\./usr/bin/badvpn-tun2socks
echo "Package: passwall-ssh"
echo "Version: 6.2.1-r3"
echo "Architecture: $EXPECTED_ARCH"
echo "Dependencies: ${FINAL_DEPENDS:-none}"

echo "PASS: created one OpenWrt IPK: $OUTPUT_IPK"
echo "Package: passwall-ssh"
echo "Version: 6.2.1-r3"
echo "Architecture: $EXPECTED_ARCH"
echo "Dependencies: ${FINAL_DEPENDS:-none}"
