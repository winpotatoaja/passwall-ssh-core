#!/bin/sh
set -eu

if [ "$#" -ne 9 ]; then
    echo "Usage: $0 <apk-tool> <sdk-dir> <app.apk> <core.apk> <libssh2.apk> <badvpn.apk> <architecture> <app-makefile> <output.apk>" >&2
    exit 2
fi

APK_TOOL=$1
SDK_DIR=$(CDPATH= cd -- "$2" && pwd)
APP_APK=$3
CORE_APK=$4
LIBSSH2_APK=$5
BADVPN_APK=$6
EXPECTED_ARCH=$7
APP_MAKEFILE=$8
OUTPUT_APK=$9

[ -x "$APK_TOOL" ] || { echo "apk tool is missing: $APK_TOOL" >&2; exit 1; }
for package in "$APP_APK" "$CORE_APK" "$LIBSSH2_APK" "$BADVPN_APK"; do
    [ -s "$package" ] || { echo "Missing or empty APK: $package" >&2; exit 1; }
    [ "$(head -c 4 "$package")" = "ADBd" ] || {
        echo "Not an APKv3/ADB package: $package" >&2
        exit 1
    }
done
[ -f "$APP_MAKEFILE" ] || { echo "Application Makefile is missing." >&2; exit 1; }

get_make_var() {
    key=$1
    value=$(awk -F':=' -v key="$key" '$1 ~ "^[[:space:]]*" key "$" { sub(/^[^:]*:[=]/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print; exit }' "$APP_MAKEFILE")
    [ -n "$value" ] || { echo "Missing $key in $APP_MAKEFILE" >&2; exit 1; }
    printf '%s' "$value"
}

PKG_VERSION=$(get_make_var PKG_VERSION)
PKG_RELEASE=$(get_make_var PKG_RELEASE)
PKG_MAINTAINER=$(get_make_var PKG_MAINTAINER)
PKG_LICENSE=$(get_make_var PKG_LICENSE)
DEPENDS_RAW=$(sed -n 's/^[[:space:]]*DEPENDS:=[[:space:]]*//p' "$APP_MAKEFILE" | head -n 1)
[ -n "$DEPENDS_RAW" ] || { echo "Missing application runtime DEPENDS." >&2; exit 1; }
TARGET_STAGING=$(find "$SDK_DIR/staging_dir" -mindepth 1 -maxdepth 1 -type d -name 'target-*' -print -quit)
[ -n "$TARGET_STAGING" ] || { echo "Target staging directory is missing in SDK." >&2; exit 1; }
PKG_INFO_DIR="$TARGET_STAGING/pkginfo"

format_apk_depends() {
    raw=$1
    result=
    normalized=$(printf '%s\n' "$raw" | tr '+' ' ' | sed 's/[(),]/ /g')
    for dep in $normalized; do
        case "$dep" in
            @*|'') continue ;;
        esac
        case "$dep" in
            kmod-*) ;;
            *)
                version_file="$PKG_INFO_DIR/$dep.version"
                if [ -s "$version_file" ]; then
                    abi=$(tr -d '\r\n' < "$version_file")
                    case "$dep" in
                        *[0-9]) dep="$dep-$abi" ;;
                        *) dep="$dep$abi" ;;
                    esac
                fi
                ;;
        esac
        result="${result:+$result }$dep"
    done
    printf '%s' "$result"
}
DEPENDS=$(format_apk_depends "$DEPENDS_RAW")
VERSION="${PKG_VERSION}-r${PKG_RELEASE}"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/passwall-ssh-merge-apk.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

extract_apk() {
    input=$1
    prefix=$2
    mkdir -p "$TMP/$prefix"
    "$APK_TOOL" extract --allow-untrusted --destination "$TMP/$prefix" "$input"
}

extract_apk "$APP_APK" app
extract_apk "$CORE_APK" core
extract_apk "$LIBSSH2_APK" libssh2
extract_apk "$BADVPN_APK" badvpn

DATA="$TMP/final-data"
mkdir -p "$DATA"
cp -a "$TMP/app/." "$DATA/"
cp -a "$TMP/core/." "$DATA/"
cp -a "$TMP/badvpn/." "$DATA/"

# Keep the patched libssh2 private to Passwall-SSH. Never overwrite the
# system /usr/lib/libssh2.so.1 that may be owned by the router's libssh2 package.
PRIVATE_LIBDIR="$DATA/usr/lib/passwall-ssh"
mkdir -p "$PRIVATE_LIBDIR"
LIBSSH2_MATCHES=0
for library in "$TMP/libssh2"/usr/lib/libssh2.so.1*; do
    [ -e "$library" ] || [ -L "$library" ] || continue
    cp -a "$library" "$PRIVATE_LIBDIR/"
    LIBSSH2_MATCHES=$((LIBSSH2_MATCHES + 1))
done
[ "$LIBSSH2_MATCHES" -gt 0 ] || {
    echo "libssh2 APK has no /usr/lib/libssh2.so.1* runtime files." >&2
    exit 1
}

[ -x "$DATA/usr/bin/passwall-ssh-core" ] || {
    echo "Merged APK is missing /usr/bin/passwall-ssh-core." >&2
    exit 1
}
[ -e "$PRIVATE_LIBDIR/libssh2.so.1" ] || {
    echo "Merged APK is missing private libssh2.so.1." >&2
    exit 1
}
[ -f "$PRIVATE_LIBDIR/libssh2.so.1.0.1" ] || {
    echo "Merged APK is missing private libssh2.so.1.0.1." >&2
    exit 1
}
if [ -e "$DATA/usr/lib/libssh2.so.1" ] || [ -L "$DATA/usr/lib/libssh2.so.1" ]; then
    echo "Private bundle must not install over the system libssh2 path." >&2
    exit 1
fi
[ -x "$DATA/usr/bin/badvpn-tun2socks" ] || {
    echo "Merged APK is missing /usr/bin/badvpn-tun2socks." >&2
    exit 1
}
[ -x "$DATA/usr/bin/dnstt-client" ] || {
    echo "Merged APK is missing /usr/bin/dnstt-client." >&2
    exit 1
}

if command -v readelf >/dev/null 2>&1; then
    CORE_DYNAMIC=$(readelf -d "$DATA/usr/bin/passwall-ssh-core")
    printf '%s\n' "$CORE_DYNAMIC" | grep -Fq 'libssh2.so.1' || {
        echo "passwall-ssh-core is not dynamically linked against libssh2.so.1." >&2
        exit 1
    }
    printf '%s\n' "$CORE_DYNAMIC" | grep -Fq '/usr/lib/passwall-ssh' || {
        echo "passwall-ssh-core has no private libssh2 RUNPATH." >&2
        exit 1
    }
fi

# Discard bookkeeping from the temporary component APKs and register the
# combined payload as one apk package, as OpenWrt's package-pack.mk does.
rm -rf "$DATA/lib/apk/packages"
PKG_META="$DATA/lib/apk/packages"
mkdir -p "$PKG_META"
(
    cd "$DATA"
    find . \( -type f -o -type l \) -printf '/%P\n' | LC_ALL=C sort
) > "$TMP/passwall-ssh.list"
mv "$TMP/passwall-ssh.list" "$PKG_META/passwall-ssh.list"

printf '%s\n' \
    '/etc/config/passwall-ssh' \
    '/etc/config/passwall-ssh-slowdns' \
    > "$PKG_META/passwall-ssh.conffiles"
: > "$PKG_META/passwall-ssh.conffiles_static"
while IFS= read -r path; do
    [ -f "$DATA$path" ] || continue
    checksum=$(sha256sum "$DATA$path" | awk '{print $1}')
    printf '%s %s\n' "$path" "$checksum" >> "$PKG_META/passwall-ssh.conffiles_static"
done < "$PKG_META/passwall-ssh.conffiles"

# OpenWrt's default package lifecycle hooks are retained for apk installs.
cat > "$TMP/post-install" <<'SCRIPT'
#!/bin/sh
[ "$IPKG_NO_SCRIPT" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="passwall-ssh"
add_group_and_user
default_postinst
SCRIPT
cat > "$TMP/post-upgrade" <<'SCRIPT'
#!/bin/sh
export PKG_UPGRADE=1
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="passwall-ssh"
add_group_and_user
default_postinst
SCRIPT
cat > "$TMP/pre-deinstall" <<'SCRIPT'
#!/bin/sh
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
export root="${IPKG_INSTROOT}"
export pkgname="passwall-ssh"
default_prerm
SCRIPT
chmod 0755 "$TMP/post-install" "$TMP/post-upgrade" "$TMP/pre-deinstall"

mkdir -p "$(dirname "$OUTPUT_APK")"
SOURCE_DATE_EPOCH=0 "$APK_TOOL" mkpkg \
    --info "name:passwall-ssh" \
    --info "version:$VERSION" \
    --info "description:Passwall-SSH LuCI application with bundled SSH core and SlowDNS" \
    --info "arch:$EXPECTED_ARCH" \
    --info "license:$PKG_LICENSE" \
    --info "origin:passwall-ssh" \
    --info "url:https://github.com/winpotatoaja/passwall-ssh-core" \
    --info "maintainer:$PKG_MAINTAINER" \
    --info "depends:$DEPENDS" \
    --script "post-install:$TMP/post-install" \
    --script "post-upgrade:$TMP/post-upgrade" \
    --script "pre-deinstall:$TMP/pre-deinstall" \
    --files "$DATA" \
    --output "$OUTPUT_APK"

[ -s "$OUTPUT_APK" ] || { echo "apk mkpkg did not create $OUTPUT_APK" >&2; exit 1; }
[ "$(head -c 4 "$OUTPUT_APK")" = "ADBd" ] || {
    echo "Final package is not APKv3/ADB: $OUTPUT_APK" >&2
    exit 1
}

CHECK="$TMP/final-check"
mkdir -p "$CHECK"
"$APK_TOOL" extract --allow-untrusted --destination "$CHECK" "$OUTPUT_APK"
for member in \
    "$CHECK/usr/bin/passwall-ssh-core" \
    "$CHECK/usr/lib/passwall-ssh/libssh2.so.1" \
    "$CHECK/usr/lib/passwall-ssh/libssh2.so.1.0.1" \
    "$CHECK/usr/bin/badvpn-tun2socks" \
    "$CHECK/usr/bin/dnstt-client" \
    "$CHECK/lib/apk/packages/passwall-ssh.list"; do
    [ -e "$member" ] || [ -L "$member" ] || {
        echo "Final APK is missing required payload: $member" >&2
        exit 1
    }
done
[ -f "$CHECK/lib/apk/packages/passwall-ssh.conffiles" ]
[ -f "$CHECK/lib/apk/packages/passwall-ssh.conffiles_static" ]

echo "PASS: created one OpenWrt 25 APK: $OUTPUT_APK"
echo "Package: passwall-ssh"
echo "Version: $VERSION"
echo "Architecture: $EXPECTED_ARCH"
echo "Dependencies: $DEPENDS"
