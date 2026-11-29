#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <openwrt-sdk-dir> <passwall-ssh-package-dir> <architecture> <output-dir>" >&2
    exit 2
fi

SDK_DIR=$(CDPATH= cd -- "$1" && pwd)
PACKAGE_DIR=$(CDPATH= cd -- "$2" && pwd)
PROJECT_ROOT=$(CDPATH= cd -- "$PACKAGE_DIR/../.." && pwd)
ARCH=$3
OUTPUT_DIR=$4
MAKEFILE="$PACKAGE_DIR/Makefile"
APK_TOOL="$SDK_DIR/staging_dir/host/bin/apk"

[ -x "$APK_TOOL" ] || { echo "SDK apk tool is missing: $APK_TOOL" >&2; exit 1; }
[ -d "$PACKAGE_DIR/files" ] || { echo "Package files directory is missing." >&2; exit 1; }
[ -f "$MAKEFILE" ] || { echo "Package Makefile is missing." >&2; exit 1; }

get_make_var() {
    key=$1
    value=$(awk -F':=' -v key="$key" '$1 ~ "^[[:space:]]*" key "$" { sub(/^[^:]*:[=]/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print; exit }' "$MAKEFILE")
    [ -n "$value" ] || { echo "Missing $key in $MAKEFILE" >&2; exit 1; }
    printf '%s' "$value"
}

PKG_VERSION=$(get_make_var PKG_VERSION)
PKG_RELEASE=$(get_make_var PKG_RELEASE)
PKG_MAINTAINER=$(get_make_var PKG_MAINTAINER)
PKG_LICENSE=$(get_make_var PKG_LICENSE)
DEPENDS_RAW=$(sed -n 's/^[[:space:]]*DEPENDS:=[[:space:]]*//p' "$MAKEFILE" | head -n 1)
[ -n "$DEPENDS_RAW" ] || { echo "Missing DEPENDS in Package/passwall-ssh." >&2; exit 1; }
TARGET_STAGING=$(find "$SDK_DIR/staging_dir" -mindepth 1 -maxdepth 1 -type d -name 'target-*' -print -quit)
[ -n "$TARGET_STAGING" ] || { echo "Target staging directory is missing in SDK." >&2; exit 1; }
PKG_INFO_DIR="$TARGET_STAGING/pkginfo"

# Match OpenWrt 25 package-pack.mk: append ABI versions from staging pkginfo,
# except for kmod-* packages, which intentionally do not get ABI suffixes.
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

TMP=$(mktemp -d "${TMPDIR:-/tmp}/passwall-ssh-app-apk.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
ROOT="$TMP/root"
mkdir -p "$ROOT"
cp -a "$PACKAGE_DIR/files/." "$ROOT/"
[ -s "$PROJECT_ROOT/LICENSE" ] || { echo "Root MIT license is missing." >&2; exit 1; }
mkdir -p "$ROOT/usr/share/licenses/passwall-ssh"
cp "$PROJECT_ROOT/LICENSE" "$ROOT/usr/share/licenses/passwall-ssh/LICENSE"
chmod 0644 "$ROOT/usr/share/licenses/passwall-ssh/LICENSE"

[ -f "$ROOT/etc/init.d/passwall-ssh" ] || { echo "Missing init script in package files." >&2; exit 1; }
[ -f "$ROOT/etc/config/passwall-ssh" ] || { echo "Missing SSH UCI config." >&2; exit 1; }
[ -f "$ROOT/etc/config/passwall-ssh-slowdns" ] || { echo "Missing SlowDNS UCI config." >&2; exit 1; }

if [ -d "$ROOT/usr/bin" ]; then
    find "$ROOT/usr/bin" -maxdepth 1 -type f -exec chmod 0755 {} +
fi
chmod 0755 "$ROOT/etc/init.d/passwall-ssh"
if [ -d "$ROOT/usr/share/passwall-ssh" ]; then
    find "$ROOT/usr/share/passwall-ssh" -maxdepth 1 -type f -name '*.sh' -exec chmod 0755 {} +
fi

# OpenWrt 25 uses apk-tools v3 metadata under /lib/apk/packages.
PKG_META="$ROOT/lib/apk/packages"
mkdir -p "$PKG_META"
(
    cd "$ROOT"
    find . \( -type f -o -type l \) -printf '/%P\n' | LC_ALL=C sort
) > "$TMP/passwall-ssh.list"
mv "$TMP/passwall-ssh.list" "$PKG_META/passwall-ssh.list"

printf '%s\n' \
    '/etc/config/passwall-ssh' \
    '/etc/config/passwall-ssh-slowdns' \
    > "$PKG_META/passwall-ssh.conffiles"
: > "$PKG_META/passwall-ssh.conffiles_static"
while IFS= read -r path; do
    [ -f "$ROOT$path" ] || continue
    checksum=$(sha256sum "$ROOT$path" | awk '{print $1}')
    printf '%s %s\n' "$path" "$checksum" >> "$PKG_META/passwall-ssh.conffiles_static"
done < "$PKG_META/passwall-ssh.conffiles"

mkdir -p "$OUTPUT_DIR"
OUT="$OUTPUT_DIR/passwall-ssh_${VERSION}.apk"
SOURCE_DATE_EPOCH=0 "$APK_TOOL" mkpkg \
    --info "name:passwall-ssh" \
    --info "version:$VERSION" \
    --info "description:Passwall-SSH LuCI application with SSH core and SlowDNS" \
    --info "arch:$ARCH" \
    --info "license:$PKG_LICENSE" \
    --info "origin:passwall-ssh" \
    --info "url:https://github.com/winpotatoaja/passwall-ssh-core" \
    --info "maintainer:$PKG_MAINTAINER" \
    --info "depends:$DEPENDS" \
    --files "$ROOT" \
    --output "$OUT"

[ -s "$OUT" ] || { echo "apk mkpkg did not create $OUT" >&2; exit 1; }
MAGIC=$(head -c 4 "$OUT")
[ "$MAGIC" = "ADBd" ] || { echo "Output is not an APKv3/ADB package: $OUT" >&2; exit 1; }

CHECK="$TMP/check"
mkdir -p "$CHECK"
"$APK_TOOL" extract --allow-untrusted --destination "$CHECK" "$OUT"
[ -f "$CHECK/etc/config/passwall-ssh" ]
[ -f "$CHECK/etc/config/passwall-ssh-slowdns" ]
[ -s "$CHECK/usr/share/licenses/passwall-ssh/LICENSE" ]
echo "PASS: created OpenWrt 25 APK base package $OUT"
