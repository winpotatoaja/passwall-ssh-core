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
IPKG_BUILD="$SDK_DIR/scripts/ipkg-build"

[ -x "$IPKG_BUILD" ] || { echo "SDK ipkg-build helper is missing: $IPKG_BUILD" >&2; exit 1; }
[ -d "$PACKAGE_DIR/files" ] || { echo "Package files directory is missing." >&2; exit 1; }
[ -f "$MAKEFILE" ] || { echo "Package Makefile is missing." >&2; exit 1; }

get_make_var() {
    key=$1
    value=$(awk -F':=' -v key="$key" '$1 == key { print $2; exit }' "$MAKEFILE")
    [ -n "$value" ] || { echo "Missing $key in $MAKEFILE" >&2; exit 1; }
    printf '%s' "$value"
}

PKG_VERSION=$(get_make_var PKG_VERSION)
PKG_RELEASE=$(get_make_var PKG_RELEASE)
PKG_MAINTAINER=$(get_make_var PKG_MAINTAINER)
DEPENDS_RAW=$(sed -n 's/^[[:space:]]*DEPENDS:=[[:space:]]*//p' "$MAKEFILE" | head -n 1)
[ -n "$DEPENDS_RAW" ] || { echo "Missing DEPENDS in Package/passwall-ssh." >&2; exit 1; }
DEPENDS=$(printf '%s\n' "$DEPENDS_RAW" | sed 's/+/ /g' | xargs | sed 's/ /, /g')
VERSION="${PKG_VERSION}-r${PKG_RELEASE}"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/passwall-ssh-app-ipk.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
ROOT="$TMP/root"
mkdir -p "$ROOT/CONTROL"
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

cat > "$ROOT/CONTROL/control" <<CONTROL
Package: passwall-ssh
Version: $VERSION
Depends: $DEPENDS
Architecture: $ARCH
Section: net
Priority: optional
Maintainer: $PKG_MAINTAINER
Description: Passwall-SSH LuCI application with bundled SSH core and SlowDNS
CONTROL
cat > "$ROOT/CONTROL/conffiles" <<'CONFFILES'
/etc/config/passwall-ssh
/etc/config/passwall-ssh-slowdns
CONFFILES

mkdir -p "$OUTPUT_DIR"
"$IPKG_BUILD" "$ROOT" "$OUTPUT_DIR"
OUT="$OUTPUT_DIR/passwall-ssh_${VERSION}_${ARCH}.ipk"
[ -s "$OUT" ] || { echo "ipkg-build did not create $OUT" >&2; exit 1; }
echo "PASS: created application base IPK $OUT"
