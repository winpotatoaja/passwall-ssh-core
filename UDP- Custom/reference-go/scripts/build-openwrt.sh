#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="$PROJECT_DIR/dist/openwrt"
if [ "$#" -gt 0 ] && [ -n "$1" ]; then
  OUTPUT_DIR="$1"
fi

mkdir -p "$OUTPUT_DIR/openwrt-x86_64" "$OUTPUT_DIR/openwrt-mt7621"
cd "$PROJECT_DIR"

printf '%s\n' "Building OpenWrt x86_64 (linux/amd64, static Go binary)..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" \
  -o "$OUTPUT_DIR/openwrt-x86_64/udpc-socks5" ./cmd/udpc-socks5
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" \
  -o "$OUTPUT_DIR/openwrt-x86_64/udpc-socks5-check" ./cmd/udpc-socks5-check

printf '%s\n' "Building OpenWrt MT7621 candidate (linux/mipsle, soft-float)..."
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -trimpath -ldflags="-s -w" \
  -o "$OUTPUT_DIR/openwrt-mt7621/udpc-socks5" ./cmd/udpc-socks5
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -trimpath -ldflags="-s -w" \
  -o "$OUTPUT_DIR/openwrt-mt7621/udpc-socks5-check" ./cmd/udpc-socks5-check

cp "$PROJECT_DIR/OPENWRT-TEST.md" "$OUTPUT_DIR/README-OPENWRT-TEST.md"

(
  cd "$OUTPUT_DIR"
  tar -czf udpc-socks5-openwrt-x86_64.tar.gz \
    -C openwrt-x86_64 udpc-socks5 udpc-socks5-check
  tar -czf udpc-socks5-openwrt-mt7621-mipsel.tar.gz \
    -C openwrt-mt7621 udpc-socks5 udpc-socks5-check
  sha256sum \
    udpc-socks5-openwrt-x86_64.tar.gz \
    udpc-socks5-openwrt-mt7621-mipsel.tar.gz > SHA256SUMS
)

printf '%s\n' "Build outputs:"
printf '  %s\n' \
  "$OUTPUT_DIR/udpc-socks5-openwrt-x86_64.tar.gz" \
  "$OUTPUT_DIR/udpc-socks5-openwrt-mt7621-mipsel.tar.gz" \
  "$OUTPUT_DIR/SHA256SUMS"
