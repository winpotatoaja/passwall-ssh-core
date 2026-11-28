#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PARSER="$ROOT/package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-client.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

run_parser() {
  local text="$1"
  local expected="$2"
  local case_name="$3"
  local log="$TMP/$case_name.log"
  printf '%s\n' "$text" > "$log"
  PASSWALL_SSH_LOG="$log" \
  PASSWALL_SSH_AUTH_FAILED_FILE="$TMP/$case_name.auth" \
  PASSWALL_SSH_KEX_FAILED_FILE="$TMP/$case_name.kex" \
  PASSWALL_SSH_NEED_RESTART_FILE="$TMP/$case_name.restart" \
    sh "$PARSER" --once 0 "2026-11-28 00:00:00"

  case "$expected" in
    auth) test -f "$TMP/$case_name.auth" ;;
    kex) test -f "$TMP/$case_name.kex" ;;
    restart) test -f "$TMP/$case_name.restart" ;;
    none)
      test ! -e "$TMP/$case_name.auth"
      test ! -e "$TMP/$case_name.kex"
      test ! -e "$TMP/$case_name.restart"
      ;;
    *) echo "Unknown expected result: $expected" >&2; return 1 ;;
  esac
}

run_parser '<font color="#FF0000">[2026-11-28 00:00:01] Authentication Failed: Authentication failed (username/password)</font>' auth auth
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] SSH Handshake/KEX Failed: Failed getting banner</font>' kex kex
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] Upstream TCP connection failed to media.ovo.id:443</font>' restart tcp
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] no alternate upstream address available after TLS failure</font>' restart tls-final
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] [TLS-DIAG] TLS Engine handshake failed error=Operation timed out retryable=1 address=104.17.74.206:443</font>' none tls-retry
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] Connection reset by peer</font>' restart openssh-reset
run_parser '<font color="#FF0000">[2026-11-28 00:00:01] SSH session disconnected</font>' restart ssh-disconnect
run_parser 'libssh2_init failed' restart core-stderr
run_parser 'Host and username are required' restart missing-config

echo "PASS: watchdog SSH log parser classification fixtures"
