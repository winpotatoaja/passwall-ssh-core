#!/bin/sh
set -eu

APP_DIR="/usr/share/passwall-ssh"
LOG_FILE="/tmp/etc/passwall-ssh.log"
ENV_FILE="$APP_DIR/passwall-ssh.env"
PAYLOAD_FILE="$APP_DIR/passwall-ssh.payload"

log_error() {
    mkdir -p /tmp/etc
    printf '<font color="#FF0000">[%s] %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

get_uci() {
    uci -q get "$1" 2>/dev/null || true
}

SELECTED="$(get_uci passwall-ssh.main.selected_profile)"
if [ -z "$SELECTED" ]; then
    log_error "FAILED: belum ada profil SSH yang dipilih."
    exit 1
fi

SECTION="passwall-ssh.$SELECTED"
HOST="$(get_uci "$SECTION.host")"
HOST_PORT="$(get_uci "$SECTION.host_port")"
USERNAME="$(get_uci "$SECTION.username")"
PASSWORD="$(get_uci "$SECTION.password")"
PROXY_TYPE="$(get_uci "$SECTION.proxy_type")"
PROXY_RAW="$(get_uci "$SECTION.proxy")"
PROXY_PORT="$(get_uci "$SECTION.proxy_port")"
TLS_TYPE="$(get_uci "$SECTION.tls_type")"
SNI="$(get_uci "$SECTION.sni")"
PAYLOAD_RAW="$(get_uci "$SECTION.payload")"

[ -n "$HOST" ] || { log_error "FAILED: SSH Host wajib diisi."; exit 1; }
[ -n "$USERNAME" ] || { log_error "FAILED: SSH Username wajib diisi."; exit 1; }
[ -n "$HOST_PORT" ] || HOST_PORT="443"
[ -n "$PROXY_PORT" ] || PROXY_PORT="80"
[ -n "$SNI" ] || SNI="$HOST"

# passwall-ssh-core now owns HTTP payload, TCP/TLS, SNI and SSH.
# A non-443 HTTP proxy is plain TCP; TLS on port 443 is handled internally.
PROXY=""
if [ "$PROXY_TYPE" = "HTTP" ] && [ -n "$PROXY_RAW" ] && [ "$PROXY_RAW" != "none" ]; then
    case "$PROXY_RAW" in
        *:*)
            PROXY="${PROXY_RAW%%:*}"
            PROXY_PORT="${PROXY_RAW#*:}"
            ;;
        *)
            PROXY="$PROXY_RAW"
            ;;
    esac
fi

TRANSPORT="TCP"
if [ "$TLS_TYPE" = "TLS" ]; then
    if [ -z "$PROXY" ] || [ "$PROXY_PORT" = "443" ]; then
        TRANSPORT="TLS"
    fi
fi

# The core parser consumes plain KEY=value entries (not shell-sourced secrets).
# Reject embedded line breaks so credentials cannot create additional settings.
NL='
'
CR="$(printf '\r')"
check_line_value() {
    case "$2" in
        *"$NL"*|*"$CR"*)
            log_error "FAILED: nilai $1 mengandung karakter baris baru."
            exit 1
            ;;
    esac
}

TMP_ENV="$ENV_FILE.tmp"
TMP_PAYLOAD="$PAYLOAD_FILE.tmp"
umask 077
: > "$TMP_ENV"

write_env() {
    check_line_value "$1" "$2"
    printf '%s=%s\n' "$1" "$2" >> "$TMP_ENV"
}

write_env TRANSPORT "$TRANSPORT"
write_env HOST "$HOST"
write_env HOST_PORT "$HOST_PORT"
write_env USERNAME "$USERNAME"
write_env PASSWORD "$PASSWORD"
write_env PROXY "$PROXY"
write_env PROXY_PORT "$PROXY_PORT"
write_env SNI "$SNI"
write_env SOCKS_ADDR "127.0.0.1:1080"
write_env VERIFY_TLS "0"
write_env TLS_DIAG "0"
write_env KEEPALIVE "15"
write_env FIX_CRLF "1"
write_env ALLOW_REMOTE_SOCKS "0"
write_env HTTP_200_TUNNEL "1"
write_env LOG_BACKPRESSURE "0"
write_env LOG_PERF "0"
write_env CHACHA_WORKERS "auto"
write_env CHACHA_THRESHOLD_KIB "16"

check_line_value "PAYLOAD" "$PAYLOAD_RAW"
printf '%s' "$PAYLOAD_RAW" > "$TMP_PAYLOAD"
chmod 600 "$TMP_ENV" "$TMP_PAYLOAD"
mv -f "$TMP_ENV" "$ENV_FILE"
mv -f "$TMP_PAYLOAD" "$PAYLOAD_FILE"

mkdir -p /tmp/etc
printf '<font color="#00FF00">[%s] Runtime config prepared for passwall-ssh-core (%s).</font>\n' \
    "$(date '+%Y-%m-%d %H:%M:%S')" "$TRANSPORT" >> "$LOG_FILE"
