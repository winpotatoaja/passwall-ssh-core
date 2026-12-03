#!/bin/sh
set -eu

UCI_PACKAGE="passwall-ssh-udpcustom"
UCI_SECTION="UDP-Custom"
UDP_BIN="/usr/bin/udp-custom"
RUN_DIR="/var/run/passwall-ssh-udpcustom"
CONFIG_FILE="$RUN_DIR/udp-custom.conf"
PID_FILE="$RUN_DIR/udp-custom.pid"
CORE_LOG="$RUN_DIR/udp-custom.log"
STATUS_FILE="/tmp/etc/passwall-ssh.state"
LOG_FILE="/tmp/etc/passwall-ssh.log"
SOCKS_ADDR="127.0.0.1:1080"
START_TIMEOUT=30

mkdir -p "$RUN_DIR" /tmp/etc
umask 077

log() {
    printf '<span color="#3C86AB">[%s] UDP Custom: %s</span>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

log_error() {
    printf '<font color="#FF5555">[%s] UDP Custom ERROR: %s</font>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

write_status() {
    printf '%s\n' "$1" > "$STATUS_FILE.tmp"
    mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

uci_value() {
    uci -q get "$UCI_PACKAGE.$UCI_SECTION.$1" 2>/dev/null || true
}

has_line_break() {
    _nl='
'
    _cr=$(printf '\r')
    case "$1" in
        *"$_nl"*|*"$_cr"*) return 0 ;;
    esac
    return 1
}

valid_port_spec() {
    printf '%s\n' "$1" |
        grep -Eq '^([0-9]{1,5}(-[0-9]{1,5})?)(,([0-9]{1,5}(-[0-9]{1,5})?))*$'
}

valid_rate() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "$1" | awk 'length($0) <= 12 { ok=1 } END { exit !ok }'
}

valid_integer_range() {
    printf '%s\n' "$1" |
        awk -v min="$2" -v max="$3" '
            /^[0-9]+$/ && length($0) <= 3 {
                value = $0 + 0
                if (value >= min && value <= max) ok = 1
            }
            END { exit !ok }
        '
}

pid_running() {
    _pid="$1"
    case "$_pid" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ -r "/proc/$_pid/stat" ] || return 1
    _state=$(awk '{print $3}' "/proc/$_pid/stat" 2>/dev/null || true)
    [ -n "$_state" ] && [ "$_state" != "Z" ] && [ "$_state" != "X" ]
}

socks_listening() {
    { ss -lnt 2>/dev/null; netstat -lnt 2>/dev/null; } |
        grep -Eq '127\.0\.0\.1:1080([[:space:]]|$)'
}

stop_core() {
    [ -f "$PID_FILE" ] || {
        rm -f "$CONFIG_FILE"
        return 0
    }

    _pid=$(cat "$PID_FILE" 2>/dev/null || true)
    case "$_pid" in
        ""|*[!0-9]*) ;;
        *)
            if pid_running "$_pid"; then
                kill -TERM "$_pid" 2>/dev/null || true
                _tries=0
                while pid_running "$_pid" && [ "$_tries" -lt 10 ]; do
                    sleep 1
                    _tries=$((_tries + 1))
                done
                if pid_running "$_pid"; then
                    kill -KILL "$_pid" 2>/dev/null || true
                fi
            fi
            ;;
    esac

    rm -f "$PID_FILE" "$CONFIG_FILE"
}

write_runtime_config() {
    SERVER=$(uci_value server)
    PORTS=$(uci_value ports)
    SNI=$(uci_value sni)
    ALLOW_INSECURE=$(uci_value allow_insecure)
    USERNAME=$(uci_value username)
    PASSWORD=$(uci_value password)
    SEND_BPS=$(uci_value send_bps)
    RECV_BPS=$(uci_value recv_bps)
    RECEIVE_WINDOW_MIB=$(uci_value receive_window_mib)
    UDP_IDLE_TIMEOUT_SEC=$(uci_value udp_idle_timeout_sec)
    DISABLE_PMTUD=$(uci_value disable_pmtud)

    [ -n "$PORTS" ] || PORTS="1-65535"
    [ -n "$ALLOW_INSECURE" ] || ALLOW_INSECURE="0"
    [ -n "$SEND_BPS" ] || SEND_BPS="50000000"
    [ -n "$RECV_BPS" ] || RECV_BPS="10000000"
    [ -n "$RECEIVE_WINDOW_MIB" ] || RECEIVE_WINDOW_MIB="2"
    [ -n "$UDP_IDLE_TIMEOUT_SEC" ] || UDP_IDLE_TIMEOUT_SEC="30"
    [ -n "$DISABLE_PMTUD" ] || DISABLE_PMTUD="0"

    [ -n "$SERVER" ] || {
        log_error "Server is required."
        return 1
    }
    printf '%s\n' "$SERVER" |
        grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*$' || {
            log_error "Server contains unsupported characters."
            return 1
        }
    valid_port_spec "$PORTS" || {
        log_error "Port must be a single port, comma-separated list, or range such as 1-65535."
        return 1
    }
    if [ -n "$SNI" ]; then
        printf '%s\n' "$SNI" |
            grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*$' || {
                log_error "SNI contains unsupported characters."
                return 1
            }
    fi
    [ -n "$USERNAME" ] || {
        log_error "Username is required."
        return 1
    }
    [ -n "$PASSWORD" ] || {
        log_error "Password is required."
        return 1
    }

    for _value in "$SERVER" "$PORTS" "$SNI" "$USERNAME" "$PASSWORD"; do
        if has_line_break "$_value"; then
            log_error "Configuration values must not contain line breaks."
            return 1
        fi
    done

    case "$ALLOW_INSECURE" in
        1|true|TRUE|yes|YES) ALLOW_INSECURE="true" ;;
        0|false|FALSE|no|NO|"") ALLOW_INSECURE="false" ;;
        *)
            log_error "Allow Insecure must be enabled or disabled."
            return 1
            ;;
    esac

    valid_rate "$SEND_BPS" || {
        log_error "Send limit must be a non-negative integer."
        return 1
    }
    valid_rate "$RECV_BPS" || {
        log_error "Receive limit must be a non-negative integer."
        return 1
    }

    valid_integer_range "$RECEIVE_WINDOW_MIB" 1 4 || {
        log_error "Receive Window must be an integer between 1 and 4 MiB."
        return 1
    }
    valid_integer_range "$UDP_IDLE_TIMEOUT_SEC" 30 300 || {
        log_error "UDP Idle Timeout must be an integer between 30 and 300 seconds."
        return 1
    }

    case "$DISABLE_PMTUD" in
        1|true|TRUE|yes|YES) DISABLE_PMTUD="true" ;;
        0|false|FALSE|no|NO) DISABLE_PMTUD="false" ;;
        *)
            log_error "Disable Path MTU Discovery must be enabled or disabled."
            return 1
            ;;
    esac

    {
        printf 'server=%s\n' "$SERVER"
        printf 'ports=%s\n' "$PORTS"
        printf 'sni=%s\n' "$SNI"
        printf 'allow_insecure=%s\n' "$ALLOW_INSECURE"
        printf 'username=%s\n' "$USERNAME"
        printf 'password=%s\n' "$PASSWORD"
        printf 'socks5_listen=127.0.0.1:1080\n'
        printf 'send_bps=%s\n' "$SEND_BPS"
        printf 'recv_bps=%s\n' "$RECV_BPS"
        printf 'receive_window_mib=%s\n' "$RECEIVE_WINDOW_MIB"
        printf 'udp_idle_timeout_sec=%s\n' "$UDP_IDLE_TIMEOUT_SEC"
        printf 'disable_pmtud=%s\n' "$DISABLE_PMTUD"
    } > "$CONFIG_FILE.tmp"

    chmod 600 "$CONFIG_FILE.tmp"
    mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
}

start_core() {
    [ -x "$UDP_BIN" ] || {
        log_error "$UDP_BIN is missing. Install the OpenWrt 25 x86_64 UDP Custom runtime first."
        write_status "ERROR"
        return 1
    }

    if [ -f "$PID_FILE" ]; then
        _old_pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if pid_running "$_old_pid" && socks_listening; then
            log "Core already running; SOCKS5 is listening on $SOCKS_ADDR."
            write_status "CONNECTED"
            return 0
        fi
        stop_core
    fi

    write_runtime_config || {
        write_status "ERROR"
        return 1
    }

    if socks_listening; then
        log_error "Local SOCKS5 endpoint $SOCKS_ADDR is already occupied."
        write_status "ERROR"
        return 1
    fi

    : > "$CORE_LOG"
    log "Starting OpenWrt 25 x86_64 UDP Custom core."
    "$UDP_BIN" -c "$CONFIG_FILE" >> "$CORE_LOG" 2>&1 </dev/null &
    _pid=$!
    printf '%s\n' "$_pid" > "$PID_FILE"
    chmod 600 "$PID_FILE"

    _wait=0
    while [ "$_wait" -lt "$START_TIMEOUT" ]; do
        if ! pid_running "$_pid"; then
            log_error "Core exited during startup. See $CORE_LOG."
            rm -f "$PID_FILE"
            write_status "ERROR"
            return 1
        fi
        if socks_listening; then
            log "SOCKS5 is listening on $SOCKS_ADDR."
            log "Local core is ready. Router TUN routing is not enabled in this integration stage."
            write_status "CONNECTED"
            return 0
        fi
        sleep 1
        _wait=$((_wait + 1))
    done

    log_error "Timed out waiting for local SOCKS5 listener $SOCKS_ADDR."
    stop_core
    write_status "ERROR"
    return 1
}

COMMAND=""
if [ "$#" -gt 0 ]; then
    COMMAND="$1"
fi

case "$COMMAND" in
    start)
        start_core
        ;;
    stop)
        stop_core
        log "Core stopped."
        ;;
    status)
        if [ -f "$PID_FILE" ] &&
            pid_running "$(cat "$PID_FILE" 2>/dev/null)" &&
            socks_listening; then
            printf '%s\n' "CONNECTED"
        else
            printf '%s\n' "STOPPED"
        fi
        ;;
    *)
        printf '%s\n' "Usage: $0 {start|stop|status}"
        false
        ;;
esac
