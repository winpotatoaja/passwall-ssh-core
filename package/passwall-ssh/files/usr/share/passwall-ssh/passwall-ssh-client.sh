#!/bin/sh
#
# SSH log parser / failure signal bridge.
#
# The historical Passwall-SSH client.sh parsed "ssh -v" output and converted
# OpenSSH transport/authentication failures into marker files for watchdog.sh.
# The bundled passwall-ssh-core now uses libssh2 (not an OpenSSH process), so
# this compatibility component parses the core's timestamped diagnostic log.
# It deliberately does NOT spawn ssh, sshpass, autossh, or a second SSH session.

LOG_FILE="${PASSWALL_SSH_LOG:-/tmp/etc/passwall-ssh.log}"
CORE_PID_FILE="${PASSWALL_SSH_CORE_PID_FILE:-/var/run/passwall-ssh-core.pid}"
AUTH_FAILED_FILE="${PASSWALL_SSH_AUTH_FAILED_FILE:-/tmp/etc/passwall-ssh.auth_failed}"
KEX_FAILED_FILE="${PASSWALL_SSH_KEX_FAILED_FILE:-/tmp/etc/passwall-ssh.kex_failed}"
NEED_RESTART_FILE="${PASSWALL_SSH_NEED_RESTART_FILE:-/tmp/etc/passwall-ssh.need_restart}"
STOP_FILE="${PASSWALL_SSH_LOG_MONITOR_STOP_FILE:-/tmp/etc/passwall-ssh.log-monitor.stop}"

MODE="${1:---watch}"
LAST_LINES="${2:-0}"
SESSION_START="${3:-$(date '+%Y-%m-%d %H:%M:%S')}"

case "$LAST_LINES" in
    ""|*[!0-9]*) LAST_LINES=0 ;;
esac

write_marker() {
    marker_path="$1"
    marker_text="$2"
    [ -e "$marker_path" ] && return 0
    marker_tmp="${marker_path}.$$"
    printf '%s\n' "$marker_text" > "$marker_tmp" || return 1
    mv "$marker_tmp" "$marker_path"
}

event_already_published() {
    [ -e "$AUTH_FAILED_FILE" ] ||
    [ -e "$KEX_FAILED_FILE" ] ||
    [ -e "$NEED_RESTART_FILE" ]
}

session_line_is_current() {
    raw="$1"
    replay="${2:-0}"
    [ -z "$SESSION_START" ] && return 0
    timestamp="$(printf '%s\n' "$raw" | sed -n 's/.*\[\([0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]\)\].*/\1/p' | head -n 1)"
    if [ -z "$timestamp" ]; then
        # stderr diagnostics have no timestamp. They are valid on first read,
        # but stale ones retained by log compaction must not retrigger recovery.
        [ "$replay" = "1" ] && return 1
        return 0
    fi
    awk -v current="$timestamp" -v start="$SESSION_START" 'BEGIN { exit !(current >= start) }'
}

classify_line() {
    line="$(printf '%s\n' "$1" | sed 's/<[^>]*>//g')"

    # Authentication rejection is a stop condition, not an endless retry.
    case "$line" in
        *"Authentication Failed"*|*"Authentication failed (username/password)"*|*"Permission denied"*)
            [ -e "$KEX_FAILED_FILE" ] && return 1
            write_marker "$AUTH_FAILED_FILE" "$line"
            return 0
            ;;
    esac

    # KEX and host-key failures use their own marker so the watchdog can retain
    # the detailed reason while applying the normal bounded reconnect policy.
    case "$line" in
        *"SSH Handshake/KEX Failed"*|\
        *"Connection closed by server (KEX Failed)"*|\
        *"SSH host key is unavailable from the server"*|\
        *"Failed to calculate the SSH host key"*|\
        *"SSH Host Key MISMATCH"*|\
        *"HOSTKEY format"*|\
        *"host key pin file"*|\
        *"SSH host key pinning is enabled but"*)
            write_marker "$KEX_FAILED_FILE" "$line"
            return 0
            ;;
    esac

    # Fatal transport/startup/session failures. Do not match per-address retry
    # diagnostics ("IPv4 candidates failed" or retryable TLS handshakes): core
    # may still succeed using another A/AAAA address.
    case "$line" in
        *"Upstream TCP connection failed"*|\
        *"[TCP-DIAL] failed to connect "*|\
        *"no alternate upstream address available after TLS failure"*|\
        *"TLS Engine handshake failed"*"retryable=0"*|\
        *"HTTP/Proxy Rejected"*|\
        *"Failed to send payload"*|\
        *"Failed to receive the split HTTP response"*|\
        *"TLS Engine receive error while reading HTTP response"*|\
        *"recv error:"*|\
        *"Authentication Timeout"*|\
        *"SSH session disconnected"*|\
        *"SSH session lost"*|\
        *"SSH keepalive failed"*|\
        *"SSH keepalive retry failed"*|\
        *"Upstream forced teardown"*|\
        *"Upstream drain exceeded"*|\
        *"SSH channel open stalled"*|\
        *"Pending SSH channel cleanup exceeded"*|\
        *"fatal completion/lifetime invariant"*|\
        *"[IO worker]"*|\
        *"Local socket I/O worker pool failed"*|\
        *"Unable to create local socket I/O worker pool"*|\
        *"Unable to create I/O completion tracker"*|\
        *"Unable to obtain I/O worker"*|\
        *"Unable to register I/O worker"*|\
        *"fatal C2S submit invariant"*|\
        *"completion identity invariant failed"*|\
        *"accepted task has no retained client"*|\
        *"lifetime release invariant failed"*|\
        *"completion task has no matching direction"*|\
        *"C2S ring slice identity mismatch"*|\
        *"C2S pending write buffer identity changed"*|\
        *"C2S ring commit rejected"*|\
        *"S2C pending read"*|\
        *"S2C ring commit rejected"*|\
        *"S2C ring clear rejected"*|\
        *"Failed to create the SOCKS5 socket"*|\
        *"Failed to open SOCKS5"*|\
        *"epoll_create1 failed"*|\
        *"epoll_ctl ADD"*|\
        *"libssh2_session_init failed"*|\
        *"Invalid CHACHA_THRESHOLD_KIB"*|\
        *"SO_REUSEPORT failed"*|\
        *"Failed to configure the IPv6-only SOCKS listener"*|\
        *"Invalid SOCKS5 address"*|\
        *"Non-loopback SOCKS5 binding is disabled"*|\
        *"Failed to build payload"*|\
        *"Host and username are required"*|\
        *"libssh2_init failed"*|\
        *"must be between"*|\
        *"pthread_create for worker"*|\
        *"pthread_join for worker"*|\
        *"Skipping libssh2_exit"*|\
        *"Failed to open environment file"*|\
        *"USERNAME exceeds"*|\
        *"PASSWORD exceeds"*|\
        *"HOSTKEY_FILE exceeds"*|\
        *"HOSTKEY_AUTO_PIN must be"*|\
        *"CHACHA_WORKERS must be"*|\
        *"CHACHA_THRESHOLD_KIB must be"*|\
        *"MAX_CLIENTS must be"*|\
        *"LOG_BACKPRESSURE must be"*|\
        *"LOG_PERF must be"*|\
        *"Invalid -"*|\
        *"FATAL:"*|\
        *"Connection reset"*|\
        *"Connection closed"*|\
        *"Broken pipe"*|\
        *"Connection timed out"*|\
        *"Connection refused"*|\
        *"ssh_exchange_identification:"*|\
        *"kex_exchange_identification:"*|\
        *"client_loop:"*|\
        *"packet_write_wait:"*|\
        *"Failed getting banner"*|\
        *"Received disconnect"*|\
        *"Disconnected from"*)
            write_marker "$NEED_RESTART_FILE" "$line"
            return 0
            ;;
    esac

    return 1
}

process_lines() {
    first_line="$1"
    last_line="$2"
    replay="${3:-0}"
    [ "$last_line" -ge "$first_line" ] || return 0
    [ -r "$LOG_FILE" ] || return 0

    batch_file="$(mktemp /tmp/passwall-ssh-log.XXXXXX 2>/dev/null)" || return 0
    sed -n "${first_line},${last_line}p" "$LOG_FILE" > "$batch_file" 2>/dev/null

    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
        session_line_is_current "$raw_line" "$replay" || continue
        if classify_line "$raw_line"; then
            break
        fi
    done < "$batch_file"

    rm -f "$batch_file"
    event_already_published
}

scan_once() {
    [ -r "$LOG_FILE" ] || return 0
    current_lines="$(wc -l < "$LOG_FILE" 2>/dev/null)"
    case "$current_lines" in ""|*[!0-9]*) current_lines=0 ;; esac
    if [ "$current_lines" -gt "$LAST_LINES" ]; then
        process_lines "$((LAST_LINES + 1))" "$current_lines"
        LAST_LINES="$current_lines"
    fi
    event_already_published
}

case "$MODE" in
    --once)
        scan_once
        exit 0
        ;;
    --watch)
        trap 'exit 0' INT TERM
        last_inode="$(stat -c '%i' "$LOG_FILE" 2>/dev/null)"
        while [ ! -f "$STOP_FILE" ]; do
            event_already_published && exit 0

            if [ -r "$LOG_FILE" ]; then
                current_inode="$(stat -c '%i' "$LOG_FILE" 2>/dev/null)"
                current_lines="$(wc -l < "$LOG_FILE" 2>/dev/null)"
                case "$current_lines" in ""|*[!0-9]*) current_lines=0 ;; esac

                # The UI log is periodically compacted by watchdog.sh. On
                # replacement/truncation, rescan its retained lines but filter
                # out entries older than this service-start timestamp.
                replay=0
                if [ "$current_inode" != "$last_inode" ] ||
                   [ "$current_lines" -lt "$LAST_LINES" ]; then
                    LAST_LINES=0
                    last_inode="$current_inode"
                    replay=1
                fi

                if [ "$current_lines" -gt "$LAST_LINES" ]; then
                    process_lines "$((LAST_LINES + 1))" "$current_lines" "$replay"
                    LAST_LINES="$current_lines"
                fi
            fi

            if [ -f "$CORE_PID_FILE" ]; then
                core_pid="$(cat "$CORE_PID_FILE" 2>/dev/null)"
                case "$core_pid" in ""|*[!0-9]*) core_pid="" ;; esac
                if [ -n "$core_pid" ] && ! kill -0 "$core_pid" 2>/dev/null; then
                    # One final scan catches the last diagnostic written before
                    # core teardown; watchdog handles the dead PID if no marker.
                    sleep 1
                    scan_once
                    exit 0
                fi
            fi
            sleep 1
        done
        ;;
    *)
        echo "Usage: $0 {--watch|--once} [start-line-count] [session-start-time]" >&2
        exit 2
        ;;
esac
