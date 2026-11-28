#!/bin/sh

LOG="/tmp/etc/passwall-ssh.log"
ENV_FILE="/usr/share/passwall-ssh/passwall-ssh.env"
PAYLOAD_FILE="/usr/share/passwall-ssh/passwall-ssh.payload"
CORE_BIN="/usr/bin/passwall-ssh-core"
CORE_PID_FILE="/var/run/passwall-ssh-core.pid"
TUN2SOCKS_PID="/var/run/passwall-ssh-tun2socks.pid"
RETRY_FILE="/tmp/etc/passwall-ssh.retry"
STATE_FILE="/tmp/etc/passwall-ssh.state"
AUTH_FAILED_FILE="/tmp/etc/passwall-ssh.auth_failed"
KEX_FAILED_FILE="/tmp/etc/passwall-ssh.kex_failed"
NEED_RESTART_FILE="/tmp/etc/passwall-ssh.need_restart"
LOG_MONITOR_BIN="/usr/share/passwall-ssh/passwall-ssh-client.sh"
LOG_MONITOR_PID_FILE="/var/run/passwall-ssh-client.pid"

write_state() {
    printf '%s\n' "$1" > "$STATE_FILE.tmp"
    mv "$STATE_FILE.tmp" "$STATE_FILE"
}

# ==========================================
# INTERNAL WATCHDOG FUNCTIONS
# ==========================================
get_upstream_if() {
    ip route | awk '/default/ {print $5; exit}'
}

get_gateway_ip() {
    ip route | awk '/default/ {print $3; exit}'
}

log() {
    echo "<span color=\"#3C86AB\">[$(date '+%Y-%m-%d %H:%M:%S')] $*</span>" >> "$LOG"
}

handle_auth_failure() {
    [ -f "$AUTH_FAILED_FILE" ] || return 0

    echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] FAILED: Check Username/Password</font>" >> "$LOG"
    rm -f "$AUTH_FAILED_FILE"
    trigger_stop
}

trigger_stop() {
    rm -f "$RETRY_FILE"
    # Delegate all shutdown work and user-facing stop logs to the normal
    # init service stop handler.
    (
        /etc/init.d/passwall-ssh stop
        STOP_RC=$?
        if [ "$STOP_RC" -ne 0 ]; then
            log "Watchdog stop command failed (exit $STOP_RC)."
        fi
    ) </dev/null >/dev/null 2>&1 &
    exit 0
}

wait_for_upstream() {
    local UPSTREAM_IF=$(get_upstream_if)
    local GW_IP=$(get_gateway_ip)
    
    if [ -z "$UPSTREAM_IF" ] || [ -z "$GW_IP" ]; then
        log "Waiting for Upstream interface & Gateway to be ready..."
        local i=0
        while true; do
            UPSTREAM_IF=$(get_upstream_if)
            GW_IP=$(get_gateway_ip)
            
            if [ -n "$UPSTREAM_IF" ] && [ -n "$GW_IP" ]; then
                log "Upstream recovered on interface ($UPSTREAM_IF) with Gateway ($GW_IP)."
                sleep 2
                return 0
            fi
            
            sleep 2
            i=$((i + 2))
            if [ "$i" -ge 30 ]; then
                log "Timeout waiting for Upstream interface to reconnect (30s)!"
                return 1
            fi
        done
    fi
    return 0
}

trigger_restart() {
    local REASON="$1"
    local ENABLE=$(uci -q get passwall-ssh.main.enabled 2>/dev/null)

    if [ "$ENABLE" = "1" ]; then
        local RETRY_COUNT=0
        [ -f "$RETRY_FILE" ] && RETRY_COUNT=$(cat "$RETRY_FILE")
        case "$RETRY_COUNT" in
            ""|*[!0-9]*) RETRY_COUNT=0 ;;
        esac
        
        if [ "$RETRY_COUNT" -ge 30 ]; then
            log "$REASON"
            echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] WARNING: Service has been forcefully stopped to prevent excessive CPU and RAM usage.</font>" >> "$LOG"
            echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] Please check your network connection, upstream connectivity, server availability, and VPN/SSH configuration before restarting the service.</font>" >> "$LOG"
            rm -f "$RETRY_FILE"
            trigger_stop
        fi
        
        RETRY_COUNT=$((RETRY_COUNT + 1))
        echo "$RETRY_COUNT" > "$RETRY_FILE"
        
        log "$REASON"
        log "Preparing Restart (Attempt $RETRY_COUNT/30)"

        write_state "STARTING"
        touch /tmp/etc/passwall-ssh.is_retry
        (
            /etc/init.d/passwall-ssh restart_keep_hostkey
            RESTART_RC=$?
            if [ "$RESTART_RC" -ne 0 ]; then
                log "Watchdog restart command failed (exit $RESTART_RC)."
            fi
        ) </dev/null >/dev/null 2>&1 &
    else
        log "$REASON"
        log "Service Disabled | Stopping Service"
        write_state "STOPPING"
        rm -f "$RETRY_FILE"
        /etc/init.d/passwall-ssh stop &
    fi
    exit 0
}

check_ipv6() {
    local UPSTREAM_IF=$(get_upstream_if)
    [ -z "$UPSTREAM_IF" ] && return

    HAS_IPV6_IP=$(ip -6 addr show dev "$UPSTREAM_IF" scope global 2>/dev/null | grep -oE 'inet6 [23][0-9a-f:]+')
    HAS_IPV6_ROUTE=$(ip -6 route show default dev "$UPSTREAM_IF" 2>/dev/null)

    if [ -n "$HAS_IPV6_IP" ] || [ -n "$HAS_IPV6_ROUTE" ]; then
        echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] FATAL: Public IPv6 detected on ($UPSTREAM_IF)!</font>" >> "$LOG"
        echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] Service stopped. Please Disable IPv6!</font>" >> "$LOG"
        trigger_stop
    fi
}

wait_port() {
    local PORT="$1"
    local TIMEOUT="$2"
    local i=0
    
    while ! netstat -tln 2>/dev/null | grep -q ":$PORT "; do
        handle_auth_failure

        if [ -f "$KEX_FAILED_FILE" ]; then
            local SRV_LOG=$(head -n 1 "$KEX_FAILED_FILE" 2>/dev/null)
            [ -n "$SRV_LOG" ] && log "[SERVER LOG] $SRV_LOG"
            rm -f "$KEX_FAILED_FILE"
            trigger_restart "Connection closed by server (KEX Failed) during initialization!"
        fi

        if [ -f "$NEED_RESTART_FILE" ]; then
            rm -f "$NEED_RESTART_FILE"
            trigger_restart "Restarting Service..."
        fi

        LOG_MONITOR_PID="$(cat "$LOG_MONITOR_PID_FILE" 2>/dev/null)"
        if [ -z "$LOG_MONITOR_PID" ] || ! kill -0 "$LOG_MONITOR_PID" 2>/dev/null; then
            trigger_restart "SSH diagnostic log parser stopped before SOCKS5 became ready."
        fi

        # Only non-authentication early exits are handled as reconnects.
        CORE_PID="$(cat "$CORE_PID_FILE" 2>/dev/null)"
        if [ -z "$CORE_PID" ] || ! kill -0 "$CORE_PID" 2>/dev/null; then
            trigger_restart "passwall-ssh-core stopped before SOCKS5 became ready."
        fi
        
        sleep 1
        i=$((i+1))
        
        if [ "$i" -ge "$TIMEOUT" ]; then
            trigger_restart "Port $PORT Timeout / Failed to Open!"
        fi
    done
}

# ==========================================
# PHASE 1: PRE-FLIGHT & WARM UP
# ==========================================

log "Checking Upstream interface & Gateway..."
write_state "STARTING"
wait_for_upstream || trigger_restart "Upstream/Gateway not ready at startup!"
INITIAL_UPSTREAM_IF=$(get_upstream_if)

check_ipv6

if [ ! -x "$CORE_BIN" ]; then
    trigger_restart "passwall-ssh-core binary was not found."
fi
if [ ! -r "$ENV_FILE" ] || [ ! -r "$PAYLOAD_FILE" ]; then
    trigger_restart "passwall-ssh-core runtime configuration files are unavailable."
fi

rm -f /tmp/etc/passwall-ssh.auth_failed
rm -f /tmp/etc/passwall-ssh.kex_failed
rm -f /tmp/etc/passwall-ssh.need_restart

# Start the legacy client-side log parser role before the core. The replacement
# parser watches libssh2/core diagnostics; it does not spawn a second SSH login.
if [ ! -r "$LOG_MONITOR_BIN" ]; then
    trigger_restart "SSH diagnostic log parser is missing."
fi
LOG_START_LINES="$(wc -l < "$LOG" 2>/dev/null)"
case "$LOG_START_LINES" in ""|*[!0-9]*) LOG_START_LINES=0 ;; esac
LOG_SESSION_START="$(date '+%Y-%m-%d %H:%M:%S')"
sh "$LOG_MONITOR_BIN" --watch "$LOG_START_LINES" "$LOG_SESSION_START" &
LOG_MONITOR_PID=$!
echo "$LOG_MONITOR_PID" > "$LOG_MONITOR_PID_FILE"

"$CORE_BIN" -env "$ENV_FILE" -payload-file "$PAYLOAD_FILE" -log "$LOG" >/dev/null 2>>"$LOG" &
CORE_PID=$!
echo "$CORE_PID" > "$CORE_PID_FILE"
# Let wait_port process startup markers before checking the core PID. In
# particular, auth_failed must stop the service rather than enter the retry loop.
sleep 1
wait_port 1080 60
handle_auth_failure

CORE_PID="$(cat "$CORE_PID_FILE" 2>/dev/null)"
if [ -z "$CORE_PID" ] || ! kill -0 "$CORE_PID" 2>/dev/null; then
    trigger_restart "passwall-ssh-core exited after opening the SOCKS5 listener."
fi


/usr/share/passwall-ssh/passwall-ssh.sh start &

_TUN_WAIT=0
_TUN_READY=0
while [ "$_TUN_WAIT" -lt 30 ]; do
    handle_auth_failure
    if [ -f "$KEX_FAILED_FILE" ]; then
        SRV_LOG=$(head -n 1 "$KEX_FAILED_FILE" 2>/dev/null)
        [ -n "$SRV_LOG" ] && log "[SERVER LOG] $SRV_LOG"
        rm -f "$KEX_FAILED_FILE"
        trigger_restart "Connection Lost while preparing TUN (KEX Failed)!"
    fi
    if [ -f "$TUN2SOCKS_PID" ]; then
        TUN_PID="$(cat "$TUN2SOCKS_PID" 2>/dev/null)"
        if [ -n "$TUN_PID" ] && kill -0 "$TUN_PID" 2>/dev/null &&
           ip link show tun0 >/dev/null 2>&1; then
            _TUN_READY=1
            break
        fi
    fi
    if [ -f "$NEED_RESTART_FILE" ]; then
        rm -f "$NEED_RESTART_FILE"
        trigger_restart "TUN routing setup failed."
    fi
    LOG_MONITOR_PID="$(cat "$LOG_MONITOR_PID_FILE" 2>/dev/null)"
    if [ -z "$LOG_MONITOR_PID" ] || ! kill -0 "$LOG_MONITOR_PID" 2>/dev/null; then
        trigger_restart "SSH diagnostic log parser stopped during TUN setup."
    fi
    sleep 1
    _TUN_WAIT=$((_TUN_WAIT + 1))
done
if [ "$_TUN_READY" != "1" ]; then
    trigger_restart "TUN interface or badvpn-tun2socks did not become ready."
fi

write_state "CONNECTED"

# ==========================================
# PHASE 3: MAIN MONITORING LOOP
# ==========================================
LOOP_COUNTER=0

while true; do
    sleep 2
    LOOP_COUNTER=$((LOOP_COUNTER + 1))

    if [ "$LOOP_COUNTER" -eq 2 ]; then
        rm -f "$RETRY_FILE"
    fi

    handle_auth_failure

    if [ -f "$KEX_FAILED_FILE" ]; then
        SRV_LOG=$(head -n 1 "$KEX_FAILED_FILE" 2>/dev/null)
        [ -n "$SRV_LOG" ] && log "[SERVER LOG] $SRV_LOG"
        rm -f "$KEX_FAILED_FILE"
        trigger_restart "Connection Lost (Signal caught from SSH Client)!"
    fi

    if [ -f "$NEED_RESTART_FILE" ]; then
        rm -f "$NEED_RESTART_FILE"
        trigger_restart "Restarting Service..."
    fi

    CURRENT_UPSTREAM_IF=$(get_upstream_if)
    CURRENT_GW=$(get_gateway_ip)
    
    if [ -z "$CURRENT_UPSTREAM_IF" ] || [ -z "$CURRENT_GW" ]; then
        trigger_restart "Upstream Interface/Gateway Disconnected!"
    elif [ -n "$INITIAL_UPSTREAM_IF" ] && [ "$INITIAL_UPSTREAM_IF" != "$CURRENT_UPSTREAM_IF" ]; then
        trigger_restart "Upstream Interface Changed ($INITIAL_UPSTREAM_IF -> $CURRENT_UPSTREAM_IF)!"
    fi

    LOG_MONITOR_PID="$(cat "$LOG_MONITOR_PID_FILE" 2>/dev/null)"
    if [ -z "$LOG_MONITOR_PID" ] || ! kill -0 "$LOG_MONITOR_PID" 2>/dev/null; then
        trigger_restart "FATAL: SSH diagnostic log parser stopped unexpectedly!"
    fi

    CORE_PID="$(cat "$CORE_PID_FILE" 2>/dev/null)"
    if [ -z "$CORE_PID" ] || ! kill -0 "$CORE_PID" 2>/dev/null; then
        trigger_restart "FATAL: passwall-ssh-core crashed or died!"
    fi

    if [ -f "$TUN2SOCKS_PID" ]; then
        TUN_PID=$(cat "$TUN2SOCKS_PID" 2>/dev/null)
        if [ -n "$TUN_PID" ] && ! kill -0 "$TUN_PID" 2>/dev/null; then
            trigger_restart "FATAL: badvpn-tun2socks crashed or died!"
        fi
    fi

    if [ $((LOOP_COUNTER % 150)) -eq 0 ]; then
        if [ -f "$LOG" ] && [ "$(wc -l < "$LOG")" -gt 100 ]; then
            tail -n 100 "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
        fi
    fi
done
