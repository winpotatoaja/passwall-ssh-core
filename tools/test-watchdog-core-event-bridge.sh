#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE="$ROOT/src/ssh-core.c"
WATCHDOG="$ROOT/package/passwall-ssh/files/usr/share/passwall-ssh/watchdog.sh"
ROUTES="$ROOT/package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh.sh"
INIT="$ROOT/package/passwall-ssh/files/etc/init.d/passwall-ssh"
OLD_CLIENT="$ROOT/package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-client.sh"

grep -Fq 'classify_watchdog_log_event(msg);' "$CORE"
grep -Fq 'retryable=1' "$CORE"
grep -Fq ' candidates for ' "$CORE"
grep -Fq 'write_marker(AUTH_FAILED_FILE, message)' "$CORE"
grep -Fq 'write_marker(KEX_FAILED_FILE, message)' "$CORE"
grep -Fq 'write_marker(NEED_RESTART_FILE, message)' "$CORE"
grep -Fq 'Connection reset by peer' "$CORE"
grep -Fq 'Do not treat every red core log as a' "$CORE"

test ! -e "$OLD_CLIENT"
! grep -Fq 'LOG_MONITOR' "$WATCHDOG"
! grep -Fq 'passwall-ssh-client.sh' "$WATCHDOG"
! grep -Fq 'restart_keep_hostkey' "$WATCHDOG"
grep -Fq '/etc/init.d/passwall-ssh restart &' "$WATCHDOG"
grep -Fq 'handle_startup_events' "$WATCHDOG"

FATAL_HANDLER="$(sed -n '/^fatal() {/,/^}/p' "$ROUTES")"
! printf '%s\n' "$FATAL_HANDLER" | grep -Eq '(^|[;&[:space:]])stop([[:space:]]|$)'
! grep -Fq 'Starting rollback...' "$ROUTES"
! grep -Eq '(^|[;&[:space:]])exit 1([[:space:];]|$)' "$ROUTES"
grep -Fq 'need_restart' "$ROUTES"
grep -Fq 'pid_is_running' "$ROUTES"
grep -Fq 'passwall-ssh-route-start.pid' "$ROUTES"
grep -Fq 'echo "$$" > "$ROUTE_START_PID"' "$ROUTES"
grep -Fq 'passwall-ssh-route-start.pid' "$INIT"
grep -Fq 'stop_pid_file "$ROUTE_START_PID_FILE"' "$INIT"
grep -Fq 'ROUTE_START_ACTIVE' "$INIT"

# Daemon chatter must not flood the main Passwall log.
TUN_START="$(sed -n '/^start_tun2socks() {/,/^}/p' "$ROUTES")"
DNS_START="$(sed -n '/^start_dnsproxy() {/,/^}/p' "$ROUTES")"
printf '%s\n' "$TUN_START" | grep -Fq '>/dev/null 2>&1 &'
printf '%s\n' "$DNS_START" | grep -Fq '>/dev/null 2>&1 &'
! printf '%s\n' "$TUN_START" | grep -Fq '>>"$LOG"'
! printf '%s\n' "$DNS_START" | grep -Fq '>>"$LOG"'
! grep -Fq '"[CPU] detected=' "$CORE"
! grep -Fq '"[IO worker] CPU topology selected=' "$CORE"

! grep -Fq 'LOG_MONITOR_PID_FILE' "$INIT"
! grep -Fq 'restart_keep_hostkey' "$INIT"
grep -Fq '_start 1' "$INIT"
grep -Fq '/tmp/etc/passwall-ssh.is_retry' "$INIT"

echo "PASS: SSH error classification is owned by core; watchdog owns recovery"
