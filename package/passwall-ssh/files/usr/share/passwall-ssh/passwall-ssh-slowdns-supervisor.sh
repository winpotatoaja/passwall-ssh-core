#!/bin/sh
# Passwall-SSH SlowDNS backend.
# DNSTT Go client -> passwall-ssh-core -> local SOCKS -> BadVPN tun2socks.
# DNS resolver bypass and LAN routing are preserved from the SlowDNS backend.

UCI_PACKAGE="passwall-ssh-slowdns"
UCI_SECTION="SlowDNS"
RUN="/var/run/passwall-ssh-slowdns"
STATUS="/tmp/etc/passwall-ssh.state"
LOG="/tmp/etc/passwall-ssh.log"
SSH_LOG="$RUN/core.log"
CORE_ENV="$RUN/core.env"
CORE_PID_FILE="/var/run/passwall-ssh-core.pid"
CORE_BIN="/usr/bin/passwall-ssh-core"
HOSTKEY_PIN_FILE="/tmp/etc/passwall-ssh.hostkey"
DNSTT_LOG="$RUN/dnstt.log"

DNSTT_BIN="/usr/bin/dnstt-client"
DNSTT_LOCAL_PORT="2222"
DNSTT_LOCAL_ADDR="127.0.0.1:$DNSTT_LOCAL_PORT"
# Keep startup detection longer than the dnstt-client Noise NK handshake deadline.
DNSTT_NOISE_TIMEOUT="60s"
DNSTT_START_TIMEOUT=70

TUN_DEV="tun0"
TUN_IP="172.25.0.1/30"
TUN_NET="172.25.0.0/30"
TUN_GATEWAY="172.25.0.2"
SOCKS_PORT="1080"
SOCKS_ADDR="127.0.0.1:$SOCKS_PORT"
TUN2SOCKS_BIN="/usr/bin/badvpn-tun2socks"
TUN2SOCKS_PID="/var/run/passwall-ssh-tun2socks.pid"
TUN_CREATED="$RUN/tun.created"
RP_FILTER_BACKUP="$RUN/rp_filter.all"

# Keep the same routing identifiers as Passwall-SSH (passwall-ssh.sh).
# The DNS resolver is explicitly bypassed so DNSTT UDP/53 never loops into tun0.
ROUTE_TABLE="100"
ROUTE_MARK="1"
ROUTE_PREF="11530"
BYPASS_PREF="11520"
NFT_TABLE="tunfw"
FW_CHAIN="passwall_fwd"

mkdir -p "$RUN" /tmp/etc
umask 077

# Remove temporary logs created by older versions.
rm -f /tmp/etc/passwall-ssh-slowdns-dnstt.log /tmp/etc/passwall-ssh-slowdns-routing.log

CORE_PID=""
DNSTT_PID=""
STOPPING=0
SSH_AUTH_TIMEOUT=60
SSH_TIMEOUT_LIMIT=10
SSH_TIMEOUT_COUNT=0
AUTO_STOP=0
LAN_IF=""
LAN_SUBNET=""
WAN_GW=""
WAN_IF=""
WAN_IP=""
DNS_TRANSPORT="UDP"
DNS_RESOLVER=""
DNS_RESOLVER_HOST=""
DNS_RESOLVER_IPS=""
DNS_UDP_IP=""
DNS_UDP_PORT=""
DNS_QTYPE=""
DNSTT_DOMAIN=""
DNSTT_SERVER_PUBLIC_KEY=""
SSH_USERNAME=""
SSH_PASSWORD=""

write_status() {
    printf '%s\n' "$1" > "$STATUS.tmp"
    mv "$STATUS.tmp" "$STATUS"
}

log() {
    printf '<span color="#3C86AB">[%s] %s</span>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_success() {
    printf '<font color="#00FF00">[%s] %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_warning() {
    printf '<font color="#FFA500">[%s] WARNING: %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_error() {
    printf '<font color="#FF5555">[%s] ERROR: %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_server_banner() {
    [ -s "$SSH_LOG" ] || return 0

    awk '
        /Server Message:/ {
            in_banner = 1
            print
            next
        }
        in_banner {
            if (/^<(span|font)[^>]*>\[[0-9][0-9][0-9][0-9]-/) exit
            print
        }
    ' "$SSH_LOG" >> "$LOG" 2>/dev/null

    return 0
}

route_log() {
    log "$*"
}

resolve_ipv4_list() {
    _host="$1"
    if ipv4_ok "$_host"; then
        printf '%s\n' "$_host"
        return 0
    fi

    _resolved=""
    if command -v resolveip >/dev/null 2>&1; then
        _resolved=$(resolveip -4 -t 5 "$_host" 2>/dev/null |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
            awk '!seen[$0]++')
    fi

    if [ -z "$_resolved" ] && command -v nslookup >/dev/null 2>&1; then
        _resolved=$(nslookup "$_host" 2>/dev/null |
            awk '
                $1 == "Name:" { found=1; next }
                found && $1 == "Address:" { print $2 }
                found && $1 == "Address" && $2 ~ /^[0-9]+:/ { print $3 }
            ' |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
            awk '!seen[$0]++')
    fi

    [ -n "$_resolved" ] || return 1
    printf '%s\n' "$_resolved"
}

valid_port() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

read_config() {
    DNS_TRANSPORT=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNS_TRANSPORT" 2>/dev/null)
    DNS_RESOLVER=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNS_RESOLVER" 2>/dev/null)
    _legacy_dns_ip=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNS_UDP_IP" 2>/dev/null)
    DNS_QTYPE=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.Type_DNS" 2>/dev/null)
    DNSTT_DOMAIN=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNSTT_DOMAIN" 2>/dev/null)
    DNSTT_SERVER_PUBLIC_KEY=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNSTT_SERVER_PUBLIC_KEY" 2>/dev/null)
    SSH_USERNAME=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.SSH_USERNAME" 2>/dev/null)
    SSH_PASSWORD=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.SSH_PASSWORD" 2>/dev/null)
    CONFIG_ERROR=""

    [ -n "$DNS_TRANSPORT" ] || DNS_TRANSPORT="UDP"
    DNS_TRANSPORT=$(printf '%s' "$DNS_TRANSPORT" | tr '[:lower:]' '[:upper:]')
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="$_legacy_dns_ip"
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="1.1.1.1"
    [ -n "$DNS_QTYPE" ] || DNS_QTYPE="AUTO"

    case "$DNS_TRANSPORT" in
        UDP)
            ipv4_ok "$DNS_RESOLVER" || {
                CONFIG_ERROR="UDP resolver must be a valid IPv4 address"
                return 1
            }
            DNS_RESOLVER_HOST="$DNS_RESOLVER"
            DNS_UDP_PORT="53"
            case "$DNS_QTYPE" in
                AUTO|auto) DNS_QTYPE="auto" ;;
                NS|ns) DNS_QTYPE="ns" ;;
                TXT|txt) DNS_QTYPE="txt" ;;
                MX|mx) DNS_QTYPE="mx" ;;
                CNAME|cname) DNS_QTYPE="cname" ;;
                NULL|null) DNS_QTYPE="null" ;;
                SRV|srv) DNS_QTYPE="srv" ;;
                *)
                    CONFIG_ERROR="Unsupported QTYPE: $DNS_QTYPE"
                    return 1
                    ;;
            esac
            ;;
        DOH)
            case "$DNS_RESOLVER" in
                https://*) ;;
                *)
                    CONFIG_ERROR="DoH resolver must be a complete HTTPS URL"
                    return 1
                    ;;
            esac
            _authority=${DNS_RESOLVER#https://}
            _authority=${_authority%%/*}
            _authority=${_authority%%\?*}
            _authority=${_authority%%#*}
            DNS_RESOLVER_HOST=${_authority%%:*}
            printf '%s\n' "$DNS_RESOLVER_HOST" | grep -qE '^[A-Za-z0-9.-]+$' || {
                CONFIG_ERROR="DoH URL contains an invalid hostname"
                return 1
            }
            DNS_UDP_PORT="443"
            case "$_authority" in
                *:*)
                    _port=${_authority##*:}
                    valid_port "$_port" || {
                        CONFIG_ERROR="DoH URL port must be between 1 and 65535"
                        return 1
                    }
                    DNS_UDP_PORT="$_port"
                    ;;
            esac
            ;;
        DOT)
            case "$DNS_RESOLVER" in
                *:*)
                    DNS_RESOLVER_HOST=${DNS_RESOLVER%:*}
                    DNS_UDP_PORT=${DNS_RESOLVER##*:}
                    ;;
                *)
                    DNS_RESOLVER_HOST="$DNS_RESOLVER"
                    DNS_UDP_PORT="853"
                    DNS_RESOLVER="$DNS_RESOLVER_HOST:853"
                    ;;
            esac
            printf '%s\n' "$DNS_RESOLVER_HOST" | grep -qE '^[A-Za-z0-9.-]+$' || {
                CONFIG_ERROR="DoT resolver must be a hostname or IPv4 address (with an optional port)"
                return 1
            }
            valid_port "$DNS_UDP_PORT" || {
                CONFIG_ERROR="DoT port must be between 1 and 65535"
                return 1
            }
            ;;
        *)
            CONFIG_ERROR="Unsupported DNS transport: $DNS_TRANSPORT"
            return 1
            ;;
    esac

    DNS_RESOLVER_IPS=$(resolve_ipv4_list "$DNS_RESOLVER_HOST") || {
        CONFIG_ERROR="Failed to resolve DNS endpoint '$DNS_RESOLVER_HOST' to an IPv4 address"
        return 1
    }
    DNS_UDP_IP=$(printf '%s\n' "$DNS_RESOLVER_IPS" | head -n 1)
    ipv4_ok "$DNS_UDP_IP" || {
        CONFIG_ERROR="DNS endpoint has no valid IPv4 address"
        return 1
    }

    [ -n "$DNSTT_DOMAIN" ] || {
        CONFIG_ERROR="Name Server (DNSTT domain) is required"
        return 1
    }
    printf '%s\n' "$DNSTT_DOMAIN" | grep -qE '^[A-Za-z0-9.-]+$' || {
        CONFIG_ERROR="Name Server (DNSTT domain) contains invalid characters"
        return 1
    }

    [ -n "$DNSTT_SERVER_PUBLIC_KEY" ] || {
        CONFIG_ERROR="DNSTT server public key is required"
        return 1
    }
    case "$DNSTT_SERVER_PUBLIC_KEY" in
        /*)
            [ -r "$DNSTT_SERVER_PUBLIC_KEY" ] || {
                CONFIG_ERROR="Public key file was not found or is not readable"
                return 1
            }
            ;;
        *)
            printf '%s' "$DNSTT_SERVER_PUBLIC_KEY" | grep -qE '^[[:xdigit:]]{64}$' || {
                CONFIG_ERROR="Public key must be an absolute file path or a 64-character hexadecimal string"
                return 1
            }
            ;;
    esac

    [ -n "$SSH_USERNAME" ] || {
        CONFIG_ERROR="SSH username is required"
        return 1
    }
    printf '%s\n' "$SSH_USERNAME" | grep -qE '^[A-Za-z0-9._-]+$' || {
        CONFIG_ERROR="SSH username contains invalid characters"
        return 1
    }
    [ -n "$SSH_PASSWORD" ] || {
        CONFIG_ERROR="SSH password is required"
        return 1
    }

    return 0
}

pid_is_running() {
    _pid="$1"
    case "$_pid" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ -r "/proc/$_pid/stat" ] || return 1
    _state=$(awk '{print $3}' "/proc/$_pid/stat" 2>/dev/null)
    [ -n "$_state" ] && [ "$_state" != "Z" ] && [ "$_state" != "X" ]
}

terminate_pid() {
    target="$1"
    [ -n "$target" ] || return 0
    if pid_is_running "$target"; then
        kill "$target" 2>/dev/null
        _n=0
        while pid_is_running "$target" && [ "$_n" -lt 5 ]; do
            sleep 1
            _n=$((_n + 1))
        done
        if pid_is_running "$target"; then
            kill -9 "$target" 2>/dev/null
        fi
    fi
    wait "$target" 2>/dev/null
    return 0
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

port_listening() {
    _port="$1"
    { netstat -lnt 2>/dev/null; ss -lnt 2>/dev/null; } |
        grep -E "[:.]$_port([^0-9]|$)" >/dev/null 2>&1
}

pid_alive() {
    _file="$1"
    [ -f "$_file" ] || return 1
    _pid=$(cat "$_file" 2>/dev/null) || return 1
    [ -n "$_pid" ] || return 1
    pid_is_running "$_pid"
}

routing_fail() {
    log_error "$1"
    stop_routing
    return 1
}

detect_network() {
    LAN_IF=$(uci -q get network.lan.device)
    [ -n "$LAN_IF" ] || LAN_IF=$(uci -q get network.lan.ifname)
    [ -n "$LAN_IF" ] || LAN_IF="br-lan"

    LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" proto kernel scope link 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    [ -n "$LAN_SUBNET" ] || LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')

    _def=$(ip -4 route show default 2>/dev/null | awk 'NR == 1 { print; exit }')
    WAN_GW=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit }
    }')
    WAN_IF=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
    }')
    WAN_IP=""
    if [ -n "$WAN_IF" ]; then
        WAN_IP=$(ip -4 -o addr show dev "$WAN_IF" 2>/dev/null |
            awk 'NR == 1 { sub(/\/.*/, "", $4); print $4 }')
    fi
}

cleanup_fw4() {
    _handle=""
    while true; do
        _handle=$(nft -a list chain inet fw4 forward 2>/dev/null |
            grep "jump $FW_CHAIN" |
            awk '{ print $NF; exit }')
        [ -n "$_handle" ] || break
        nft delete rule inet fw4 forward handle "$_handle" 2>/dev/null || break
    done

    nft flush chain inet fw4 "$FW_CHAIN" 2>/dev/null
    nft delete chain inet fw4 "$FW_CHAIN" 2>/dev/null

    while true; do
        _handle=$(nft -a list chain inet fw4 srcnat 2>/dev/null |
            grep "oifname \"$TUN_DEV\" masquerade" |
            awk '{ print $NF; exit }')
        [ -n "$_handle" ] || break
        nft delete rule inet fw4 srcnat handle "$_handle" 2>/dev/null || break
    done
}

setup_fw4() {
    nft add chain inet fw4 "$FW_CHAIN" 2>/dev/null
    if ! nft flush chain inet fw4 "$FW_CHAIN" 2>/dev/null; then
        log_error "Failed to prepare firewall chain $FW_CHAIN."
        return 1
    fi

    # MSS clamping must come before accept rules so matching SYN packets reach it.
    if ! nft add rule inet fw4 "$FW_CHAIN" oifname "$TUN_DEV" tcp flags syn tcp option maxseg size set rt mtu; then
        log_warning "MSS clamping is not supported by fw4."
    fi

    if ! nft add rule inet fw4 "$FW_CHAIN" iifname "$LAN_IF" oifname "$TUN_DEV" accept ||
       ! nft add rule inet fw4 "$FW_CHAIN" iifname "$TUN_DEV" oifname "$LAN_IF" accept; then
        log_error "Failed to add firewall forwarding rules."
        return 1
    fi

    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump $FW_CHAIN"; then
        if ! nft insert rule inet fw4 forward jump "$FW_CHAIN"; then
            log_error "Failed to attach $FW_CHAIN to the fw4 forward chain."
            return 1
        fi
    fi

    if ! nft -a list chain inet fw4 srcnat 2>/dev/null |
         grep -q "oifname \"$TUN_DEV\" masquerade"; then
        if ! nft add rule inet fw4 srcnat oifname "$TUN_DEV" masquerade; then
            log_error "Failed to add the masquerade rule for $TUN_DEV."
            return 1
        fi
    fi

    return 0
}

restore_rp_filter() {
    if [ -f "$RP_FILTER_BACKUP" ]; then
        _old=$(cat "$RP_FILTER_BACKUP" 2>/dev/null)
        case "$_old" in
            0|1|2) sysctl -w net.ipv4.conf.all.rp_filter="$_old" >/dev/null 2>&1 ;;
        esac
        rm -f "$RP_FILTER_BACKUP"
    fi
}

relax_rp_filter() {
    if [ ! -f "$RP_FILTER_BACKUP" ]; then
        cat /proc/sys/net/ipv4/conf/all/rp_filter > "$RP_FILTER_BACKUP" 2>/dev/null
    fi
    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1
    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1
    sysctl -w "net.ipv4.conf.$TUN_DEV.rp_filter=0" >/dev/null 2>&1
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
}

stop_routing() {
    if [ -f "$TUN2SOCKS_PID" ]; then
        terminate_pid "$(cat "$TUN2SOCKS_PID" 2>/dev/null)"
        rm -f "$TUN2SOCKS_PID"
    fi

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark "$ROUTE_MARK" table "$ROUTE_TABLE" 2>/dev/null; do :; done
    ip route flush table "$ROUTE_TABLE" 2>/dev/null

    cleanup_fw4
    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null
    fi
    rm -f "$RUN/nft.rules"

    if [ -f "$TUN_CREATED" ]; then
        ip link del "$TUN_DEV" 2>/dev/null
        rm -f "$TUN_CREATED"
    fi

    restore_rp_filter
}

apply_nft() {
    _rules="$RUN/nft.rules"
    _resolver_set=""
    for _resolver_ip in $DNS_RESOLVER_IPS; do
        [ -n "$_resolver_set" ] && _resolver_set="$_resolver_set, "
        _resolver_set="${_resolver_set}${_resolver_ip}"
    done
    {
        cat <<EOF
add table inet $NFT_TABLE
add chain inet $NFT_TABLE prerouting { type filter hook prerouting priority mangle; policy accept; }
add chain inet $NFT_TABLE output { type route hook output priority mangle; policy accept; }
add chain inet $NFT_TABLE forward { type filter hook forward priority -1; policy accept; }
add rule inet $NFT_TABLE forward meta nfproto ipv6 drop

# DNS endpoint, loopback and local tunnel networks must stay direct.
add rule inet $NFT_TABLE prerouting ip daddr 127.0.0.0/8 accept
add rule inet $NFT_TABLE prerouting ip daddr $TUN_NET accept
add rule inet $NFT_TABLE output ip daddr 127.0.0.0/8 accept
add rule inet $NFT_TABLE output ip daddr $TUN_NET accept
add rule inet $NFT_TABLE output ip daddr 224.0.0.0/4 accept
add rule inet $NFT_TABLE output ip daddr 255.255.255.255 accept
EOF
        for _resolver_ip in $DNS_RESOLVER_IPS; do
            cat <<EOF
add rule inet $NFT_TABLE prerouting ip daddr $_resolver_ip accept
add rule inet $NFT_TABLE output ip daddr $_resolver_ip accept
EOF
        done
        if [ -n "$LAN_SUBNET" ]; then
            cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" ip daddr $LAN_SUBNET accept
add rule inet $NFT_TABLE output ip daddr $LAN_SUBNET accept
EOF
        fi
        if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
            cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" ip daddr $WAN_GW accept
add rule inet $NFT_TABLE output ip daddr $WAN_GW accept
EOF
        fi

        # Mark TCP only because OpenSSH -D and tun2socks (without udpgw) do not forward UDP.
        cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" meta nfproto ipv4 udp dport { 443, 853 } ip daddr != { $_resolver_set } drop
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" meta nfproto ipv4 meta l4proto tcp meta mark set $ROUTE_MARK
add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto tcp meta mark set $ROUTE_MARK
EOF
    } > "$_rules" || return 1

    nft delete table inet "$NFT_TABLE" 2>/dev/null
    nft -f "$_rules"
}

start_routing() {
    if [ ! -x "$TUN2SOCKS_BIN" ]; then
        log_error "$TUN2SOCKS_BIN was not found or is not executable."
        return 1
    fi
    if ! command -v nft >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
        log_error "The 'nft' or 'ip' command was not found."
        return 1
    fi
    if [ -z "$DNS_RESOLVER_IPS" ]; then
        log_error "The DNS resolver IPv4 address is unavailable. Routing is aborted to prevent a loop."
        return 1
    fi
    if ip link show "$TUN_DEV" >/dev/null 2>&1; then
        log_error "Interface $TUN_DEV is already in use by another service (Passwall/OpenVPN). Stop that service first."
        return 1
    fi

    _n=0
    while [ "$STOPPING" = "0" ] && [ "$_n" -lt 10 ]; do
        port_listening "$SOCKS_PORT" && break
        _n=$((_n + 1))
        sleep 1
    done
    if [ "$STOPPING" != "0" ]; then
        return 1
    fi
    if ! port_listening "$SOCKS_PORT"; then
        log_error "The SOCKS5 proxy at $SOCKS_ADDR is not active."
        return 1
    fi

    detect_network
    if [ -z "$WAN_IF" ]; then
        log_error "The upstream default route (Internet) was not found."
        return 1
    fi
    if [ -z "$LAN_SUBNET" ]; then
        log_warning "LAN subnet was not detected; some local traffic may pass through the tunnel."
    fi

    _fo=$(uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null)
    _foh=$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null)
    if [ "$_fo" = "1" ] || [ "$_foh" = "1" ]; then
        log_warning "Firewall flow offloading is enabled and may bypass nftables packet marking. Disabling flow offloading is recommended."
    fi

    if ! ip tuntap add mode tun dev "$TUN_DEV"; then
        log_error "Failed to create TUN interface $TUN_DEV."
        return 1
    fi
    : > "$TUN_CREATED"

    if ! ip addr add "$TUN_IP" dev "$TUN_DEV" || ! ip link set "$TUN_DEV" up; then
        routing_fail "Gagal mengonfigurasi atau mengaktifkan interface $TUN_DEV."
        return 1
    fi
    relax_rp_filter

    "$TUN2SOCKS_BIN" \
        --tundev "$TUN_DEV" \
        --netif-ipaddr "$TUN_GATEWAY" \
        --netif-netmask 255.255.255.252 \
        --socks-server-addr "$SOCKS_ADDR" \
        >/dev/null 2>&1 &
    _pid=$!
    printf '%s\n' "$_pid" > "$TUN2SOCKS_PID"
    sleep 1
    if ! pid_is_running "$_pid"; then
        routing_fail "BadVPN tun2socks gagal dijalankan."
        return 1
    fi

    if [ -n "$LAN_SUBNET" ]; then
        if ! ip route replace "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE"; then
            routing_fail "Gagal menambahkan rute LAN $LAN_SUBNET."
            return 1
        fi
    fi

    # Keep all resolver IPv4 addresses on the physical WAN, outside tun0.
    for _resolver_ip in $DNS_RESOLVER_IPS; do
        if [ -n "$WAN_GW" ]; then
            if ! ip route replace "$_resolver_ip/32" via "$WAN_GW" dev "$WAN_IF" table "$ROUTE_TABLE"; then
                routing_fail "Gagal melewati bypass endpoint DNS $_resolver_ip melalui gateway $WAN_GW."
                return 1
            fi
        else
            if ! ip route replace "$_resolver_ip/32" dev "$WAN_IF" table "$ROUTE_TABLE"; then
                routing_fail "Gagal melewati bypass endpoint DNS $_resolver_ip melalui interface $WAN_IF."
                return 1
            fi
        fi
    done

    if ! ip route replace default dev "$TUN_DEV" table "$ROUTE_TABLE"; then
        routing_fail "Gagal menambahkan rute default pada tabel $ROUTE_TABLE."
        return 1
    fi

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark "$ROUTE_MARK" table "$ROUTE_TABLE" 2>/dev/null; do :; done

    for _resolver_ip in $DNS_RESOLVER_IPS; do
        if ! ip rule add pref "$BYPASS_PREF" to "$_resolver_ip/32" table main; then
            log_warning "Resolver bypass rule for $_resolver_ip is unavailable; nftables and the /32 route will remain in use."
        fi
    done
    if ! ip rule add pref "$ROUTE_PREF" fwmark "$ROUTE_MARK" table "$ROUTE_TABLE"; then
        routing_fail "Gagal menambahkan aturan policy fwmark."
        return 1
    fi

    if ! apply_nft; then
        routing_fail "Gagal membuat tabel nftables $NFT_TABLE."
        return 1
    fi

    if ! setup_fw4; then
        routing_fail "Gagal mengizinkan forwarding antara LAN dan $TUN_DEV pada fw4."
        return 1
    fi

    ip route flush cache 2>/dev/null
    return 0
}

routing_watchdog() {
    if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        route_log "Tabel nftables $NFT_TABLE hilang."
        return 1
    fi
    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump $FW_CHAIN" ||
       ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$TUN_DEV\" masquerade"; then
        route_log "fw4 forwarding or masquerade rules are missing; restoring them."
        setup_fw4 || return 1
    fi

    if [ -f "$DNSTT_LOG" ]; then
        _dnstt_log_size=$(wc -c < "$DNSTT_LOG" 2>/dev/null | tr -d '[:space:]')
        case "$_dnstt_log_size" in
            ""|*[!0-9]*) _dnstt_log_size=0 ;;
        esac
        if [ "$_dnstt_log_size" -gt 65536 ]; then
            : > "$DNSTT_LOG"
        fi
    fi

    return 0
}

start_dnstt_client() {
    if [ ! -x "$DNSTT_BIN" ]; then
        log_error "DNSTT client binary $DNSTT_BIN was not found or is not executable."
        return 1
    fi
    if [ -f "$DNSTT_SERVER_PUBLIC_KEY" ]; then
        [ -r "$DNSTT_SERVER_PUBLIC_KEY" ] || {
            log_error "The public key file is not readable."
            return 1
        }
        _key_option="-pubkey-file"
    else
        _key_option="-pubkey"
    fi

    : > "$DNSTT_LOG"

    case "$DNS_TRANSPORT" in
        UDP)
            "$DNSTT_BIN" -noise-timeout "$DNSTT_NOISE_TIMEOUT" -httpcustom -qtype "$DNS_QTYPE" -kcp-window 512 -udp "$DNS_RESOLVER:53" "$_key_option" "$DNSTT_SERVER_PUBLIC_KEY" "$DNSTT_DOMAIN" "$DNSTT_LOCAL_ADDR" >> "$DNSTT_LOG" 2>&1 &
            ;;
        DOH)
            "$DNSTT_BIN" -noise-timeout "$DNSTT_NOISE_TIMEOUT" -doh "$DNS_RESOLVER" "$_key_option" "$DNSTT_SERVER_PUBLIC_KEY" "$DNSTT_DOMAIN" "$DNSTT_LOCAL_ADDR" >> "$DNSTT_LOG" 2>&1 &
            ;;
        DOT)
            "$DNSTT_BIN" -noise-timeout "$DNSTT_NOISE_TIMEOUT" -dot "$DNS_RESOLVER" "$_key_option" "$DNSTT_SERVER_PUBLIC_KEY" "$DNSTT_DOMAIN" "$DNSTT_LOCAL_ADDR" >> "$DNSTT_LOG" 2>&1 &
            ;;
        *)
            log_error "Unsupported DNS transport: $DNS_TRANSPORT"
            return 1
            ;;
    esac

    DNSTT_PID=$!
    sleep 1
    if ! pid_is_running "$DNSTT_PID"; then
        wait "$DNSTT_PID" 2>/dev/null
        _dnstt_rc=$?
        log_error "DNSTT client berhenti saat startup (exit code $_dnstt_rc)."
        diagnose_dnstt_failure "early_exit"
        DNSTT_PID=""
        return 1
    fi
    return 0
}

dnstt_ready() {
    # Match the readiness log emitted after Noise NK and smux are established.
    pid_is_running "$DNSTT_PID" &&
        grep -Fq "local TCP listener ready at $DNSTT_LOCAL_ADDR (Noise NK and smux established)" "$DNSTT_LOG" 2>/dev/null &&
        port_listening "$DNSTT_LOCAL_PORT"
}

append_dnstt_client_log() {
    [ -s "$DNSTT_LOG" ] || return 0
    log "DNSTT client diagnostics (last 20 lines):"
    tail -n 20 "$DNSTT_LOG" >> "$LOG" 2>/dev/null
    return 0
}

diagnose_dnstt_failure() {
    _phase="${1:-timeout}"
    append_dnstt_client_log
    [ -s "$DNSTT_LOG" ] || {
        if [ "$DNS_TRANSPORT" = "UDP" ]; then
            log_error "No response (RX) was received from resolver $DNS_RESOLVER:53. UDP port 53 may be blocked or the DNS resolver may be down. Try another DNS resolver."
        else
            log_error "No response (RX) was received from endpoint $DNS_TRANSPORT ($DNS_RESOLVER). Check the Internet connection or try another resolver."
        fi
        return 0
    }

    if grep -Eiq 'address already in use' "$DNSTT_LOG" 2>/dev/null; then
        log_error "Local port $DNSTT_LOCAL_ADDR is already in use by another process. Stop that process and try again."
        return 0
    fi

    if grep -Eiq 'pubkey|public key|hex|decode' "$DNSTT_LOG" 2>/dev/null && ! grep -qE '(^|[[:space:]])RX([[:space:]:=]|$)' "$DNSTT_LOG" 2>/dev/null; then
        log_error "The public key format is invalid or could not be loaded. Check your SlowDNS server public key."
        return 0
    fi

    if grep -Eiq 'permission denied|operation not permitted' "$DNSTT_LOG" 2>/dev/null; then
        log_error "Network access or port binding was denied by the system (permission denied)."
        return 0
    fi

    # A decoded byte count alone does not prove that the answer contains
    # a valid KCP segment. For example, an NS target such as dnstt.invalid
    # can decode to bytes that are not a DNSTT/KCP packet.
    if [ "$DNS_TRANSPORT" = "UDP" ] &&
       grep -Eq 'HTTPCustom KCP RX segment\[[0-9]+\]' "$DNSTT_LOG" 2>/dev/null; then
        log_error "A structurally valid KCP segment was decoded from DNS, but the Noise NK handshake did not complete. Check that the client public key matches this DNSTT server and that its tunnel session is healthy."
        return 0
    fi

    if [ "$DNS_TRANSPORT" = "UDP" ] &&
       awk '/HTTPCustom RX/ && /decoded=[1-9][0-9]*B([^0-9]|$)/ { found=1; exit } END { exit !found }' "$DNSTT_LOG" 2>/dev/null; then
        log_error "DNS answers decode to bytes, but no valid KCP segment was confirmed. The decoded bytes may be a fallback DNS record, not tunnel data. Check the authoritative NS delegation and server-side HTTP Custom QTYPE carrier; try QTYPE=AUTO if the server supports multiple carriers."
        return 0
    fi

    # A DNS answer without decoded tunnel bytes can indicate a QTYPE/carrier mismatch.
    if [ "$DNS_TRANSPORT" = "UDP" ] &&
       awk '/HTTPCustom RX/ && /rcode=0([^0-9]|$)/ && /answers=[1-9][0-9]*([^0-9]|$)/ && /decoded=0B([^0-9]|$)/ { found=1; exit } END { exit !found }' "$DNSTT_LOG" 2>/dev/null; then
        log_error "The resolver returned DNS answers, but no tunnel bytes were decoded. QTYPE ($DNS_QTYPE) may not match the server response. Check the server's record carrier or try AUTO mode."
        return 0
    fi

    # 3. RX dengan rcode=2 / 3 / 5
    _bad_rcode=$(awk '/RX/ && match($0, /rcode=(2|3|5)([^0-9]|$)/) {
        s = substr($0, RSTART + 6, RLENGTH - 6);
        gsub(/[^0-9]/, "", s);
        if (s != "") { print s; exit }
    }' "$DNSTT_LOG" 2>/dev/null)

    if [ -n "$_bad_rcode" ]; then
        case "$_bad_rcode" in
            3)
                log_error "The resolver returned RX rcode=3 (NXDOMAIN). Name Server domain ($DNSTT_DOMAIN) was not found, or the SlowDNS server NS configuration is incorrect."
                ;;
            5)
                log_error "The resolver rejected the DNS request (RX rcode=5 / REFUSED). Try a different DNS resolver."
                ;;
            2)
                log_error "DNS resolution failed (RX rcode=2 / SERVFAIL). The SlowDNS server may be offline, the NS domain may be incorrect, or the resolver may have failed to forward the query."
                ;;
        esac
        return 0
    fi

    # Standard DoH/DoT mode has no per-response RX counter. Avoid reporting
    # "no RX" when the transport simply does not emit RX lines.
    if [ "$DNS_TRANSPORT" != "UDP" ]; then
        log_error "DNSTT did not complete its Noise NK handshake over $DNS_TRANSPORT. Inspect the DNSTT transport diagnostics above for resolver, HTTP, or TLS errors."
        return 0
    fi

    # UDP HTTP Custom mode emits an explicit RX record for each DNS response.
    if ! grep -q 'HTTPCustom RX' "$DNSTT_LOG" 2>/dev/null; then
        log_error "No DNS response was recorded from $DNS_RESOLVER:53. UDP/53 may be blocked or the resolver may be unavailable."
        return 0
    fi

    # RX exists but no usable tunnel answer was decoded (e.g. answers=0)
    _other_rcode=$(awk '/RX/ && match($0, /rcode=[1-9][0-9]*/) {
        s = substr($0, RSTART + 6, RLENGTH - 6);
        if (s != "") { print s; exit }
    }' "$DNSTT_LOG" 2>/dev/null)
    if [ -n "$_other_rcode" ]; then
        log_error "The server/resolver returned a DNS error (RX rcode=$_other_rcode). Check the SlowDNS server and NS domain, or try another resolver."
    else
        log_error "A DNS response was received, but it contains no valid tunnel answer (answers=0). Check the Name Server domain ($DNSTT_DOMAIN) and QTYPE, or try another DNS resolver."
    fi

    return 0
}

core_connection_timed_out() {
    grep -Eiq 'connect.*(timed out|timeout)|Connection timed out|Authentication Timeout|hard timeout' "$SSH_LOG" 2>/dev/null
}

log_core_failure_details() {
    if [ -f /tmp/etc/passwall-ssh.auth_failed ]; then
        log_error "SSH authentication was rejected by the SSH server reached through DNSTT."
        sed -n '1,2p' /tmp/etc/passwall-ssh.auth_failed >> "$LOG"
    elif [ -f /tmp/etc/passwall-ssh.kex_failed ]; then
        log_error "SSH handshake/KEX failed while using the local DNSTT endpoint $DNSTT_LOCAL_ADDR."
        sed -n '1,2p' /tmp/etc/passwall-ssh.kex_failed >> "$LOG"
    elif grep -Eiq 'Connection refused|connect.*refused' "$SSH_LOG" 2>/dev/null; then
        log_error "The connection to the local DNSTT SSH endpoint was refused. Make sure the DNSTT listener is still running."
    elif grep -Eiq 'timed out|timeout|hard timeout' "$SSH_LOG" 2>/dev/null; then
        log_error "SSH connection/login timed out over the DNSTT tunnel."
    else
        log_error "SSH handshake failed. Core diagnostic details are available in $SSH_LOG."
        tail -n 12 "$SSH_LOG" >> "$LOG" 2>/dev/null
    fi
    append_dnstt_client_log
}

start_core() {
    if [ ! -x "$CORE_BIN" ]; then
        log_error "Binary $CORE_BIN was not found or is not executable."
        return 1
    fi

    NL='
'
    CR="$(printf '\r')"
    case "$SSH_USERNAME" in
        *"$NL"*|*"$CR"*)
            log_error "SSH username contains an invalid newline character."
            return 1
            ;;
    esac
    case "$SSH_PASSWORD" in
        *"$NL"*|*"$CR"*)
            log_error "SSH password contains an invalid newline character."
            return 1
            ;;
    esac

    umask 077
    : > "$CORE_ENV" || {
        log_error "Failed to create the passwall-ssh-core environment file."
        return 1
    }
    {
        printf 'TRANSPORT=TCP\n'
        printf 'HOST=127.0.0.1\n'
        printf 'HOST_PORT=%s\n' "$DNSTT_LOCAL_PORT"
        printf 'USERNAME=%s\n' "$SSH_USERNAME"
        printf 'PASSWORD=%s\n' "$SSH_PASSWORD"
        printf 'SOCKS_ADDR=%s\n' "$SOCKS_ADDR"
        printf 'VERIFY_TLS=0\n'
        printf 'TLS_DIAG=0\n'
        printf 'KEEPALIVE=15\n'
        printf 'FIX_CRLF=1\n'
        printf 'ALLOW_REMOTE_SOCKS=0\n'
        printf 'HTTP_200_TUNNEL=0\n'
        printf 'LOG_BACKPRESSURE=0\n'
        printf 'LOG_PERF=0\n'
        HOSTKEY_PIN_ENABLED="$(uci -q get passwall-ssh.main.hostkey_pin 2>/dev/null || true)"
        [ "$HOSTKEY_PIN_ENABLED" = "1" ] || HOSTKEY_PIN_ENABLED="0"
        printf 'HOSTKEY_AUTO_PIN=%s\n' "$HOSTKEY_PIN_ENABLED"
        if [ "$HOSTKEY_PIN_ENABLED" = "1" ]; then
            printf 'HOSTKEY_FILE=%s\n' "$HOSTKEY_PIN_FILE"
        else
            rm -f "$HOSTKEY_PIN_FILE"
        fi
        printf 'CHACHA_WORKERS=auto\n'
        printf 'CHACHA_THRESHOLD_KIB=16\n'
    } > "$CORE_ENV" || {
        rm -f "$CORE_ENV"
        log_error "Failed to write the passwall-ssh-core environment file."
        return 1
    }
    chmod 600 "$CORE_ENV"

    : > "$SSH_LOG"
    rm -f /tmp/etc/passwall-ssh.auth_failed /tmp/etc/passwall-ssh.kex_failed /tmp/etc/passwall-ssh.need_restart

    "$CORE_BIN" -env "$CORE_ENV" -log "$SSH_LOG" >/dev/null 2>&1 &
    CORE_PID=$!
    printf '%s\n' "$CORE_PID" > "$CORE_PID_FILE"
    log "Starting passwall-ssh-core on local DNSTT endpoint $DNSTT_LOCAL_ADDR..."

    count=0
    AUTH_OK=0
    SOCKS_OK=0
    SSH_WAIT_TIMEOUT=0
    while [ "$count" -lt "$SSH_AUTH_TIMEOUT" ] && [ "$STOPPING" = "0" ]; do
        if [ -f /tmp/etc/passwall-ssh.auth_failed ] ||
           [ -f /tmp/etc/passwall-ssh.kex_failed ] ||
           [ -f /tmp/etc/passwall-ssh.need_restart ]; then
            break
        fi
        # ssh-core.c emits this only after SSH user authentication succeeds.
        if grep -Fq 'Session Keys Established' "$SSH_LOG" 2>/dev/null; then
            AUTH_OK=1
            break
        fi
        if ! pid_is_running "$CORE_PID" || ! pid_is_running "$DNSTT_PID"; then
            break
        fi
        sleep 1
        count=$((count + 1))
    done

    if [ "$AUTH_OK" != "1" ] &&
       [ "$count" -ge "$SSH_AUTH_TIMEOUT" ] &&
       pid_is_running "$CORE_PID" &&
       [ "$STOPPING" = "0" ]; then
        SSH_WAIT_TIMEOUT=1
    fi

    log_server_banner

    if [ "$AUTH_OK" != "1" ]; then
        return 1
    fi

    _socks_wait=0
    while [ "$_socks_wait" -lt 10 ] &&
          [ "$STOPPING" = "0" ] &&
          pid_is_running "$CORE_PID"; do
        if grep -Fq "SOCKS5 Listening : $SOCKS_ADDR" "$SSH_LOG" 2>/dev/null &&
           port_listening "$SOCKS_PORT"; then
            SOCKS_OK=1
            break
        fi
        sleep 1
        _socks_wait=$((_socks_wait + 1))
    done

    [ "$SOCKS_OK" = "1" ] || {
        log_error "SSH authentication succeeded, but the SOCKS5 listener at $SOCKS_ADDR is not open."
        return 1
    }
    return 0
}

stop_children() {
    stop_routing
    terminate_pid "$CORE_PID"
    terminate_pid "$DNSTT_PID"
    CORE_PID=""
    DNSTT_PID=""
    rm -f "$CORE_PID_FILE" "$CORE_ENV"
}

on_signal() {
    STOPPING=1
    write_status "STOPPING"
    log "Stopping service and cleaning routing rules..."
    stop_children
}

trap on_signal TERM INT

log_success "Starting SlowDNS service"
stop_routing
detect_network
if [ -n "$WAN_IF" ]; then
    if [ -n "$WAN_IP" ]; then
        log "Upstream Interface: $WAN_IF ($WAN_IP)"
    else
        log "Upstream Interface: $WAN_IF"
    fi
fi
NAME_SERVER=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNSTT_DOMAIN" 2>/dev/null)
if [ -n "$NAME_SERVER" ]; then
    log "NameServer : $NAME_SERVER"
fi

END_STATUS="DISCONNECTED"
if [ ! -x "$CORE_BIN" ]; then
    log_error "passwall-ssh-core binary was not found or is not executable."
    END_STATUS="ERROR"
elif ! uci -q get "$UCI_PACKAGE.$UCI_SECTION.enabled" >/dev/null 2>&1; then
    log_error "SlowDNS configuration was not found in /etc/config/$UCI_PACKAGE (section $UCI_SECTION)."
    END_STATUS="ERROR"
else
    while [ "$STOPPING" = "0" ]; do
        write_status "STARTING"
        if ! read_config; then
            log_error "Invalid SlowDNS configuration: ${CONFIG_ERROR:-check UCI $UCI_PACKAGE.$UCI_SECTION}."
            write_status "ERROR"
            END_STATUS="ERROR"
            break
        else
            READY=0
            DNSTT_EARLY_EXIT=0
            if start_dnstt_client; then
                count=0
                while [ "$count" -lt "$DNSTT_START_TIMEOUT" ] && [ "$STOPPING" = "0" ]; do
                    if ! pid_is_running "$DNSTT_PID"; then
                        wait "$DNSTT_PID" 2>/dev/null
                        _dnstt_rc=$?
                        log_error "DNSTT client exited before opening the local listener (exit code $_dnstt_rc)."
                        diagnose_dnstt_failure "early_exit"
                        DNSTT_PID=""
                        DNSTT_EARLY_EXIT=1
                        break
                    fi
                    if dnstt_ready; then
                        READY=1
                        break
                    fi
                    sleep 1
                    count=$((count + 1))
                done
            else
                DNSTT_EARLY_EXIT=1
            fi

            if [ "$READY" = "1" ] && [ "$STOPPING" = "0" ]; then
                printf '[%s] DNSTT tunnel siap (Noise NK + smux) di %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$DNSTT_LOCAL_ADDR" >> "$LOG"

                if start_core; then
                    SSH_TIMEOUT_COUNT=0
                    log_success "SSH authentication succeeded through passwall-ssh-core. Setting up VPN routes..."
                    if start_routing; then
                        log_success "Service Started"
                        write_status "CONNECTED"
                        _tick=0
                        while [ "$STOPPING" = "0" ] &&
                              pid_is_running "$CORE_PID" &&
                              pid_is_running "$DNSTT_PID" &&
                              pid_alive "$TUN2SOCKS_PID"
                        do
                            _tick=$((_tick + 1))
                            if [ "$_tick" -ge 30 ]; then
                                _tick=0
                                routing_watchdog || break
                            fi
                            sleep 1
                        done
                        if [ "$STOPPING" = "0" ]; then
                            pid_alive "$TUN2SOCKS_PID" || route_log "Proses BadVPN tun2socks berhenti."
                            log "The SSH core, DNSTT, or VPN route connection was lost. Attempting to reconnect..."
                        fi
                    else
                        log_warning "VPN route setup failed. The connection will be retried."
                    fi
                else
                    if [ "$STOPPING" = "0" ]; then
                        if [ "$SSH_WAIT_TIMEOUT" = "1" ] || core_connection_timed_out; then
                            SSH_TIMEOUT_COUNT=$((SSH_TIMEOUT_COUNT + 1))
                            log_error "SSH connection/login timed out ($SSH_TIMEOUT_COUNT/$SSH_TIMEOUT_LIMIT)."
                            diagnose_dnstt_failure "ssh_timeout"
                            if [ "$SSH_TIMEOUT_COUNT" -ge "$SSH_TIMEOUT_LIMIT" ]; then
                                log_warning "SSH login timed out $SSH_TIMEOUT_LIMIT times. Try toggling Airplane Mode or check the SSH account and DNSTT path. SlowDNS service is stopping."
                                AUTO_STOP=1
                                STOPPING=1
                                END_STATUS="STOPPED"
                                write_status "STOPPING"
                            fi
                        else
                            SSH_TIMEOUT_COUNT=0
                            log_core_failure_details
                        fi
                    fi
                fi

            else
                if [ "$STOPPING" = "0" ] && [ "$DNSTT_EARLY_EXIT" != "1" ]; then
                    log_error "DNSTT tunnel did not become ready at $DNSTT_LOCAL_ADDR within $DNSTT_START_TIMEOUT seconds."
                    diagnose_dnstt_failure "timeout"
                fi
            fi

            if [ "$STOPPING" = "0" ]; then
                write_status "STARTING"
            fi
            stop_children
            if [ "$STOPPING" = "0" ]; then
                log "Retrying SlowDNS connection in 5 seconds..."
                sleep 5
            fi
        fi
    done
fi

if [ "$STOPPING" = "1" ] && [ "$AUTO_STOP" != "1" ]; then
    END_STATUS="DISCONNECTED"
elif [ "$AUTO_STOP" = "1" ]; then
    END_STATUS="STOPPED"
fi

stop_children
if [ "$AUTO_STOP" = "1" ]; then
    rm -f "$HOSTKEY_PIN_FILE"
fi
write_status "$END_STATUS"
if [ "$END_STATUS" = "ERROR" ]; then
    log_error "Service stopped because the SlowDNS configuration or startup process failed."
else
    log_success "Service Stopped."
fi
