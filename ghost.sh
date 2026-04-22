#!/usr/bin/env bash
# ============================================================
#  GHOST MODE v4 — Anonymity Control Script
#  Original Author: Dylan Bailey
#  Target: Kali Linux (ARM64 / UTM / Apple Silicon) + generic Debian
#  Usage:  sudo ./ghost.sh {start|stop|status|new|test|panic|install}
#
#  v4 changes (security + reliability):
#   - Fail-closed: rollback trap on any start-time error or Ctrl-C
#   - ip6tables kill-switch (drops ALL IPv6 even if stack is up)
#   - Default-DROP INPUT/OUTPUT/FORWARD, explicit allow-list
#   - UDP blocked except DNS→TorDNS, ICMP outbound blocked
#   - conntrack flushed before rules apply (kills stale leaks)
#   - Tor ControlPort + CookieAuthentication → proper NEWNYM
#     (no more pkill -HUP racing the wrong process)
#   - torrc hardened: ClientOnly, SafeLogging, AvoidDiskWrites
#   - Post-iptables verification (auto-rollback if direct curl
#     does NOT land on a Tor exit — i.e. the kill-switch failed)
#   - flock-based single-instance guard
#   - Log file chmod 600 + 10 MB rotation
#   - `panic` subcommand: instant kill-switch (drops all traffic)
#   - `install` subcommand: apt-only, no blind github clones
#     (supply-chain hygiene — see notes inside install_tools)
#   - Hostname sed escaping, quoted vars, validated backups
#
#  v3: iptables NAT TransPort + DNSPort transparent routing
#  v2: interface auto-detect, bootstrap verify, leak test
# ============================================================

# ---- bash safety ----
# NOT using `set -e`: graceful recovery requires checking RCs.
set -o pipefail
set -u
IFS=$' \t\n'
umask 077

# ---- Colors (ANSI-C quoting so bytes are real ESC, works with %s and %b) ----
RED=$'\033[0;31m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
CYAN=$'\033[0;36m'
PURPLE=$'\033[0;35m'
BLUE=$'\033[0;34m'
DIM=$'\033[2m'
NC=$'\033[0m'
BOLD=$'\033[1m'

# Glyphs
G_OK="${GREEN}✓${NC}"
G_BAD="${RED}✗${NC}"
G_WARN="${YELLOW}!${NC}"
G_INFO="${CYAN}●${NC}"
G_RUN="${YELLOW}…${NC}"

# ---- Paths ----
GHOST_DIR="/var/lib/ghost"
BACKUP_MAC="${GHOST_DIR}/original_mac"
BACKUP_HOSTNAME="${GHOST_DIR}/original_hostname"
BACKUP_DNS="${GHOST_DIR}/original_resolv"
BACKUP_HOSTS="${GHOST_DIR}/original_hosts"
BACKUP_IPTABLES="${GHOST_DIR}/original_iptables"
BACKUP_IP6TABLES="${GHOST_DIR}/original_ip6tables"
BACKUP_TORRC="${GHOST_DIR}/original_torrc"
GHOST_MARKER="${GHOST_DIR}/active"
LOCK_FILE="${GHOST_DIR}/ghost.lock"
LOG_FILE="/var/log/ghost.log"
LOG_MAX_BYTES=$((10 * 1024 * 1024))

# ---- Tor config ----
TORRC="/etc/tor/torrc"
TOR_SERVICE=""          # auto-detected: tor@default.service or tor.service
TOR_SOCKS_PORT=9050
TOR_CONTROL_PORT=9051
TOR_TRANS_PORT=9040
TOR_DNS_PORT=5353
TOR_COOKIE_PATHS=(
    "/run/tor/control.authcookie"
    "/var/run/tor/control.authcookie"
    "/var/lib/tor/control_authcookie"
)

# ---- DNS (Quad9 — privacy-focused, no logging) ----
DNS_PRIMARY="9.9.9.9"
DNS_SECONDARY="149.112.112.112"

# ---- Tailscale bypass (so SSH-via-Termius keeps working in ghost mode) ----
# Set to 0 to disable. Tailscale marks its packets with fwmark 0x80000/0xff0000
# — we RETURN those from NAT and ACCEPT them in OUTPUT so they bypass Tor.
# Peer traffic on 100.64/10 and tailscale0 iface is also allowed.
TAILSCALE_BYPASS=1
TAILSCALE_FWMARK="0x80000/0xff0000"
TAILSCALE_IFACE="tailscale0"
TAILSCALE_CGNAT="100.64.0.0/10"

# ---- Runtime ----
IFACE=""
ROLLBACK_ARMED=0   # set to 1 inside start_ghost

# ============================================================
#  LOGGING (with rotation + 600 perms)
# ============================================================
log() {
    local msg="$1"
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || return 0
    # Rotate if too big
    if [ -f "$LOG_FILE" ]; then
        local size
        size=$(stat -c '%s' "$LOG_FILE" 2>/dev/null || echo 0)
        if [ "$size" -gt "$LOG_MAX_BYTES" ]; then
            mv -f "$LOG_FILE" "${LOG_FILE}.1" 2>/dev/null || true
        fi
    fi
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE" 2>/dev/null || true
    chmod 600 "$LOG_FILE" 2>/dev/null || true
}

# ============================================================
#  BANNER
# ============================================================
banner() {
    printf '%b' "${PURPLE}${BOLD}"
    cat <<'EOF'
   ██████  ██   ██  ██████  ███████ ████████
  ██       ██   ██ ██    ██ ██         ██
  ██   ███ ███████ ██    ██ ███████    ██
  ██    ██ ██   ██ ██    ██      ██    ██
   ██████  ██   ██  ██████  ███████    ██
EOF
    printf '%b' "${NC}${DIM}         M O D E   —   v 4${NC}\n\n"
}

# ============================================================
#  CHECKS
# ============================================================
check_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        printf '%b[!] Run as root: sudo ./ghost.sh %s%b\n' "$RED" "${1:-}" "$NC"
        exit 1
    fi
}

check_deps() {
    local missing=()
    local cmd
    for cmd in macchanger tor curl ip iptables ip6tables sysctl systemctl awk sed grep; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    # nc / ncat — used for Tor control protocol
    if ! command -v nc >/dev/null 2>&1 && ! command -v ncat >/dev/null 2>&1; then
        missing+=("netcat-openbsd")
    fi
    # proxychains is only a fallback — warn, don't fail
    if ! command -v proxychains4 >/dev/null 2>&1 && ! command -v proxychains >/dev/null 2>&1; then
        printf '%b[~] proxychains not installed (optional fallback)%b\n' "$YELLOW" "$NC"
    fi
    if [ ! -f "$TORRC" ]; then
        missing+=("tor (missing $TORRC)")
    fi

    if [ ${#missing[@]} -gt 0 ]; then
        printf '%b[!] Missing dependencies: %s%b\n' "$RED" "${missing[*]}" "$NC"
        printf '%b[*] Run: sudo ./ghost.sh install%b\n' "$YELLOW" "$NC"
        exit 1
    fi
}

# Pick nc implementation once
NC_BIN=""
pick_nc() {
    if command -v nc >/dev/null 2>&1; then
        NC_BIN="nc"
    elif command -v ncat >/dev/null 2>&1; then
        NC_BIN="ncat"
    fi
}

# Pick the tor systemd unit name
pick_tor_service() {
    if systemctl list-unit-files 'tor@default.service' 2>/dev/null | grep -q tor@default; then
        TOR_SERVICE="tor@default"
    elif systemctl list-unit-files 'tor.service' 2>/dev/null | grep -q tor.service; then
        TOR_SERVICE="tor"
    else
        TOR_SERVICE="tor@default"   # best guess on Debian/Kali
    fi
}

# Verify torrc syntax without touching the running daemon
verify_torrc() {
    if ! tor --verify-config -f "$TORRC" >/dev/null 2>&1; then
        printf '%b[!] torrc syntax invalid — refusing to restart Tor%b\n' "$RED" "$NC"
        tor --verify-config -f "$TORRC" 2>&1 | tail -n 5 | sed "s/^/    /"
        return 1
    fi
    return 0
}

# Wait for DHCP to finish after a MAC change — new MAC = new lease.
# Without this, Tor tries to bootstrap with no default route and hangs.
wait_for_network() {
    local max=30 waited=0
    printf '%b[*] Waiting for DHCP lease%b' "$YELLOW" "$NC"
    while [ "$waited" -lt "$max" ]; do
        # Require BOTH a default route AND a v4 address on the iface
        if ip route show default 2>/dev/null | grep -q "^default" \
           && ip -4 addr show "$IFACE" 2>/dev/null | grep -q "inet "; then
            printf '\n%b[+] Network up (lease acquired)%b\n' "$GREEN" "$NC"
            return 0
        fi
        printf '.'
        sleep 1
        waited=$((waited + 1))
    done
    printf '\n%b[!] No DHCP lease after %ds — check NetworkManager / cable%b\n' "$RED" "$max" "$NC"
    return 1
}

# Warn if user is SSH'd in over the interface we're about to bounce
warn_if_ssh_over_iface() {
    [ -z "${SSH_CONNECTION:-}" ] && return 0
    local client_ip iface_ip
    client_ip="$(printf '%s' "$SSH_CONNECTION" | awk '{print $1}')"
    iface_ip="$(ip -4 addr show "$IFACE" 2>/dev/null | awk '/inet /{print $2; exit}' | cut -d/ -f1)"
    [ -z "$iface_ip" ] && return 0
    # If our SSH peer reaches us via this interface's subnet, bouncing it kills the session
    printf '%b[!] SSH_CONNECTION detected (%s → %s). Bouncing %s WILL drop your SSH session.%b\n' \
        "$YELLOW" "$client_ip" "$iface_ip" "$IFACE" "$NC"
    printf '%b    Continue in 5s — Ctrl-C to abort.%b\n' "$YELLOW" "$NC"
    sleep 5
}

# ============================================================
#  LOCK (prevent concurrent starts/stops stepping on each other)
# ============================================================
acquire_lock() {
    mkdir -p "$GHOST_DIR"
    chmod 700 "$GHOST_DIR"
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        printf '%b[!] Another ghost.sh instance is running (lock: %s)%b\n' "$RED" "$LOCK_FILE" "$NC"
        exit 1
    fi
}

# ============================================================
#  INTERFACE AUTO-DETECTION
# ============================================================
detect_interface() {
    IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    if [ -z "$IFACE" ]; then
        IFACE="$(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | grep -v '^lo$' | head -n1)"
    fi
    if [ -z "$IFACE" ]; then
        IFACE="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -v '^lo$' | head -n1)"
    fi
    if [ -z "$IFACE" ]; then
        printf '%b[!] No network interface found%b\n' "$RED" "$NC"
        log "ERROR: interface detection failed"
        return 1
    fi
    log "Detected interface: $IFACE"
    return 0
}

# ============================================================
#  TOR VERIFICATION
# ============================================================
wait_for_tor_bootstrap() {
    printf '%b[*] Waiting for Tor to bootstrap%b' "$YELLOW" "$NC"
    local max_wait=45 waited=0
    while [ "$waited" -lt "$max_wait" ]; do
        if journalctl -u "${TOR_SERVICE:-tor@default}" --since "2 minutes ago" 2>/dev/null | grep -q "Bootstrapped 100"; then
            printf '\n%b[+] Tor bootstrapped (100%%)%b\n' "$GREEN" "$NC"
            return 0
        fi
        if timeout 3 curl -s --socks5-hostname "127.0.0.1:${TOR_SOCKS_PORT}" \
              https://check.torproject.org 2>/dev/null | grep -q "Congratulations"; then
            printf '\n%b[+] Tor routing confirmed%b\n' "$GREEN" "$NC"
            return 0
        fi
        printf '.'
        sleep 1
        waited=$((waited + 1))
    done
    printf '\n%b[!] Tor did not bootstrap in %ds — check: journalctl -u %s%b\n' "$RED" "$max_wait" "${TOR_SERVICE:-tor@default}" "$NC"
    return 1
}

# Verify that UNROUTED curl (i.e. without SOCKS) also lands on Tor.
# This is the real kill-switch test — run AFTER iptables is up.
verify_kill_switch() {
    local direct tor_via_socks
    # via Tor SOCKS (sanity)
    tor_via_socks=$(timeout 10 curl -s --socks5-hostname "127.0.0.1:${TOR_SOCKS_PORT}" \
        https://check.torproject.org 2>/dev/null || true)
    # direct (should be transparently routed through Tor by iptables)
    direct=$(timeout 15 curl -s https://check.torproject.org 2>/dev/null || true)

    if ! echo "$tor_via_socks" | grep -q "Congratulations"; then
        printf '%b[!] SOCKS-Tor path not working%b\n' "$RED" "$NC"
        return 1
    fi
    if ! echo "$direct" | grep -q "Congratulations"; then
        printf '%b[!] Direct traffic is NOT flowing through Tor — kill-switch failed%b\n' "$RED" "$NC"
        return 1
    fi
    return 0
}

# ============================================================
#  DNS
# ============================================================
set_private_dns() {
    if systemctl is-active systemd-resolved >/dev/null 2>&1; then
        mkdir -p /etc/systemd/resolved.conf.d
        cat > /etc/systemd/resolved.conf.d/ghost.conf <<EOF
[Resolve]
DNS=$DNS_PRIMARY $DNS_SECONDARY
FallbackDNS=
DNSStubListener=yes
EOF
        systemctl restart systemd-resolved >/dev/null 2>&1 || true
        log "systemd-resolved pointed at Quad9"
    fi
    chattr -i /etc/resolv.conf 2>/dev/null || true
    cat > /etc/resolv.conf <<EOF
# GHOST MODE — Quad9 privacy DNS (intercepted by iptables → Tor DNSPort)
nameserver $DNS_PRIMARY
nameserver $DNS_SECONDARY
options edns0
EOF
    chattr +i /etc/resolv.conf 2>/dev/null || true
    log "resolv.conf -> Quad9"
}

restore_dns() {
    rm -f /etc/systemd/resolved.conf.d/ghost.conf
    if systemctl is-active systemd-resolved >/dev/null 2>&1; then
        systemctl restart systemd-resolved >/dev/null 2>&1 || true
    fi
    if [ -f "$BACKUP_DNS" ]; then
        chattr -i /etc/resolv.conf 2>/dev/null || true
        cp "$BACKUP_DNS" /etc/resolv.conf
        log "resolv.conf restored"
    fi
}

# ============================================================
#  HOSTNAME (sed-safe)
# ============================================================
set_random_hostname() {
    local new_host old_host old_escaped
    # Pipe-safe: head closes early, tr gets SIGPIPE (141). `|| true` absorbs
    # that under pipefail + set -eE. Retry loop handles the (rare) empty read.
    new_host=""
    while [ "${#new_host}" -lt 8 ]; do
        new_host+="$(LC_ALL=C tr -dc 'a-z' </dev/urandom 2>/dev/null | head -c 8 || true)"
    done
    new_host="${new_host:0:8}"
    old_host="$(hostname)"
    # Escape old_host for use in sed pattern (handles unlikely but possible special chars)
    old_escaped="$(printf '%s' "$old_host" | sed -e 's/[][\/.^$*]/\\&/g')"

    echo "$new_host" > /etc/hostname
    sed -i "s/\b${old_escaped}\b/${new_host}/g" /etc/hosts 2>/dev/null || true
    hostnamectl set-hostname "$new_host" 2>/dev/null || hostname "$new_host"
    log "Hostname: $old_host -> $new_host"
    echo "$new_host"
}

# ============================================================
#  TORRC
# ============================================================
configure_torrc() {
    if [ ! -f "$TORRC" ]; then
        printf '%b[!] %s missing — is tor installed?%b\n' "$RED" "$TORRC" "$NC"
        return 1
    fi
    if [ ! -f "$BACKUP_TORRC" ]; then
        cp -a "$TORRC" "$BACKUP_TORRC"
        log "torrc backed up"
    fi
    if grep -q "## GHOST MODE CONFIG" "$TORRC"; then
        log "torrc already patched"
        return 0
    fi
    cat >> "$TORRC" <<EOF

## GHOST MODE CONFIG — DO NOT EDIT MANUALLY
ClientOnly 1
SafeLogging 1
AvoidDiskWrites 1
TransPort $TOR_TRANS_PORT IsolateClientAddr IsolateClientProtocol
DNSPort $TOR_DNS_PORT
AutomapHostsOnResolve 1
VirtualAddrNetworkIPv4 10.192.0.0/10
ControlPort $TOR_CONTROL_PORT
CookieAuthentication 1
CookieAuthFileGroupReadable 1
## END GHOST MODE CONFIG
EOF
    log "torrc patched (Trans=$TOR_TRANS_PORT DNS=$TOR_DNS_PORT Ctl=$TOR_CONTROL_PORT)"
}

restore_torrc() {
    if [ -f "$BACKUP_TORRC" ]; then
        cp -a "$BACKUP_TORRC" "$TORRC"
        rm -f "$BACKUP_TORRC"
        log "torrc restored"
    fi
}

# ============================================================
#  IPTABLES — fail-closed transparent-Tor kill switch
# ============================================================
setup_iptables() {
    local tor_uid
    tor_uid="$(id -u debian-tor 2>/dev/null || id -u tor 2>/dev/null || true)"
    if [ -z "$tor_uid" ]; then
        printf '%b[!] Cannot find Tor UID (debian-tor/tor)%b\n' "$RED" "$NC"
        log "ERROR: Tor UID not found"
        return 1
    fi

    # Backup current rules (once)
    if [ ! -f "$BACKUP_IPTABLES" ]; then
        iptables-save  > "$BACKUP_IPTABLES"  2>/dev/null || true
    fi
    if [ ! -f "$BACKUP_IP6TABLES" ]; then
        ip6tables-save > "$BACKUP_IP6TABLES" 2>/dev/null || true
    fi

    # Flush stale conntrack — prevents pre-existing flows from bypassing Tor
    if command -v conntrack >/dev/null 2>&1; then
        conntrack -F >/dev/null 2>&1 || true
    fi

    # --- IPv4 flush ---
    iptables -F
    iptables -t nat -F
    iptables -t mangle -F
    iptables -X 2>/dev/null || true

    # --- IPv4 default policies: fail-closed ---
    iptables -P INPUT   DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT  DROP

    # INPUT: loopback + established
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # Drop obviously-invalid
    iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
    # Tailscale inbound (SSH from phone via Termius over Tailscale)
    if [ "$TAILSCALE_BYPASS" = "1" ]; then
        iptables -A INPUT -i "$TAILSCALE_IFACE" -j ACCEPT 2>/dev/null || true
        iptables -A INPUT -s "$TAILSCALE_CGNAT" -j ACCEPT
    fi

    # NAT OUTPUT: redirect everything through Tor except Tor itself + LAN + lo
    iptables -t nat -A OUTPUT -m owner --uid-owner "$tor_uid" -j RETURN
    iptables -t nat -A OUTPUT -o lo -j RETURN
    # Tailscale bypass — its packets are marked; let them skip NAT redirect
    if [ "$TAILSCALE_BYPASS" = "1" ]; then
        iptables -t nat -A OUTPUT -m mark --mark "$TAILSCALE_FWMARK" -j RETURN 2>/dev/null || true
        iptables -t nat -A OUTPUT -d "$TAILSCALE_CGNAT" -j RETURN
        iptables -t nat -A OUTPUT -o "$TAILSCALE_IFACE" -j RETURN 2>/dev/null || true
    fi
    iptables -t nat -A OUTPUT -d 127.0.0.0/8    -j RETURN
    iptables -t nat -A OUTPUT -d 10.0.0.0/8     -j RETURN
    iptables -t nat -A OUTPUT -d 172.16.0.0/12  -j RETURN
    iptables -t nat -A OUTPUT -d 192.168.0.0/16 -j RETURN
    iptables -t nat -A OUTPUT -d 169.254.0.0/16 -j RETURN   # link-local
    # DNS → Tor DNSPort
    iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports "$TOR_DNS_PORT"
    iptables -t nat -A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports "$TOR_DNS_PORT"
    # All TCP → Tor TransPort
    iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports "$TOR_TRANS_PORT"

    # FILTER OUTPUT (default DROP; build allow-list)
    iptables -A OUTPUT -m conntrack --ctstate INVALID -j DROP
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
    iptables -A OUTPUT -m owner --uid-owner "$tor_uid" -j ACCEPT
    # Tailscale bypass — accept marked packets + peer traffic + tunnel iface
    if [ "$TAILSCALE_BYPASS" = "1" ]; then
        iptables -A OUTPUT -m mark --mark "$TAILSCALE_FWMARK" -j ACCEPT 2>/dev/null || true
        iptables -A OUTPUT -d "$TAILSCALE_CGNAT" -j ACCEPT
        iptables -A OUTPUT -o "$TAILSCALE_IFACE" -j ACCEPT 2>/dev/null || true
    fi
    iptables -A OUTPUT -d 127.0.0.0/8    -j ACCEPT
    iptables -A OUTPUT -d 10.0.0.0/8     -j ACCEPT
    iptables -A OUTPUT -d 172.16.0.0/12  -j ACCEPT
    iptables -A OUTPUT -d 192.168.0.0/16 -j ACCEPT
    # Allow outbound to Tor's own ports (in case NAT missed)
    iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport "$TOR_TRANS_PORT" -j ACCEPT
    iptables -A OUTPUT -p udp -d 127.0.0.1 --dport "$TOR_DNS_PORT"   -j ACCEPT
    # Block ICMP leaks (pings reveal existence/timing)
    iptables -A OUTPUT -p icmp -j REJECT --reject-with icmp-host-unreachable
    # Block non-DNS UDP entirely (QUIC, NTP, etc. — catch leaks)
    iptables -A OUTPUT -p udp -j REJECT --reject-with icmp-port-unreachable
    # Final catch-all (policy is DROP anyway, but be explicit)
    iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited

    # --- IPv6: drop everything. Period. ---
    ip6tables -F 2>/dev/null || true
    ip6tables -X 2>/dev/null || true
    ip6tables -P INPUT   DROP 2>/dev/null || true
    ip6tables -P FORWARD DROP 2>/dev/null || true
    ip6tables -P OUTPUT  DROP 2>/dev/null || true
    # Allow v6 loopback only
    ip6tables -A INPUT  -i lo -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

    log "iptables armed (IPv4 transparent-Tor, IPv6 dropped)"
    printf '%b[+] Firewall: all traffic forced through Tor, IPv6 dropped%b\n' "$GREEN" "$NC"
}

restore_iptables() {
    # Reset to permissive defaults first so we can't lock ourselves out mid-restore
    iptables  -P INPUT   ACCEPT 2>/dev/null || true
    iptables  -P OUTPUT  ACCEPT 2>/dev/null || true
    iptables  -P FORWARD ACCEPT 2>/dev/null || true
    ip6tables -P INPUT   ACCEPT 2>/dev/null || true
    ip6tables -P OUTPUT  ACCEPT 2>/dev/null || true
    ip6tables -P FORWARD ACCEPT 2>/dev/null || true
    iptables  -F 2>/dev/null || true
    iptables  -t nat    -F 2>/dev/null || true
    iptables  -t mangle -F 2>/dev/null || true
    ip6tables -F 2>/dev/null || true

    if [ -s "$BACKUP_IPTABLES" ]; then
        if iptables-restore < "$BACKUP_IPTABLES" 2>/dev/null; then
            log "iptables restored from backup"
        else
            log "WARN: iptables-restore failed, left permissive defaults"
        fi
        rm -f "$BACKUP_IPTABLES"
    fi
    if [ -s "$BACKUP_IP6TABLES" ]; then
        ip6tables-restore < "$BACKUP_IP6TABLES" 2>/dev/null || true
        rm -f "$BACKUP_IP6TABLES"
    fi
    printf '%b[+] Firewall restored%b\n' "$GREEN" "$NC"
}

# ============================================================
#  ROLLBACK TRAP — runs if start_ghost aborts mid-way
# ============================================================
rollback() {
    local rc=$?
    trap - ERR INT TERM EXIT
    [ "$ROLLBACK_ARMED" -ne 1 ] && exit "$rc"
    printf '\n%b[!] Aborting — rolling back partial state%b\n' "$RED" "$NC"
    log "ROLLBACK triggered (rc=$rc)"
    # Best-effort teardown; don't error again
    restore_iptables      || true
    systemctl stop "${TOR_SERVICE:-tor@default}" >/dev/null 2>&1 || true
    restore_torrc         || true
    restore_dns           || true
    # IPv6 back on
    sysctl -w net.ipv6.conf.all.disable_ipv6=0     >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.lo.disable_ipv6=0      >/dev/null 2>&1 || true
    rm -f "$GHOST_MARKER"
    printf '%b[+] Rolled back to pre-ghost state%b\n' "$YELLOW" "$NC"
    exit "$rc"
}

# ============================================================
#  START
# ============================================================
start_ghost() {
    if [ -f "$GHOST_MARKER" ]; then
        printf '%b[~] Ghost mode already active — use stop or new%b\n' "$YELLOW" "$NC"
        exit 0
    fi

    printf '%b[*] Activating GHOST MODE v4…%b\n\n' "$CYAN" "$NC"
    log "=== GHOST START ==="

    mkdir -p "$GHOST_DIR"; chmod 700 "$GHOST_DIR"

    # Arm rollback. `set -eE` makes ERR trap fire on any failed command
    # inside this function and any function it calls.
    ROLLBACK_ARMED=1
    trap rollback ERR INT TERM
    set -eE

    pick_tor_service
    detect_interface || exit 1
    printf '%b[i] Interface: %s   Tor unit: %s%b\n' "$BLUE" "$IFACE" "$TOR_SERVICE" "$NC"
    warn_if_ssh_over_iface

    # --- Backups (once) ---
    [ -f "$BACKUP_MAC" ]      || ip link show "$IFACE" | awk '/ether/ {print $2}' > "$BACKUP_MAC"
    [ -f "$BACKUP_HOSTNAME" ] || hostname > "$BACKUP_HOSTNAME"
    [ -f "$BACKUP_DNS" ]      || cp /etc/resolv.conf "$BACKUP_DNS"
    [ -f "$BACKUP_HOSTS" ]    || cp /etc/hosts       "$BACKUP_HOSTS"
    printf '%b[+] Originals backed up to %s%b\n' "$GREEN" "$GHOST_DIR" "$NC"

    # --- MAC spoof ---
    printf '%b[*] Spoofing MAC…%b\n' "$YELLOW" "$NC"
    ip link set "$IFACE" down 2>/dev/null || true
    macchanger -r "$IFACE" >/dev/null 2>&1 || {
        printf '%b[!] macchanger failed%b\n' "$RED" "$NC"; false
    }
    ip link set "$IFACE" up 2>/dev/null || true
    sleep 2
    local new_mac
    new_mac="$(ip link show "$IFACE" | awk '/ether/ {print $2}')"
    printf '%b[+] MAC: %s%b\n' "$GREEN" "$new_mac" "$NC"

    # --- Wait for DHCP after MAC change (new MAC = new lease) ---
    wait_for_network || false

    # --- Hostname ---
    printf '%b[*] Randomizing hostname…%b\n' "$YELLOW" "$NC"
    local new_host; new_host="$(set_random_hostname)"
    printf '%b[+] Hostname: %s%b\n' "$GREEN" "$new_host" "$NC"

    # --- DNS ---
    printf '%b[*] Setting private DNS…%b\n' "$YELLOW" "$NC"
    set_private_dns
    printf '%b[+] DNS: Quad9 (intercepted by firewall)%b\n' "$GREEN" "$NC"

    # --- IPv6 off at kernel level (firewall also drops) ---
    sysctl -w net.ipv6.conf.all.disable_ipv6=1     >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.lo.disable_ipv6=1      >/dev/null 2>&1 || true
    printf '%b[+] IPv6 disabled%b\n' "$GREEN" "$NC"

    # --- Kernel hardening (best-effort; some knobs may not exist) ---
    sysctl -w net.ipv4.conf.all.accept_redirects=0     >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.default.accept_redirects=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.send_redirects=0       >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.accept_source_route=0  >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.rp_filter=1            >/dev/null 2>&1 || true
    sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1   >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_timestamps=0                >/dev/null 2>&1 || true
    printf '%b[+] Kernel hardened%b\n' "$GREEN" "$NC"

    # --- torrc ---
    printf '%b[*] Configuring Tor transparent proxy…%b\n' "$YELLOW" "$NC"
    configure_torrc || false
    verify_torrc    || false
    printf '%b[+] torrc configured + syntax verified%b\n' "$GREEN" "$NC"

    # --- Start Tor (restart if already running — picks up new config) ---
    systemctl restart "$TOR_SERVICE" 2>/dev/null || systemctl start "$TOR_SERVICE" 2>/dev/null
    sleep 2
    systemctl is-active "$TOR_SERVICE" >/dev/null 2>&1 || {
        printf '%b[!] Tor failed to start — journalctl -u %s%b\n' "$RED" "$TOR_SERVICE" "$NC"
        false
    }

    wait_for_tor_bootstrap || false

    # --- Firewall ---
    printf '%b[*] Arming firewall (kill-switch)…%b\n' "$YELLOW" "$NC"
    setup_iptables || false

    # --- Post-arm verification (fail-closed: rollback if direct curl NOT on Tor) ---
    printf '%b[*] Verifying kill-switch…%b\n' "$YELLOW" "$NC"
    sleep 2
    if verify_kill_switch; then
        printf '%b[+] Kill-switch verified — direct traffic is on Tor%b\n' "$GREEN" "$NC"
    else
        printf '%b[!] Verification failed — kill-switch did not catch direct traffic%b\n' "$RED" "$NC"
        false
    fi

    touch "$GHOST_MARKER"
    set +eE
    trap - ERR INT TERM
    ROLLBACK_ARMED=0
    log "Ghost mode activated"

    printf '\n%b════════════════════════════════════════════%b\n' "$GREEN" "$NC"
    printf '%b%b       GHOST MODE: ACTIVE%b\n' "$GREEN" "$BOLD" "$NC"
    printf '%b════════════════════════════════════════════%b\n\n' "$GREEN" "$NC"
    show_status
    printf '\n%b[*] ALL traffic routes through Tor — no proxychains needed%b\n' "$CYAN" "$NC"
    printf '%b[*] Commands:%b test | new | stop | panic | status\n' "$CYAN" "$NC"
}

# ============================================================
#  STOP
# ============================================================
stop_ghost() {
    printf '%b[*] Deactivating GHOST MODE…%b\n\n' "$CYAN" "$NC"
    log "=== GHOST STOP ==="

    pick_tor_service
    detect_interface || true

    # Restore firewall FIRST so network works during rest of teardown
    restore_iptables

    # Stop Tor
    systemctl stop "$TOR_SERVICE" >/dev/null 2>&1 || true
    printf '%b[+] Tor stopped%b\n' "$GREEN" "$NC"

    # Restore torrc
    restore_torrc
    printf '%b[+] torrc restored%b\n' "$GREEN" "$NC"

    # Restore MAC
    if [ -f "$BACKUP_MAC" ] && [ -n "$IFACE" ]; then
        local orig_mac; orig_mac="$(cat "$BACKUP_MAC")"
        ip link set "$IFACE" down 2>/dev/null || true
        macchanger -m "$orig_mac" "$IFACE" >/dev/null 2>&1 || \
            macchanger -p "$IFACE" >/dev/null 2>&1 || true
        ip link set "$IFACE" up 2>/dev/null || true
        sleep 2
        rm -f "$BACKUP_MAC"
        printf '%b[+] MAC restored: %s%b\n' "$GREEN" "$orig_mac" "$NC"
    fi

    # Restore hostname + /etc/hosts
    if [ -f "$BACKUP_HOSTNAME" ]; then
        local orig_host; orig_host="$(cat "$BACKUP_HOSTNAME")"
        echo "$orig_host" > /etc/hostname
        hostnamectl set-hostname "$orig_host" 2>/dev/null || hostname "$orig_host"
        if [ -f "$BACKUP_HOSTS" ]; then
            cp "$BACKUP_HOSTS" /etc/hosts
            rm -f "$BACKUP_HOSTS"
        fi
        rm -f "$BACKUP_HOSTNAME"
        printf '%b[+] Hostname restored: %s%b\n' "$GREEN" "$orig_host" "$NC"
    fi

    # Restore DNS
    restore_dns
    rm -f "$BACKUP_DNS"
    printf '%b[+] DNS restored%b\n' "$GREEN" "$NC"

    # Re-enable IPv6 + kernel defaults
    sysctl -w net.ipv6.conf.all.disable_ipv6=0     >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.lo.disable_ipv6=0      >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.accept_redirects=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.send_redirects=1   >/dev/null 2>&1 || true
    sysctl -w net.ipv4.tcp_timestamps=1            >/dev/null 2>&1 || true

    rm -f "$GHOST_MARKER"
    log "Ghost mode deactivated"

    printf '\n%b════════════════════════════════════════════%b\n' "$RED" "$NC"
    printf '%b%b       GHOST MODE: INACTIVE%b\n' "$RED" "$BOLD" "$NC"
    printf '%b════════════════════════════════════════════%b\n' "$RED" "$NC"
    printf '%b[!] You are now visible.%b\n' "$YELLOW" "$NC"
}

# ============================================================
#  PANIC — instant kill switch (drop everything)
# ============================================================
panic_mode() {
    log "=== PANIC ==="
    printf '%b[!] PANIC: dropping all traffic immediately%b\n' "$RED" "$NC"
    # Save current (if not already saved) so stop still works
    [ -f "$BACKUP_IPTABLES" ]  || iptables-save  > "$BACKUP_IPTABLES"  2>/dev/null || true
    [ -f "$BACKUP_IP6TABLES" ] || ip6tables-save > "$BACKUP_IP6TABLES" 2>/dev/null || true
    for t in iptables ip6tables; do
        $t -F 2>/dev/null || true
        $t -X 2>/dev/null || true
        $t -t nat -F 2>/dev/null || true
        $t -P INPUT   DROP 2>/dev/null || true
        $t -P FORWARD DROP 2>/dev/null || true
        $t -P OUTPUT  DROP 2>/dev/null || true
        $t -A INPUT  -i lo -j ACCEPT 2>/dev/null || true
        $t -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true
    done
    pick_tor_service
    systemctl stop "$TOR_SERVICE" >/dev/null 2>&1 || true
    printf '%b[+] All network traffic blocked. Run `sudo ./ghost.sh stop` to recover.%b\n' "$GREEN" "$NC"
}

# ============================================================
#  NEW IDENTITY (ControlPort + cookie auth)
# ============================================================
tor_newnym() {
    pick_nc
    [ -z "$NC_BIN" ] && { log "no nc available"; return 1; }

    local cookie_path=""
    for p in "${TOR_COOKIE_PATHS[@]}"; do
        [ -r "$p" ] && { cookie_path="$p"; break; }
    done
    if [ -z "$cookie_path" ]; then
        log "Tor auth cookie not readable — falling back to SIGHUP"
        return 1
    fi

    local cookie_hex
    cookie_hex="$(xxd -c 256 -p "$cookie_path" 2>/dev/null | tr -d '\n')"
    [ -z "$cookie_hex" ] && { log "cookie empty"; return 1; }

    local reply
    reply="$(printf 'AUTHENTICATE %s\r\nSIGNAL NEWNYM\r\nQUIT\r\n' "$cookie_hex" \
        | timeout 5 "$NC_BIN" 127.0.0.1 "$TOR_CONTROL_PORT" 2>/dev/null || true)"
    echo "$reply" | grep -q "250 OK" && return 0 || return 1
}

new_identity() {
    if [ ! -f "$GHOST_MARKER" ]; then
        printf '%b[!] Ghost mode not active%b\n' "$RED" "$NC"
        exit 1
    fi
    printf '%b[*] Rotating identity…%b\n\n' "$CYAN" "$NC"
    log "=== NEW IDENTITY ==="

    detect_interface || exit 1

    ip link set "$IFACE" down 2>/dev/null || true
    macchanger -r "$IFACE" >/dev/null 2>&1 || true
    ip link set "$IFACE" up 2>/dev/null || true
    sleep 2
    local new_mac; new_mac="$(ip link show "$IFACE" | awk '/ether/ {print $2}')"
    printf '%b[+] New MAC: %s%b\n' "$GREEN" "$new_mac" "$NC"

    # Wait for DHCP on the new MAC before touching Tor
    wait_for_network || printf '%b[~] Network not up — NEWNYM may fail%b\n' "$YELLOW" "$NC"

    local new_host; new_host="$(set_random_hostname)"
    printf '%b[+] New hostname: %s%b\n' "$GREEN" "$new_host" "$NC"

    pick_tor_service
    if tor_newnym; then
        printf '%b[+] NEWNYM accepted via ControlPort%b\n' "$GREEN" "$NC"
    else
        printf '%b[~] ControlPort auth failed — restarting tor%b\n' "$YELLOW" "$NC"
        systemctl restart "$TOR_SERVICE" >/dev/null 2>&1 || true
        wait_for_tor_bootstrap || true
    fi

    # Flush conntrack so new circuit isn't leaked via stale flows
    command -v conntrack >/dev/null 2>&1 && conntrack -F >/dev/null 2>&1 || true

    sleep 4
    echo
    show_status
}

# ============================================================
#  LEAK TEST
# ============================================================
run_leak_test() {
    printf '%b[*] Running leak tests…%b\n\n' "$CYAN" "$NC"
    local fail=0

    printf '%b[1/7] Tor routing (SOCKS)…           %b' "$YELLOW" "$NC"
    if timeout 15 curl -s --socks5-hostname "127.0.0.1:${TOR_SOCKS_PORT}" \
         https://check.torproject.org 2>/dev/null | grep -q "Congratulations"; then
        printf '%s\n' "$G_OK"
    else printf '%s\n' "$G_BAD"; fail=$((fail+1)); fi

    printf '%b[2/7] System-wide Tor (direct)…      %b' "$YELLOW" "$NC"
    if timeout 15 curl -s https://check.torproject.org 2>/dev/null | grep -q "Congratulations"; then
        printf '%s (all traffic on Tor)\n' "$G_OK"
    else printf '%s (direct traffic bypasses Tor)\n' "$G_BAD"; fail=$((fail+1)); fi

    printf '%b[3/7] iptables REDIRECT rules…       %b' "$YELLOW" "$NC"
    local n; n="$(iptables -t nat -L OUTPUT 2>/dev/null | grep -c REDIRECT || true)"
    if [ "$n" -ge 2 ]; then printf '%s (%s rules)\n' "$G_OK" "$n"
    else printf '%s\n' "$G_BAD"; fail=$((fail+1)); fi

    printf '%b[4/7] IPv6 firewall DROP…            %b' "$YELLOW" "$NC"
    if ip6tables -S 2>/dev/null | grep -qE '^-P OUTPUT DROP'; then
        printf '%s\n' "$G_OK"
    else printf '%s\n' "$G_BAD"; fail=$((fail+1)); fi

    printf '%b[5/7] DNS points at Quad9 / resolved…%b' "$YELLOW" "$NC"
    local dns; dns="$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | head -n1 | awk '{print $2}')"
    if [ "$dns" = "$DNS_PRIMARY" ] || [ "$dns" = "127.0.0.53" ]; then
        printf '%s (%s)\n' "$G_OK" "$dns"
    else printf '%s (%s)\n' "$G_BAD" "${dns:-none}"; fail=$((fail+1)); fi

    printf '%b[6/7] IPv6 stack disabled…           %b' "$YELLOW" "$NC"
    if [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = "1" ]; then
        printf '%s\n' "$G_OK"
    else printf '%s\n' "$G_BAD"; fail=$((fail+1)); fi

    printf '%b[7/7] MAC spoofed…                    %b' "$YELLOW" "$NC"
    detect_interface >/dev/null || true
    local cur; cur="$(ip link show "$IFACE" 2>/dev/null | awk '/ether/ {print $2}')"
    if [ -f "$BACKUP_MAC" ]; then
        local orig; orig="$(cat "$BACKUP_MAC")"
        if [ "$cur" != "$orig" ]; then printf '%s (%s)\n' "$G_OK" "$cur"
        else printf '%s (real MAC exposed)\n' "$G_BAD"; fail=$((fail+1)); fi
    else
        printf '%b-%b (no baseline)\n' "$YELLOW" "$NC"
    fi

    echo
    if [ "$fail" -eq 0 ]; then
        printf '%b%b✓ All tests passed — ghost mode verified%b\n' "$GREEN" "$BOLD" "$NC"
    else
        printf '%b%b✗ %d test(s) failed — anonymity compromised%b\n' "$RED" "$BOLD" "$fail" "$NC"
    fi
    log "Leak test: $fail failures"
}

# ============================================================
#  STATUS
# ============================================================
show_status() {
    detect_interface >/dev/null || true

    printf '%b╔══════════════════════════════════════════════════╗%b\n' "$CYAN" "$NC"
    if [ -f "$GHOST_MARKER" ]; then
        printf '%b║%b  Status   : %b%b%-36s%b%b ║%b\n' "$CYAN" "$NC" "$GREEN" "$BOLD" "GHOST MODE ACTIVE" "$NC" "$CYAN" "$NC"
    else
        printf '%b║%b  Status   : %b%b%-36s%b%b ║%b\n' "$CYAN" "$NC" "$RED" "$BOLD" "EXPOSED" "$NC" "$CYAN" "$NC"
    fi
    printf '%b║%b  Interface: %-36s %b║%b\n' "$CYAN" "$NC" "${IFACE:-?}" "$CYAN" "$NC"

    local cur; cur="$(ip link show "$IFACE" 2>/dev/null | awk '/ether/ {print $2}')"
    if [ -f "$BACKUP_MAC" ]; then
        local orig; orig="$(cat "$BACKUP_MAC")"
        if [ "$cur" != "$orig" ]; then
            printf '%b║%b  MAC      : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$GREEN" "$cur (spoofed)" "$NC" "$CYAN" "$NC"
        else
            printf '%b║%b  MAC      : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$RED" "$cur (REAL)" "$NC" "$CYAN" "$NC"
        fi
    else
        printf '%b║%b  MAC      : %-36s %b║%b\n' "$CYAN" "$NC" "${cur:-?}" "$CYAN" "$NC"
    fi

    printf '%b║%b  Hostname : %-36s %b║%b\n' "$CYAN" "$NC" "$(hostname)" "$CYAN" "$NC"

    pick_tor_service
    if systemctl is-active "$TOR_SERVICE" >/dev/null 2>&1; then
        printf '%b║%b  Tor      : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$GREEN" "RUNNING (SOCKS $TOR_SOCKS_PORT)" "$NC" "$CYAN" "$NC"
    else
        printf '%b║%b  Tor      : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$RED" "STOPPED" "$NC" "$CYAN" "$NC"
    fi

    local n; n="$(iptables -t nat -L OUTPUT 2>/dev/null | grep -c REDIRECT || true)"
    if [ "$n" -ge 2 ]; then
        printf '%b║%b  Firewall : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$GREEN" "ARMED (traffic → Tor)" "$NC" "$CYAN" "$NC"
    else
        printf '%b║%b  Firewall : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$RED" "DISARMED" "$NC" "$CYAN" "$NC"
    fi

    local v6; v6="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 0)"
    if [ "$v6" = "1" ]; then
        printf '%b║%b  IPv6     : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$GREEN" "DISABLED" "$NC" "$CYAN" "$NC"
    else
        printf '%b║%b  IPv6     : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$RED" "ENABLED (leak risk)" "$NC" "$CYAN" "$NC"
    fi

    local dns; dns="$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | head -n1 | awk '{print $2}')"
    printf '%b║%b  DNS      : %-36s %b║%b\n' "$CYAN" "$NC" "${dns:-none}" "$CYAN" "$NC"

    if [ -f "$GHOST_MARKER" ] && systemctl is-active "$TOR_SERVICE" >/dev/null 2>&1; then
        local ip
        ip="$(timeout 8 curl -s --socks5-hostname "127.0.0.1:${TOR_SOCKS_PORT}" https://api.ipify.org 2>/dev/null || true)"
        if [ -n "$ip" ]; then
            printf '%b║%b  Tor Exit : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$GREEN" "$ip" "$NC" "$CYAN" "$NC"
        else
            printf '%b║%b  Tor Exit : %b%-36s%b %b║%b\n' "$CYAN" "$NC" "$YELLOW" "timeout" "$NC" "$CYAN" "$NC"
        fi
    fi
    printf '%b╚══════════════════════════════════════════════════╝%b\n' "$CYAN" "$NC"
}

# ============================================================
#  INSTALL — apt-only (no blind github clones)
#
#  Supply-chain note:
#  Curl-piping scripts from random github repos is exactly the
#  class of thing that destroys opsec. This installer pulls
#  only from Debian/Kali APT repos, which are signed and
#  auditable. If you want more tooling (nipe, kalitorify),
#  review the upstream source yourself and vendor it manually
#  — do NOT automate unauthenticated fetches from here.
# ============================================================
install_tools() {
    printf '%b[*] Installing deps via apt (signed repos only)…%b\n' "$CYAN" "$NC"
    local pkgs=(
        tor                 # core
        macchanger          # MAC spoofing
        proxychains4        # fallback SOCKS wrapper
        torsocks            # per-command Tor wrapper
        nyx                 # Tor monitor (curses UI)
        obfs4proxy          # bridges / pluggable transports
        curl
        netcat-openbsd
        iptables
        conntrack           # flush stale flows
        dnsutils            # dig for DNS leak debug
        iproute2
        xxd                 # cookie decode for ControlPort
    )
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || { printf '%b[!] apt-get update failed%b\n' "$RED" "$NC"; exit 1; }
    apt-get install -y --no-install-recommends "${pkgs[@]}" \
        || { printf '%b[!] apt-get install failed%b\n' "$RED" "$NC"; exit 1; }
    printf '%b[+] Dependencies installed%b\n' "$GREEN" "$NC"
    printf '%b[i] For extra tooling review the source yourself; do not pipe curl|bash%b\n' "$DIM" "$NC"
}

# ============================================================
#  MAIN
# ============================================================
banner
check_root "${1:-}"
acquire_lock

case "${1:-}" in
    install) install_tools ;;
    start)   check_deps; start_ghost ;;
    stop)    stop_ghost ;;
    status)  show_status ;;
    new)     check_deps; new_identity ;;
    test)    run_leak_test ;;
    panic)   panic_mode ;;
    *)
        printf '%bUsage:%b sudo ./ghost.sh <command>\n\n' "$BOLD" "$NC"
        printf '  %bstart%b    activate ghost mode (fail-closed)\n' "$GREEN"  "$NC"
        printf '  %bstop%b     deactivate, restore everything\n'    "$RED"    "$NC"
        printf '  %bstatus%b   show anonymity status\n'              "$CYAN"   "$NC"
        printf '  %bnew%b      rotate MAC, hostname, Tor circuit\n'  "$YELLOW" "$NC"
        printf '  %btest%b     run leak tests\n'                     "$PURPLE" "$NC"
        printf '  %bpanic%b    emergency kill-switch (drop all)\n'   "$RED"    "$NC"
        printf '  %binstall%b  install deps (apt, signed)\n'         "$BLUE"   "$NC"
        echo
        ;;
esac
