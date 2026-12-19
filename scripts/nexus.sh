#!/usr/bin/env bash
# ==============================================================================
#  ⚡ NEXUS TUNNEL v5.2.2 — Modern Anti-DPI Reverse Tunnel Manager
#  Mux-Free REALITY-Direct (AnyTLS) | Native XHTTP-H2 | AES-GCM QUIC-v2 | SNI Engine
# ==============================================================================
set -euo pipefail

VERSION="v5.2.2"
INSTALL_DIR="/opt/nexus-tunnel"
BIN_DIR="/usr/local/bin"
CONFIG_ROOT="/etc/nexus-tunnel"
INSTANCES_ROOT="${CONFIG_ROOT}/instances"
ACTIVE_INST_FILE="${CONFIG_ROOT}/active_instance"
SYSCTL_BACKUP_FILE="${CONFIG_ROOT}/sysctl.backup"
QDISC_BACKUP_FILE="${CONFIG_ROOT}/qdisc.backup"
SYSCTL_FILE="/etc/sysctl.d/99-nexus-tunnel.conf"
VAR_ROOT="/var/lib/nexus-tunnel"
CACHE_ROOT="${VAR_ROOT}/cache"
GITHUB_REPO="${NEXUS_REPO:-https://github.com/behzadtaghdisi/Nexus.git}"

ACTIVE_INSTANCE="default"
INSTANCE_DIR=""
CONFIG_FILE=""
FORWARDS_DB=""
FW_PORTS_DB=""
CERT_DIR=""
CACHE_DIR=""
NFT_TABLE=""
DASHBOARD_URL="http://127.0.0.1:9090"

SYSCTL_KEYS=(
    "net.core.default_qdisc"
    "net.ipv4.tcp_congestion_control"
    "net.core.rmem_default"
    "net.core.wmem_default"
    "net.core.rmem_max"
    "net.core.wmem_max"
    "net.core.optmem_max"
    "net.ipv4.tcp_rmem"
    "net.ipv4.tcp_wmem"
    "net.ipv4.udp_rmem_min"
    "net.ipv4.udp_wmem_min"
    "net.ipv4.tcp_window_scaling"
    "net.ipv4.tcp_sack"
    "net.ipv4.tcp_ecn"
    "net.ipv4.tcp_mtu_probing"
    "net.ipv4.tcp_base_mss"
    "net.ipv4.tcp_fastopen"
    "net.ipv4.tcp_slow_start_after_idle"
    "net.core.somaxconn"
    "net.core.netdev_max_backlog"
    "net.ipv4.tcp_max_syn_backlog"
    "net.ipv4.tcp_tw_reuse"
    "net.ipv4.ip_local_port_range"
    "net.ipv4.tcp_fin_timeout"
    "net.ipv4.tcp_keepalive_time"
    "net.ipv4.tcp_keepalive_intvl"
    "net.ipv4.tcp_keepalive_probes"
)

C_RESET='\033[0m'
C_BOLD='\033[1m'
C_DIM='\033[2m'
C_CYAN='\033[38;5;45m'
C_BLUE='\033[38;5;39m'
C_GREEN='\033[38;5;46m'
C_YELLOW='\033[38;5;220m'
C_RED='\033[38;5;196m'
C_WHITE='\033[38;5;255m'

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${C_RED}✖ Run as root (sudo).${C_RESET}"
        exit 1
    fi
}

pause() {
    echo ""
    read -rp "$(echo -e "${C_DIM}Press [Enter] to continue...${C_RESET}")"
}

sanitize_name() {
    echo "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9_-]+/-/g; s/^-+//; s/-+$//'
}

list_instances() {
    mkdir -p "$INSTANCES_ROOT"
    local d
    for d in "$INSTANCES_ROOT"/*/; do
        [[ -f "${d}config.yaml" ]] && basename "$d"
    done | sort
}

count_instances() {
    local c
    c="$(list_instances | wc -l | tr -d '[:space:]')"
    echo "${c:-0}"
}

get_instance_role() {
    local cfg="${INSTANCES_ROOT}/${1:-$ACTIVE_INSTANCE}/config.yaml"
    [[ -f "$cfg" ]] && grep -E '^role:' "$cfg" | head -n1 | awk -F'"' '{print $2}' || true
}

get_instance_endpoint() {
    local inst="${1:-$ACTIVE_INSTANCE}"
    local cfg="${INSTANCES_ROOT}/${inst}/config.yaml"
    local role
    role="$(get_instance_role "$inst")"
    [[ ! -f "$cfg" ]] && { echo "-"; return; }
    if [[ "$role" == "edge" ]]; then
        local tls quic
        tls="$(awk '/^edge:/{f=1;next} /^[^ ]/{f=0} f && /tls_listen:/{gsub(/"/,"",$2); print $2; exit}' "$cfg" 2>/dev/null || true)"
        quic="$(awk '/^edge:/{f=1;next} /^[^ ]/{f=0} f && /quic_listen:/{gsub(/"/,"",$2); print $2; exit}' "$cfg" 2>/dev/null || true)"
        if [[ -n "$quic" ]]; then
            echo "TLS:${tls##*:} QUIC:${quic##*:}"
        else
            echo "TLS:${tls##*:}"
        fi
    elif [[ "$role" == "core" ]]; then
        local rem
        rem="$(awk '/^core:/{f=1;next} /^[^ ]/{f=0} f && /edge_tls_addr:/{gsub(/"/,"",$2); print $2; exit}' "$cfg" 2>/dev/null || true)"
        echo "-> ${rem:-?}"
    else
        echo "-"
    fi
}

get_active_service() {
    local inst="${1:-$ACTIVE_INSTANCE}"
    local role
    role="$(get_instance_role "$inst")"
    if [[ "$role" == "edge" || "$role" == "core" ]]; then
        echo "nexus-${role}@${inst}"
    else
        echo "none"
    fi
}

count_running_instances() {
    local n=0 name svc
    while read -r name; do
        [[ -z "$name" ]] && continue
        svc="$(get_active_service "$name")"
        if [[ "$svc" != "none" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
            ((n++)) || true
        fi
    done <<< "$(list_instances)"
    echo "$n"
}

set_instance_vars() {
    local inst="${1:-default}"
    ACTIVE_INSTANCE="$inst"
    INSTANCE_DIR="${INSTANCES_ROOT}/${ACTIVE_INSTANCE}"
    CONFIG_FILE="${INSTANCE_DIR}/config.yaml"
    FORWARDS_DB="${INSTANCE_DIR}/forwards.tsv"
    FW_PORTS_DB="${INSTANCE_DIR}/firewall_ports.tsv"
    CERT_DIR="${INSTANCE_DIR}/certs"
    CACHE_DIR="${CACHE_ROOT}/${ACTIVE_INSTANCE}"
    NFT_TABLE="nexus_$(echo "$ACTIVE_INSTANCE" | tr '-' '_')"

    local dash="127.0.0.1:9090"
    if [[ -f "$CONFIG_FILE" ]]; then
        local parsed
        parsed="$(awk '/^dashboard:/{f=1;next} /^[^ ]/{f=0} f && /listen:/{gsub(/"/,"",$2); print $2; exit}' "$CONFIG_FILE" 2>/dev/null || true)"
        [[ -n "$parsed" ]] && dash="$parsed"
    fi
    DASHBOARD_URL="http://${dash}"
}

load_instance_vars() {
    mkdir -p "$INSTANCES_ROOT" "$CACHE_ROOT"
    local cur
    cur="$(tr -d '[:space:]' < "$ACTIVE_INST_FILE" 2>/dev/null || true)"
    if [[ -z "$cur" || ! -f "${INSTANCES_ROOT}/${cur}/config.yaml" ]]; then
        local first_inst
        first_inst="$(list_instances | head -n1 || true)"
        cur="${first_inst:-default}"
        echo "$cur" > "$ACTIVE_INST_FILE"
    fi
    set_instance_vars "$cur"
}

get_dashboard_token() {
    [[ -f "$CONFIG_FILE" ]] && grep -E '^\s*auth_token:' "$CONFIG_FILE" | head -n1 | awk -F'"' '{print $2}' || true
}

api_call() {
    local method="$1" path="$2" token
    token="$(get_dashboard_token)"
    if [[ -n "$token" ]]; then
        curl -sS --max-time 4 -X "$method" -H "Authorization: Bearer ${token}" "${DASHBOARD_URL}${path}" 2>/dev/null || return 1
    else
        curl -sS --max-time 4 -X "$method" "${DASHBOARD_URL}${path}" 2>/dev/null || return 1
    fi
}

count_forwards() {
    local db="${1:-$FORWARDS_DB}"
    [[ -f "$db" ]] && grep -cvE '^\s*$' "$db" 2>/dev/null || echo 0
}

# ==============================================================================
# AUTO-FIREWALL (UFW / firewalld)
# ==============================================================================
fw_detect() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        echo "ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        echo "firewalld"
    else
        echo "none"
    fi
}

fw_norm_ufw() { echo "$1" | tr '-' ':'; }
fw_norm_fwd() { echo "$1" | tr ':' '-'; }

fw_record() {
    local inst="$1" proto="$2" pspec="$3" tag="$4"
    local db="${INSTANCES_ROOT}/${inst}/firewall_ports.tsv"
    mkdir -p "${INSTANCES_ROOT}/${inst}"
    touch "$db"
    local norm
    norm="$(echo "$pspec" | tr ':' '-')"
    grep -qF "$(printf '%s\t%s\t' "$proto" "$norm")" "$db" 2>/dev/null || printf "%s\t%s\t%s\n" "$proto" "$norm" "$tag" >> "$db"
}

fw_unrecord() {
    local inst="$1" proto="$2" pspec="$3"
    local db="${INSTANCES_ROOT}/${inst}/firewall_ports.tsv"
    [[ ! -f "$db" ]] && return 0
    local norm tmp
    norm="$(echo "$pspec" | tr ':' '-')"
    tmp="$(mktemp)"
    awk -F'\t' -v p="$proto" -v s="$norm" '!($1 == p && $2 == s)' "$db" > "$tmp"
    mv "$tmp" "$db"
}

fw_used_elsewhere() {
    local skip="$1" proto="$2" pspec="$3" norm name db
    norm="$(echo "$pspec" | tr ':' '-')"
    while read -r name; do
        [[ -z "$name" || "$name" == "$skip" ]] && continue
        db="${INSTANCES_ROOT}/${name}/firewall_ports.tsv"
        [[ -f "$db" ]] && grep -qF "$(printf '%s\t%s\t' "$proto" "$norm")" "$db" 2>/dev/null && return 0
    done <<< "$(list_instances)"
    return 1
}

fw_open_one() {
    local inst="$1" proto="$2" pspec="$3" tag="$4"
    [[ -z "$pspec" ]] && return 0
    fw_record "$inst" "$proto" "$pspec" "$tag"
    case "$(fw_detect)" in
        ufw)
            local u; u="$(fw_norm_ufw "$pspec")"
            ufw allow "${u}/${proto}" comment "$tag" >/dev/null 2>&1 && echo -e "  ${C_GREEN}✔ UFW opened ${u}/${proto} (${tag})${C_RESET}" || true
            ;;
        firewalld)
            local f; f="$(fw_norm_fwd "$pspec")"
            firewall-cmd --permanent --add-port="${f}/${proto}" >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 && echo -e "  ${C_GREEN}✔ firewalld opened ${f}/${proto} (${tag})${C_RESET}" || true
            ;;
    esac
}

fw_open_port() {
    local inst="$1" proto="$2" pspec="$3" tag="$4"
    proto="$(echo "$proto" | tr '[:upper:]' '[:lower:]')"
    if [[ "$proto" == "both" || "$proto" == "tcp+udp" || -z "$proto" ]]; then
        fw_open_one "$inst" "tcp" "$pspec" "$tag"
        fw_open_one "$inst" "udp" "$pspec" "$tag"
    else
        fw_open_one "$inst" "$proto" "$pspec" "$tag"
    fi
}

fw_close_one() {
    local inst="$1" proto="$2" pspec="$3"
    [[ -z "$pspec" ]] && return 0
    fw_unrecord "$inst" "$proto" "$pspec"
    fw_used_elsewhere "$inst" "$proto" "$pspec" && return 0
    case "$(fw_detect)" in
        ufw) ufw --force delete allow "$(fw_norm_ufw "$pspec")/${proto}" >/dev/null 2>&1 || true ;;
        firewalld)
            firewall-cmd --permanent --remove-port="$(fw_norm_fwd "$pspec")/${proto}" >/dev/null 2>&1 || true
            firewall-cmd --reload >/dev/null 2>&1 || true
            ;;
    esac
}

fw_close_port() {
    local inst="$1" proto="$2" pspec="$3"
    proto="$(echo "$proto" | tr '[:upper:]' '[:lower:]')"
    if [[ "$proto" == "both" || "$proto" == "tcp+udp" || -z "$proto" ]]; then
        fw_close_one "$inst" "tcp" "$pspec"
        fw_close_one "$inst" "udp" "$pspec"
    else
        fw_close_one "$inst" "$proto" "$pspec"
    fi
}

fw_close_instance() {
    local inst="$1" db="${INSTANCES_ROOT}/${1}/firewall_ports.tsv"
    [[ ! -f "$db" ]] && return 0
    local tmp cnt=0 p s t
    tmp="$(mktemp)"
    cp "$db" "$tmp"
    while IFS=$'\t' read -r p s t; do
        [[ -z "$p" || -z "$s" ]] && continue
        fw_close_one "$inst" "$p" "$s"
        ((cnt++)) || true
    done < "$tmp"
    rm -f "$tmp" "$db"
    (( cnt > 0 )) && [[ "$(fw_detect)" != "none" ]] && echo -e "  ${C_YELLOW}✔ Closed ${cnt} firewall rule(s) for '${inst}'.${C_RESET}"
}

# ==============================================================================
# CONFLICT-FREE PORT ALLOCATOR
# ==============================================================================
is_port_busy() {
    local proto="$1" port="$2" ignore="${3:-}"
    if command -v ss >/dev/null 2>&1; then
        local fl="-ltn"; [[ "$proto" == "udp" ]] && fl="-lun"
        ss "$fl" 2>/dev/null | awk '{print $4}' | grep -qE "(^|:)${port}$" && return 0
    fi
    local name cfg db
    while read -r name; do
        [[ -z "$name" || "$name" == "$ignore" ]] && continue
        cfg="${INSTANCES_ROOT}/${name}/config.yaml"
        if [[ -f "$cfg" ]]; then
            grep -qE "(tls_listen|quic_listen|listen):.*:${port}\"" "$cfg" 2>/dev/null && return 0
            if [[ "$proto" == "udp" ]] && awk -v p="$port" '
                /port_hopping:/ { f=1; next }
                /^  [^ ]/ { f=0 }
                f && /enabled: true/ { en=1 }
                f && /start_port:/ { s=$2 }
                f && /end_port:/ { e=$2 }
                END { exit !(en && (p+0) >= (s+0) && (p+0) <= (e+0)) }
            ' "$cfg" 2>/dev/null; then
                return 0
            fi
        fi
        db="${INSTANCES_ROOT}/${name}/forwards.tsv"
        [[ -f "$db" ]] && awk -F'\t' -v p="$port" '
            {
                split($3, a, ":");
                ps = a[length(a)];
                if (ps == p) { ok=1 }
                else if (index(ps, "-") > 0) {
                    split(ps, r, "-");
                    if ((p+0) >= (r[1]+0) && (p+0) <= (r[2]+0)) ok=1;
                }
            }
            END { exit !ok }
        ' "$db" 2>/dev/null && return 0
    done <<< "$(list_instances)"
    return 1
}

next_free_tls_port() {
    local p
    for p in 443 2053 2083 2087 2096 8444 8445 9443 10443; do
        is_port_busy tcp "$p" "${1:-}" || { echo "$p"; return; }
    done
    p=10444; while is_port_busy tcp "$p" "${1:-}"; do ((p++)); done; echo "$p"
}

next_free_quic_port() {
    local p=4443; while is_port_busy udp "$p" "${1:-}"; do ((p++)); done; echo "$p"
}

next_free_dash_port() {
    local p=9090; while is_port_busy tcp "$p" "${1:-}"; do ((p++)); done; echo "$p"
}

suggest_instance_name() {
    local prefix="$1"
    [[ ! -f "${INSTANCES_ROOT}/default/config.yaml" ]] && { echo "default"; return; }
    local n=2
    while [[ -f "${INSTANCES_ROOT}/${prefix}${n}/config.yaml" ]]; do ((n++)); done
    echo "${prefix}${n}"
}

# ==============================================================================
# [10] ANTI-BUFFERBLOAT KERNEL OPTIMIZER (BBR + LIVE CAKE/fq_codel + EXACT REVERT)
# ==============================================================================
backup_kernel_if_needed() {
    mkdir -p "$CONFIG_ROOT"
    [[ -f "$SYSCTL_BACKUP_FILE" ]] && return 0
    {
        echo "# Pre-Nexus kernel snapshot $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        local k val
        for k in "${SYSCTL_KEYS[@]}"; do
            if val="$(sysctl -n "$k" 2>/dev/null)"; then
                val="$(echo "$val" | tr '\t' ' ' | sed -E 's/ +/ /g; s/^ //; s/ $//')"
                echo "${k}=${val}"
            fi
        done
    } > "$SYSCTL_BACKUP_FILE"
    chmod 600 "$SYSCTL_BACKUP_FILE"
}

AQM_SERVICE_FILE="/etc/systemd/system/nexus-aqm.service"
AQM_SCRIPT_FILE="${CONFIG_ROOT}/apply-aqm.sh"

# apply_live_nic_aqm <bw_mbit> [persist: 0|1]
# Automatically loads sch_cake (without the invalid 'noecn' flag that caused tc-cake
# to fail!) and falls back to shaped tbf + fq_codel if the kernel lacks sch_cake.
apply_live_nic_aqm() {
    local bw_mbit="${1:-0}" persist="${2:-0}"
    command -v tc >/dev/null 2>&1 && command -v ip >/dev/null 2>&1 || return 0
    local iface prev
    iface="$(ip route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    [[ -z "$iface" ]] && return 0
    if [[ ! -f "$QDISC_BACKUP_FILE" ]]; then
        prev="$(tc qdisc show dev "$iface" 2>/dev/null | awk 'NR==1 {print $2}' || true)"
        [[ -n "$prev" ]] && echo "${iface}=${prev}" > "$QDISC_BACKUP_FILE"
    fi

    # Load kernel scheduler modules automatically so user never has to run modprobe manually
    modprobe sch_cake >/dev/null 2>&1 || true

    local shaped=0
    local bw_args=()
    if [[ "$bw_mbit" =~ ^[0-9]+$ ]] && (( bw_mbit >= 10 )); then
        shaped=1
        bw_args=(bandwidth "${bw_mbit}mbit")
    fi

    local applied_mode=""
    # Note: tc-cake does NOT take a 'noecn' keyword (only fq_codel does); when
    # net.ipv4.tcp_ecn=0 is set, TCP packets are Not-ECT so CAKE drops cleanly without ECN.
    if tc qdisc replace dev "$iface" root cake "${bw_args[@]}" besteffort triple-isolate nat wash >/dev/null 2>&1; then
        applied_mode="cake"
        if (( shaped == 1 )); then
            echo -e "  ${C_GREEN}✔ Live NIC (${iface}) -> sch_cake (bandwidth ${bw_mbit}mbit, triple-isolate AQM active!).${C_RESET}"
        else
            echo -e "  ${C_GREEN}✔ Live NIC (${iface}) -> sch_cake (unshaped triple-isolate).${C_RESET}"
        fi
    elif (( shaped == 1 )); then
        # Automatic shaped fallback for kernels without sch_cake: tbf + fq_codel
        modprobe sch_tbf >/dev/null 2>&1 || true
        modprobe sch_fq_codel >/dev/null 2>&1 || true
        local burst_kb=128
        (( bw_mbit >= 200 )) && burst_kb=256
        (( bw_mbit >= 500 )) && burst_kb=512
        if tc qdisc replace dev "$iface" root handle 1: tbf rate "${bw_mbit}mbit" burst "${burst_kb}kb" latency 50ms >/dev/null 2>&1 \
           && tc qdisc replace dev "$iface" parent 1:1 handle 10: fq_codel target 5ms interval 100ms noecn >/dev/null 2>&1; then
            applied_mode="tbf"
            echo -e "  ${C_GREEN}✔ Live NIC (${iface}) -> tbf (${bw_mbit}mbit) + fq_codel (5ms AQM active!).${C_RESET}"
        elif tc qdisc replace dev "$iface" root fq_codel target 5ms interval 100ms noecn >/dev/null 2>&1; then
            applied_mode="fq_codel"
            echo -e "  ${C_YELLOW}⚠ Live NIC (${iface}) -> unshaped fq_codel (kernel lacks sch_cake & sch_tbf).${C_RESET}"
        fi
    elif tc qdisc replace dev "$iface" root fq_codel target 5ms interval 100ms noecn >/dev/null 2>&1; then
        applied_mode="fq_codel"
        echo -e "  ${C_GREEN}✔ Live NIC (${iface}) -> fq_codel (5ms AQM target + noecn).${C_RESET}"
    fi

    # Persist shaping cleanly across server reboots when requested (removed 100% on Revert/Uninstall)
    if (( persist == 1 )) && [[ -n "$applied_mode" ]]; then
        mkdir -p "$CONFIG_ROOT"
        cat > "$AQM_SCRIPT_FILE" <<EOF
#!/usr/bin/env bash
set -e
IFACE="\$(ip route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if(\$i=="dev"){print \$(i+1); exit}}')"
[ -z "\$IFACE" ] && exit 0
modprobe sch_cake 2>/dev/null || true
if [ "${shaped}" = "1" ]; then
    if tc qdisc replace dev "\$IFACE" root cake bandwidth ${bw_mbit}mbit besteffort triple-isolate nat wash 2>/dev/null; then
        exit 0
    fi
    modprobe sch_tbf 2>/dev/null || true
    modprobe sch_fq_codel 2>/dev/null || true
    BURST=128; [ "${bw_mbit}" -ge 200 ] && BURST=256; [ "${bw_mbit}" -ge 500 ] && BURST=512
    tc qdisc replace dev "\$IFACE" root handle 1: tbf rate ${bw_mbit}mbit burst \${BURST}kb latency 50ms
    tc qdisc replace dev "\$IFACE" parent 1:1 handle 10: fq_codel target 5ms interval 100ms noecn
else
    tc qdisc replace dev "\$IFACE" root cake besteffort triple-isolate nat wash 2>/dev/null \
        || tc qdisc replace dev "\$IFACE" root fq_codel target 5ms interval 100ms noecn
fi
EOF
        chmod +x "$AQM_SCRIPT_FILE"
        cat > "$AQM_SERVICE_FILE" <<EOF
[Unit]
Description=Nexus Tunnel Anti-Bufferbloat NIC AQM Shaper
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${AQM_SCRIPT_FILE}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable nexus-aqm.service >/dev/null 2>&1 || true
        echo -e "  ${C_GREEN}✔ Shaping persisted across reboots (nexus-aqm.service).${C_RESET}"
    fi
}

restore_kernel_defaults() {
    systemctl disable --now nexus-aqm.service >/dev/null 2>&1 || true
    rm -f "$AQM_SERVICE_FILE" "$AQM_SCRIPT_FILE" "$SYSCTL_FILE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [[ -f "$SYSCTL_BACKUP_FILE" ]]; then
        local line k v
        while IFS= read -r line; do
            [[ -z "$line" || "$line" =~ ^# ]] && continue
            k="${line%%=*}"; v="${line#*=}"
            [[ -n "$k" && -n "$v" ]] && sysctl -w "${k}=${v}" >/dev/null 2>&1 || true
        done < "$SYSCTL_BACKUP_FILE"
        rm -f "$SYSCTL_BACKUP_FILE"
        echo -e "  ${C_GREEN}✔ Kernel sysctl reverted to exact pre-Nexus snapshot.${C_RESET}"
    else
        sysctl -w net.core.default_qdisc=fq_codel net.ipv4.tcp_congestion_control=cubic \
            net.core.rmem_default=212992 net.core.wmem_default=212992 \
            net.core.rmem_max=212992 net.core.wmem_max=212992 \
            net.ipv4.tcp_ecn=2 net.ipv4.tcp_mtu_probing=0 net.ipv4.tcp_fastopen=1 \
            net.ipv4.tcp_slow_start_after_idle=1 >/dev/null 2>&1 || true
        echo -e "  ${C_GREEN}✔ Kernel sysctl restored to Linux defaults.${C_RESET}"
    fi
    if [[ -f "$QDISC_BACKUP_FILE" ]] && command -v tc >/dev/null 2>&1; then
        local qi qp
        IFS='=' read -r qi qp < "$QDISC_BACKUP_FILE" || true
        [[ -n "$qi" && -n "$qp" ]] && (tc qdisc replace dev "$qi" root "$qp" >/dev/null 2>&1 || tc qdisc del dev "$qi" root >/dev/null 2>&1 || true)
        rm -f "$QDISC_BACKUP_FILE"
        echo -e "  ${C_GREEN}✔ NIC qdisc on ${qi} reverted to ${qp}.${C_RESET}"
    fi
    sysctl --system >/dev/null 2>&1 || true
}

ensure_iperf3() {
    if ! command -v iperf3 >/dev/null 2>&1; then
        echo -e "${C_BLUE}▶ Installing iperf3 for bandwidth calibration...${C_RESET}"
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && apt-get install -y -qq iperf3
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q iperf3
        else
            echo -e "${C_RED}✖ Please install iperf3 manually.${C_RESET}"
            return 1
        fi
    fi
}

# calc_cake_cap_mbps <receiver_mbps_float> <retransmits_int>
# Automatically picks 90% on clean links (<500 Retr), 85% on moderate links
# (500..4999 Retr), and 80% on heavily policed links (>=5000 Retr).
calc_cake_cap_mbps() {
    local mbps="$1" retr="${2:-0}"
    awk -v m="$mbps" -v r="$retr" '
        BEGIN {
            pct = 0.90;
            if (r >= 5000) pct = 0.80;
            else if (r >= 500) pct = 0.85;
            cap = int((m * pct) + 0.5);
            if (cap < 10 && m > 0) cap = 10;
            printf "%d %d", cap, int(pct * 100);
        }
    '
}

apply_sysctl_and_cake() {
    local cake_bw="${1:-0}"
    backup_kernel_if_needed
    local ram_mb max_buf=12582912
    ram_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 2048)"
    (( ram_mb <= 1200 )) && max_buf=6291456
    cat > "$SYSCTL_FILE" <<EOF
# Managed by Nexus Tunnel ${VERSION} (ram=${ram_mb}MB; reverted on Uninstall/Revert)
net.core.default_qdisc=fq_codel
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_default=524288
net.core.wmem_default=524288
net.core.rmem_max=${max_buf}
net.core.wmem_max=${max_buf}
net.core.optmem_max=65536
net.ipv4.tcp_rmem=4096 87380 ${max_buf}
net.ipv4.tcp_wmem=4096 65536 ${max_buf}
net.ipv4.udp_rmem_min=65536
net.ipv4.udp_wmem_min=65536
net.ipv4.tcp_window_scaling=1
net.ipv4.tcp_sack=1
net.ipv4.tcp_ecn=0
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_base_mss=1024
net.ipv4.tcp_fastopen=1
net.ipv4.tcp_slow_start_after_idle=0
net.core.somaxconn=65535
net.core.netdev_max_backlog=16384
net.ipv4.tcp_max_syn_backlog=65535
net.ipv4.tcp_tw_reuse=1
net.ipv4.ip_local_port_range=10240 65535
net.ipv4.tcp_fin_timeout=15
net.ipv4.tcp_keepalive_time=600
net.ipv4.tcp_keepalive_intvl=30
net.ipv4.tcp_keepalive_probes=5
EOF
    sysctl -p "$SYSCTL_FILE" >/dev/null
    apply_live_nic_aqm "$cake_bw" 1
    echo -e "${C_GREEN}✔ Anti-bufferbloat kernel & NIC AQM active (backup saved in ${SYSCTL_BACKUP_FILE}).${C_RESET}"
}

calibrate_cake_server() {
    ensure_iperf3 || return
    local port
    read -rp "Calibration iperf3 Port [5201]: " port
    port="${port:-5201}"

    # Temporarily remove any old CAKE cap on this server so calibration measures true raw capacity
    apply_live_nic_aqm 0
    case "$(fw_detect)" in
        ufw) ufw allow "${port}/tcp" comment "nexus-cake-calib-temp" >/dev/null 2>&1 || true ;;
        firewalld) firewall-cmd --add-port="${port}/tcp" >/dev/null 2>&1 || true ;;
    esac

    echo -e "${C_YELLOW}▶ Calibration Server listening on TCP :${port}.${C_RESET}"
    echo -e "${C_DIM}  Now run option [10] -> [3] on your Iran (Edge) server. Press Ctrl+C here when finished.${C_RESET}"
    iperf3 -s -p "$port" || true

    case "$(fw_detect)" in
        ufw) ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true ;;
        firewalld) firewall-cmd --remove-port="${port}/tcp" >/dev/null 2>&1 || true ;;
    esac
    echo -e "${C_GREEN}✔ Temporary calibration port ${port}/tcp closed cleanly.${C_RESET}"
}

calibrate_cake_client() {
    ensure_iperf3 || return
    local target_ip port
    read -rp "Foreign (Core) Server IP Address: " target_ip
    [[ -z "$target_ip" ]] && { echo -e "${C_RED}✖ Target IP required.${C_RESET}"; return; }
    read -rp "Calibration iperf3 Port [5201]: " port
    port="${port:-5201}"

    # Unshape local NIC temporarily so raw line ceiling & Retr are measured accurately
    apply_live_nic_aqm 0

    echo ""
    echo -e "${C_BLUE}▶ [1/2] Measuring Foreign ──▶ Iran Download (4 streams, 15s)...${C_RESET}"
    local dl_json ul_json
    if ! dl_json="$(iperf3 -c "$target_ip" -p "$port" -P 4 -t 15 -R -J 2>/dev/null)"; then
        echo -e "${C_RED}✖ Failed to connect to iperf3 server on ${target_ip}:${port}. Start [10] -> [2] on Foreign server first!${C_RESET}"
        return
    fi
    local dl_mbps dl_retr
    dl_mbps="$(echo "$dl_json" | jq -r '((.end.sum_received.bits_per_second // 0) / 1000000) | (.*10 | round / 10)')"
    dl_retr="$(echo "$dl_json" | jq -r '.end.sum_sent.retransmits // 0')"
    echo -e "  Download (Foreign -> Iran): ${C_GREEN}${dl_mbps} Mbps${C_RESET} | Retransmits (Retr): ${C_YELLOW}${dl_retr}${C_RESET}"

    echo -e "${C_BLUE}▶ [2/2] Measuring Iran ──▶ Foreign Upload (4 streams, 15s)...${C_RESET}"
    if ! ul_json="$(iperf3 -c "$target_ip" -p "$port" -P 4 -t 15 -J 2>/dev/null)"; then
        echo -e "${C_RED}✖ Upload iperf3 test failed.${C_RESET}"
        return
    fi
    local ul_mbps ul_retr
    ul_mbps="$(echo "$ul_json" | jq -r '((.end.sum_received.bits_per_second // 0) / 1000000) | (.*10 | round / 10)')"
    ul_retr="$(echo "$ul_json" | jq -r '.end.sum_sent.retransmits // 0')"
    echo -e "  Upload   (Iran -> Foreign): ${C_GREEN}${ul_mbps} Mbps${C_RESET} | Retransmits (Retr): ${C_YELLOW}${ul_retr}${C_RESET}"

    local core_cap core_pct edge_cap edge_pct
    read -r core_cap core_pct <<< "$(calc_cake_cap_mbps "$dl_mbps" "$dl_retr")"
    read -r edge_cap edge_pct <<< "$(calc_cake_cap_mbps "$ul_mbps" "$ul_retr")"

    echo ""
    echo -e "${C_CYAN}══════════════════ AUTO-CALIBRATED CAKE RECOMMENDATIONS ══════════════════${C_RESET}"
    printf "  ${C_BOLD}%-24s %-12s %-10s %-10s %-14s${C_RESET}\n" "SERVER / DIRECTION" "RAW(Mbps)" "RETR" "FACTOR" "CAKE CAP"
    echo "  ────────────────────────────────────────────────────────────────────────"
    printf "  %-24s %-12s %-10s %-10s ${C_GREEN}${C_BOLD}%s Mbps${C_RESET}\n" "Foreign (Core) Egress" "$dl_mbps" "$dl_retr" "${core_pct}%" "$core_cap"
    printf "  %-24s %-12s %-10s %-10s ${C_GREEN}${C_BOLD}%s Mbps${C_RESET}\n" "Iran    (Edge) Egress" "$ul_mbps" "$ul_retr" "${edge_pct}%" "$edge_cap"
    echo ""
    echo -e "  ${C_YELLOW}★ Action Plan:${C_RESET}"
    echo -e "    1) On ${C_BOLD}Iran (Edge)${C_RESET}    -> enter ${C_GREEN}${C_BOLD}${edge_cap}${C_RESET} Mbps in option [10] -> [1]"
    echo -e "    2) On ${C_BOLD}Foreign (Core)${C_RESET} -> enter ${C_GREEN}${C_BOLD}${core_cap}${C_RESET} Mbps in option [10] -> [1]"
    echo ""

    read -rp "Apply ${edge_cap} Mbps to THIS Iran (Edge) server right now? (y/n) [y]: " ap_now
    ap_now="${ap_now:-y}"
    if [[ "$ap_now" =~ ^[Yy]$ ]]; then
        local cur_cap="$edge_cap"
        apply_sysctl_and_cake "$cur_cap"
        read -rp "Run 10s verification Upload test now to confirm Retr dropped? (y/n) [y]: " ver_now
        ver_now="${ver_now:-y}"
        while [[ "$ver_now" =~ ^[Yy]$ ]]; do
            echo -e "${C_BLUE}▶ Verifying Iran -> Foreign Upload with ${cur_cap} Mbps cap...${C_RESET}"
            local v_json v_mbps v_retr
            if ! v_json="$(iperf3 -c "$target_ip" -p "$port" -P 4 -t 10 -J 2>/dev/null)"; then
                echo -e "${C_RED}✖ Verification test failed.${C_RESET}"
                break
            fi
            v_mbps="$(echo "$v_json" | jq -r '((.end.sum_received.bits_per_second // 0) / 1000000) | (.*10 | round / 10)')"
            v_retr="$(echo "$v_json" | jq -r '.end.sum_sent.retransmits // 0')"
            echo -e "  ${C_GREEN}✔ Verified Upload:${C_RESET} ${v_mbps} Mbps | Retr: ${C_YELLOW}${ul_retr}${C_RESET} ──▶ ${C_GREEN}${C_BOLD}${v_retr}${C_RESET}"
            if (( v_retr > 1000 )); then
                local next_cap=$(( cur_cap * 85 / 100 ))
                (( next_cap < 15 )) && break
                read -rp "  Retr is still >1000. Auto-lower cap to ${next_cap} Mbps & re-verify? (y/n) [y]: " ver_now
                ver_now="${ver_now:-y}"
                if [[ "$ver_now" =~ ^[Yy]$ ]]; then
                    cur_cap="$next_cap"
                    apply_sysctl_and_cake "$cur_cap"
                fi
            else
                echo -e "  ${C_GREEN}★ Clean! Retransmits are low and bandwidth cap (${cur_cap} Mbps) is locked in & persisted.${C_RESET}"
                break
            fi
        done
    fi
}

optimize_kernel_menu() {
    echo -e "${C_CYAN}${C_BOLD}── Anti-Bufferbloat Kernel Optimizer (BBR + Live CAKE/fq_codel AQM) ──${C_RESET}"
    echo -e "${C_DIM}Measures real Iran <-> Foreign bandwidth & Retr to eliminate loaded download ping.${C_RESET}"
    echo "  1) Apply Anti-Bufferbloat BBR + CAKE/fq_codel (Manual Bandwidth Cap)"
    echo "  2) Auto-Calibrate CAKE: Start iperf3 Server   [Run on Foreign (Core) First]"
    echo "  3) Auto-Calibrate CAKE: Measure & Apply Cap   [Run on Iran (Edge) Second]"
    echo "  4) Revert Kernel & NIC Qdisc to Exact Pre-Nexus State"
    echo "  0) Back"
    read -rp "Select [0-4]: " kc
    case "$kc" in
        1)
            echo ""
            echo -e "${C_CYAN}CAKE Bandwidth Shaper (Crucial for Low Loaded Download Ping on VPS):${C_RESET}"
            echo -e "${C_DIM}  Enter calibrated cap in Mbps (use [2] & [3] to measure automatically), or 0 for unshaped.${C_RESET}"
            read -rp "  Link Bandwidth Cap in Mbps [0 = unshaped]: " cake_bw
            cake_bw="${cake_bw:-0}"
            apply_sysctl_and_cake "$cake_bw"
            ;;
        2) calibrate_cake_server ;;
        3) calibrate_cake_client ;;
        4) restore_kernel_defaults ;;
    esac
}

# ==============================================================================
# [8] UNDERGROUND / CLEAN SNI SCANNER & AUTO-APPLIER
# ==============================================================================
apply_snis_to_config() {
    local snis=("$@")
    [[ ! -f "$CONFIG_FILE" || ${#snis[@]} -eq 0 ]] && return 1
    local role
    role="$(get_instance_role "$ACTIVE_INSTANCE")"
    local best="${snis[0]}"

    if [[ "$role" == "edge" ]]; then
        sed -i -E "s|^(\s*fallback_addr:).*|\1 \"${best}:443\"|" "$CONFIG_FILE"
        local tmp_fb tmp_out
        tmp_fb="$(mktemp)"; tmp_out="$(mktemp)"
        {
            echo "  allowed_fallback_snis:"
            for s in "${snis[@]}"; do
                echo "    - \"${s}\""
            done
        } > "$tmp_fb"
        if grep -q "^  allowed_fallback_snis:" "$CONFIG_FILE"; then
            awk -v sf="$tmp_fb" '
                /^  allowed_fallback_snis:/ { while((getline line < sf)>0) print line; close(sf); in_fb=1; next }
                in_fb && /^    -/ { next }
                { in_fb=0; print }
            ' "$CONFIG_FILE" > "$tmp_out"
            mv "$tmp_out" "$CONFIG_FILE"
        else
            awk -v sf="$tmp_fb" '
                /fallback_addr:/ { print; while((getline line < sf)>0) print line; close(sf); next }
                { print }
            ' "$CONFIG_FILE" > "$tmp_out"
            mv "$tmp_out" "$CONFIG_FILE"
        fi
        rm -f "$tmp_fb" "$tmp_out"
        echo -e "${C_GREEN}✔ Updated Edge REALITY fallback_addr -> ${best}:443 + allowed_fallback_snis -> ${snis[*]}${C_RESET}"
    elif [[ "$role" == "core" ]]; then
        local tmp_sni tmp_out
        tmp_sni="$(mktemp)"; tmp_out="$(mktemp)"
        {
            echo "  sni_pool:"
            for s in "${snis[@]}"; do
                echo "    - \"${s}\""
            done
        } > "$tmp_sni"
        awk -v sf="$tmp_sni" '
            /^  sni_pool:/ {
                while((getline line < sf) > 0) print line
                close(sf)
                in_sni = 1
                next
            }
            in_sni && /^    -/ { next }
            { in_sni = 0; print }
        ' "$CONFIG_FILE" > "$tmp_out"
        mv "$tmp_out" "$CONFIG_FILE"
        rm -f "$tmp_sni"
        echo -e "${C_GREEN}✔ Updated Core sni_pool -> ${snis[*]}${C_RESET}"
    fi

    local svc; svc="$(get_active_service)"
    if [[ "$svc" != "none" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl restart "$svc"
        echo -e "${C_GREEN}✔ Restarted ${svc} with new clean SNI!${C_RESET}"
    fi
}

sni_scanner_menu() {
    echo -e "${C_CYAN}${C_BOLD}── Clean Underground SNI Scanner (TLS 1.3 + HTTP/2 Live Test) ──${C_RESET}"
    [[ ! -x "${BIN_DIR}/nexus-sni" ]] && { echo -e "${C_RED}✖ Run [1] Build first to compile nexus-sni.${C_RESET}"; return; }
    echo "  1) Deep-Scan 75+ Built-in Underground European/Academic SNIs (Recommended)"
    echo "  2) Scan Neighboring Datacenter Subnet CIDR (Ultra-Private, Like RealiTLScanner!)"
    echo "  3) Scan Custom SNI List from a File"
    echo "  0) Back"
    read -rp "Select [0-3]: " sc
    local extra=()
    case "$sc" in
        1) ;;
        2)
            local my_ip def_cidr
            my_ip="$(curl -s4 --max-time 3 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
            def_cidr="$(echo "$my_ip" | awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}')"
            read -rp "IPv4 Subnet CIDR to scan [${def_cidr}]: " cidr
            cidr="${cidr:-$def_cidr}"
            extra=(-subnet "$cidr")
            ;;
        3)
            read -rp "Path to text file (1 domain per line): " fpath
            [[ ! -f "$fpath" ]] && { echo -e "${C_RED}✖ File not found.${C_RESET}"; return; }
            extra=(-file "$fpath")
            ;;
        *) return ;;
    esac

    echo ""
    "${BIN_DIR}/nexus-sni" "${extra[@]}" -top 10 -timeout 3 || return
    echo ""
    if [[ -f "$CONFIG_FILE" ]]; then
        read -rp "Auto-apply the Top 3 cleanest SNIs to active instance [${ACTIVE_INSTANCE}]? (y/n) [y]: " ap
        ap="${ap:-y}"
        if [[ "$ap" =~ ^[Yy]$ ]]; then
            local winners=() line
            while read -r line; do
                [[ -n "$line" ]] && winners+=("$line")
            done <<< "$("${BIN_DIR}/nexus-sni" "${extra[@]}" -top 3 -timeout 3 -plain 2>/dev/null || true)"
            if (( ${#winners[@]} > 0 )); then
                apply_snis_to_config "${winners[@]}"
            fi
        fi
    fi
}

# ==============================================================================
# [11] OPENVPN / WI-FI MTU AUTO-FIXER & DIAGNOSTICS
# ==============================================================================
openvpn_wifi_fixer() {
    echo -e "${C_CYAN}${C_BOLD}── OpenVPN Wi-Fi Fixer (Fixes 'Connects on Wi-Fi but No Internet') ──${C_RESET}"
    echo -e "${C_YELLOW}Why OpenVPN connects on Iran Wi-Fi (PPPoE) but passes zero data:${C_RESET}"
    echo "  • OpenVPN handshake packets are small (~200B), so it connects (UDP=1)."
    echo "  • Data packets with default tun-mtu 1500 exceed Iran Wi-Fi PPPoE MTU (1452-1492B)"
    echo "    and get silently dropped by the Wi-Fi ISP/router!"
    echo ""
    echo -e "${C_GREEN}Exact Fix (apply on Foreign OpenVPN server.conf + Client .ovpn):${C_RESET}"
    echo "  tun-mtu 1300"
    echo "  mssfix 1240"
    echo "  fragment 0"
    echo "  sndbuf 393216"
    echo "  rcvbuf 393216"
    echo "  fast-io"
    echo -e "${C_DIM}Tip: If your Wi-Fi ISP blocks UDP entirely, switch OpenVPN to 'proto tcp' over Nexus reality-direct/xhttp-h2.${C_RESET}"
    echo ""

    local ovpn_cfg=""
    for cand in /etc/openvpn/server/server.conf /etc/openvpn/server.conf; do
        [[ -f "$cand" ]] && { ovpn_cfg="$cand"; break; }
    done

    if [[ -n "$ovpn_cfg" ]]; then
        echo -e "${C_CYAN}Detected OpenVPN server config on this host: ${ovpn_cfg}${C_RESET}"
        read -rp "Auto-apply Wi-Fi safe tun-mtu 1300 & mssfix 1240 to ${ovpn_cfg} (with backup)? (y/n) [n]: " fix_ovpn
        if [[ "$fix_ovpn" =~ ^[Yy]$ ]]; then
            cp "$ovpn_cfg" "${ovpn_cfg}.pre-nexus.bak"
            sed -i -E '/^(tun-mtu|mssfix|fragment|sndbuf|rcvbuf|fast-io)\b/d' "$ovpn_cfg"
            cat >> "$ovpn_cfg" <<EOF

# Added by Nexus Tunnel ${VERSION} Wi-Fi PPPoE Fix
tun-mtu 1300
mssfix 1240
fragment 0
sndbuf 393216
rcvbuf 393216
fast-io
EOF
            systemctl restart openvpn-server@server 2>/dev/null || systemctl restart openvpn@server 2>/dev/null || systemctl restart openvpn 2>/dev/null || true
            echo -e "${C_GREEN}✔ Applied to ${ovpn_cfg} (backup: ${ovpn_cfg}.pre-nexus.bak) & restarted OpenVPN!${C_RESET}"
            echo -e "${C_YELLOW}  Also add 'tun-mtu 1300' and 'mssfix 1240' inside your client .ovpn file!${C_RESET}"
        fi
    else
        echo -e "${C_DIM}(No local /etc/openvpn/server.conf found on this host — run this on the Foreign OpenVPN server or edit manually.)${C_RESET}"
    fi
}

# ==============================================================================
# [1] INSTALL / BUILD / UPDATE (4 BINARIES: edge, core, bench, sni)
# ==============================================================================
go_version_ok() {
    command -v go >/dev/null 2>&1 || return 1
    local v maj min
    v="$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')"
    maj="${v%%.*}"
    min="$(echo "$v" | awk -F. '{print $2}')"
    [[ "$maj" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ ]] || return 1
    (( maj > 1 || (maj == 1 && min >= 24) ))
}

curl_ip_flag() {
    if ip -4 route show default 2>/dev/null | grep -q '^default'; then
        echo "-4"
    fi
}

# Lightweight runtime packages only (NO Go, NO git, NO build-essential!)
install_runtime_dependencies() {
    local ipf; ipf="$(curl_ip_flag)"
    local need=0 cmd
    for cmd in curl tar jq nft openssl ip tc; do
        command -v "$cmd" >/dev/null 2>&1 || { need=1; break; }
    done
    if (( need == 0 )); then
        return 0
    fi
    echo -e "${C_BLUE}▶ Installing lightweight runtime dependencies (jq, nftables, openssl, iproute2)...${C_RESET}"
    if command -v apt-get >/dev/null 2>&1; then
        local apt_opts=(-o Acquire::http::Timeout=10 -o Acquire::Retries=1)
        [[ "$ipf" == "-4" ]] && apt_opts+=(-o Acquire::ForceIPv4=true)
        DEBIAN_FRONTEND=noninteractive apt-get "${apt_opts[@]}" update -qq || true
        DEBIAN_FRONTEND=noninteractive apt-get "${apt_opts[@]}" install -y -qq curl tar jq nftables openssl ca-certificates iproute2
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q curl tar jq nftables openssl ca-certificates iproute
    fi
}

install_dependencies() {
    export PATH="/usr/local/go/bin:$PATH"
    local ipf; ipf="$(curl_ip_flag)"
    install_runtime_dependencies
    if ! command -v git >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            local apt_opts=(-o Acquire::http::Timeout=10 -o Acquire::Retries=1)
            [[ "$ipf" == "-4" ]] && apt_opts+=(-o Acquire::ForceIPv4=true)
            DEBIAN_FRONTEND=noninteractive apt-get "${apt_opts[@]}" install -y -qq git build-essential
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q git
        fi
    fi

    if ! go_version_ok; then
        echo -e "${C_YELLOW}▶ Installing Go 1.24.0 (with stall-proof mirror fallback)...${C_RESET}"
        local arch="amd64"
        [[ "$(uname -m)" == "aarch64" ]] && arch="arm64"
        local go_ver="go1.24.0" ok=0 u
        local go_urls=(
            "https://go.dev/dl/${go_ver}.linux-${arch}.tar.gz"
            "https://mirrors.aliyun.com/golang/${go_ver}.linux-${arch}.tar.gz"
            "https://golang.google.cn/dl/${go_ver}.linux-${arch}.tar.gz"
            "https://mirrors.ustc.edu.cn/golang/${go_ver}.linux-${arch}.tar.gz"
            "https://mirrors.tuna.tsinghua.edu.cn/golang/${go_ver}.linux-${arch}.tar.gz"
        )
        for u in "${go_urls[@]}"; do
            echo -e "  ${C_DIM}Trying ${u}...${C_RESET}"
            rm -f /tmp/go.tar.gz
            # --speed-limit 15000 --speed-time 12 aborts 0 B/s stalls in 12s instead of hanging!
            if curl ${ipf:+$ipf} -fsSL --http1.1 --connect-timeout 6 --speed-limit 15000 --speed-time 12 --max-time 150 "$u" -o /tmp/go.tar.gz 2>/dev/null && gzip -t /tmp/go.tar.gz 2>/dev/null; then
                ok=1; break
            fi
        done
        if [[ "$ok" -ne 1 ]]; then
            echo -e "${C_RED}✖ Failed to download Go from all mirrors on this host.${C_RESET}"
            echo -e "${C_YELLOW}  Tip: Use [1] -> [1] Pre-built Release Binaries (Zero Go) or [1] -> [3] SSH Deploy from your Foreign server!${C_RESET}"
            rm -f /tmp/go.tar.gz
            return 1
        fi
        rm -rf /usr/local/go
        tar -C /usr/local -xzf /tmp/go.tar.gz
        rm -f /tmp/go.tar.gz
        export PATH="/usr/local/go/bin:$PATH"
        grep -q '/usr/local/go/bin' /etc/profile || echo 'export PATH=$PATH:/usr/local/go/bin # nexus-tunnel-go-path' >> /etc/profile
        echo -e "  ${C_GREEN}✔ Installed $(go version)${C_RESET}"
    fi
    export PATH="/usr/local/go/bin:$PATH"
}

github_candidate_urls() {
    local base="$1"
    echo "$base"
    if [[ "$base" == https://github.com/* ]]; then
        echo "https://ghfast.top/${base}"
        echo "https://gh-proxy.com/${base}"
        echo "https://ghproxy.net/${base}"
        echo "https://mirror.ghproxy.com/${base}"
    fi
}

download_source_tarball() {
    local dest="$1" base="$2"
    [[ "$base" == https://github.com/* ]] || return 1
    local slug="${base#https://github.com/}"
    slug="${slug%.git}"
    local tar_urls=(
        "https://ghfast.top/https://github.com/${slug}/archive/refs/heads/main.tar.gz"
        "https://gh-proxy.com/https://github.com/${slug}/archive/refs/heads/main.tar.gz"
        "https://ghproxy.net/https://github.com/${slug}/archive/refs/heads/main.tar.gz"
        "https://codeload.github.com/${slug}/tar.gz/refs/heads/main"
        "https://github.com/${slug}/archive/refs/heads/main.tar.gz"
    )
    local tmp_tgz tmp_ext u extracted
    tmp_tgz="$(mktemp /tmp/nexus-src.XXXXXX.tar.gz)"
    tmp_ext="$(mktemp -d /tmp/nexus-ext.XXXXXX)"
    for u in "${tar_urls[@]}"; do
        echo -e "  ${C_DIM}Trying OpenSSL tarball: ${u}...${C_RESET}"
        rm -f "$tmp_tgz"
        local ipf; ipf="$(curl_ip_flag)"
        if curl ${ipf:+$ipf} -fsSL --http1.1 --connect-timeout 8 --speed-limit 10000 --speed-time 12 --max-time 60 "$u" -o "$tmp_tgz" 2>/dev/null && gzip -t "$tmp_tgz" 2>/dev/null; then
            rm -rf "${tmp_ext:?}"/*
            if tar -xzf "$tmp_tgz" -C "$tmp_ext" 2>/dev/null; then
                extracted="$(find "$tmp_ext" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
                if [[ -n "$extracted" && -f "${extracted}/go.mod" ]] && grep -q "module nexus-tunnel" "${extracted}/go.mod"; then
                    rm -rf "$dest"
                    mkdir -p "$dest"
                    cp -r "${extracted}/." "$dest/"
                    rm -rf "$tmp_tgz" "$tmp_ext"
                    echo -e "  ${C_GREEN}✔ Source downloaded cleanly via tarball!${C_RESET}"
                    return 0
                fi
            fi
        fi
    done
    rm -rf "$tmp_tgz" "$tmp_ext"
    return 1
}

sync_source_code() {
    if [[ -f "./go.mod" ]] && grep -q "module nexus-tunnel" ./go.mod; then
        echo -e "${C_BLUE}▶ Syncing local source cleanly to ${INSTALL_DIR}...${C_RESET}"
        rm -rf "$INSTALL_DIR"
        mkdir -p "$INSTALL_DIR"
        cp -r ./* "$INSTALL_DIR/"
        return 0
    fi

    local git_opts=(-c http.version=HTTP/1.1 -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=15 -c core.askPass=true)
    local u cur_origin=""

    # 1. Existing git repo -> try current origin first, then direct & Iran-friendly GitHub mirrors
    if [[ -d "$INSTALL_DIR/.git" ]]; then
        echo -e "${C_BLUE}▶ Updating source cleanly (with automatic mirror fallback)...${C_RESET}"
        cur_origin="$(git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)"
        if [[ -n "$cur_origin" ]] && timeout 45 env GIT_TERMINAL_PROMPT=0 git -C "$INSTALL_DIR" "${git_opts[@]}" fetch --depth=1 origin main >/dev/null 2>&1; then
            git -C "$INSTALL_DIR" reset --hard FETCH_HEAD
            git -C "$INSTALL_DIR" clean -fd
            echo -e "  ${C_GREEN}✔ Updated from ${cur_origin}${C_RESET}"
            return 0
        fi
        while read -r u; do
            [[ -z "$u" || "$u" == "$cur_origin" ]] && continue
            echo -e "  ${C_DIM}Trying mirror: ${u}...${C_RESET}"
            if timeout 45 env GIT_TERMINAL_PROMPT=0 git -C "$INSTALL_DIR" "${git_opts[@]}" fetch --depth=1 "$u" main >/dev/null 2>&1; then
                git -C "$INSTALL_DIR" remote set-url origin "$u" 2>/dev/null || true
                git -C "$INSTALL_DIR" reset --hard FETCH_HEAD
                git -C "$INSTALL_DIR" clean -fd
                echo -e "  ${C_GREEN}✔ Updated cleanly via mirror: ${u}${C_RESET}"
                return 0
            fi
        done <<< "$(github_candidate_urls "$GITHUB_REPO")"
        echo -e "${C_YELLOW}▶ Git fetch blocked on this datacenter — falling back to OpenSSL tarball...${C_RESET}"
        if download_source_tarball "$INSTALL_DIR" "$GITHUB_REPO"; then
            return 0
        fi
        echo -e "${C_RED}✖ Unable to update source from GitHub or mirrors.${C_RESET}"
        return 1
    fi

    # 2. Fresh install -> clone into temp dir first across direct + mirrors (never leaves half-clone)
    echo -e "${C_BLUE}▶ Cloning ${GITHUB_REPO} (with automatic Iran mirror fallback)...${C_RESET}"
    local tmp_clone
    tmp_clone="$(mktemp -d /tmp/nexus-clone.XXXXXX)"
    while read -r u; do
        [[ -z "$u" ]] && continue
        echo -e "  ${C_DIM}Trying ${u}...${C_RESET}"
        rm -rf "$tmp_clone"
        if timeout 45 env GIT_TERMINAL_PROMPT=0 git "${git_opts[@]}" clone --depth=1 "$u" "$tmp_clone" >/dev/null 2>&1 && [[ -f "${tmp_clone}/go.mod" ]]; then
            rm -rf "$INSTALL_DIR"
            mv "$tmp_clone" "$INSTALL_DIR"
            echo -e "  ${C_GREEN}✔ Cloned cleanly from ${u}${C_RESET}"
            return 0
        fi
    done <<< "$(github_candidate_urls "$GITHUB_REPO")"
    rm -rf "$tmp_clone"

    # 3. Last-resort bypass for GnuTLS handshake resets: OpenSSL curl tarball download!
    echo -e "${C_YELLOW}▶ Git clone blocked by GnuTLS/TLS reset — falling back to OpenSSL tarball...${C_RESET}"
    if download_source_tarball "$INSTALL_DIR" "$GITHUB_REPO"; then
        return 0
    fi

    echo -e "${C_RED}✖ Failed to download source from GitHub and all mirrors.${C_RESET}"
    echo -e "${C_YELLOW}  Tip: You can copy binaries directly from another server with:${C_RESET}"
    echo -e "       scp /usr/local/bin/nexus* root@THIS_IP:/usr/local/bin/"
    return 1
}

install_systemd_templates() {
    local ram_mb cnt mem_mb
    ram_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 1024)"
    cnt="$(count_instances)"; (( cnt < 1 )) && cnt=1
    mem_mb=$(( (ram_mb * 75 / 100) / cnt )); (( mem_mb < 192 )) && mem_mb=192

    cat > "/etc/systemd/system/nexus-edge@.service" <<EOF
[Unit]
Description=Nexus Tunnel Edge (%i) — Modern Anti-DPI Reverse Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=GOMEMLIMIT=${mem_mb}MiB
Nice=-5
ExecStart=${BIN_DIR}/nexus-edge -config ${INSTANCES_ROOT}/%i/config.yaml
Restart=always
RestartSec=3
TimeoutStopSec=10
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

    cat > "/etc/systemd/system/nexus-core@.service" <<EOF
[Unit]
Description=Nexus Tunnel Core (%i) — Modern Anti-DPI Reverse Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=GOMEMLIMIT=${mem_mb}MiB
Nice=-5
ExecStart=${BIN_DIR}/nexus-core -config ${INSTANCES_ROOT}/%i/config.yaml
Restart=always
RestartSec=3
TimeoutStopSec=10
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

# Probes all candidate Go module proxies over IPv4 HTTP/1.1, keeps only HTTP 200
# mirrors sorted by fastest response time, and prints them one per line.
probe_fast_goproxies() {
    local ipf; ipf="$(curl_ip_flag)"
    local candidates=(
        "https://proxy.golang.org"
        "https://mirrors.aliyun.com/goproxy/"
        "https://goproxy.io"
        "https://goproxy.cn"
    )
    local p out code tms ranked=()
    for p in "${candidates[@]}"; do
        out="$(curl ${ipf:+$ipf} -sS --http1.1 --connect-timeout 4 --max-time 6 \
            -o /dev/null -w "%{http_code} %{time_total}" \
            "${p%/}/gopkg.in/yaml.v3/@v/v3.0.1.mod" 2>/dev/null || echo "000 9.999")"
        code="${out%% *}"
        tms="${out#* }"
        if [[ "$code" == "200" ]]; then
            ranked+=("${tms} ${p}")
        fi
    done
    if (( ${#ranked[@]} > 0 )); then
        printf '%s\n' "${ranked[@]}" | sort -n | awk '{print $2}'
    fi
}

run_go_mod_tidy_fast() {
    echo -e "${C_BLUE}▶ Probing fastest reachable GOPROXY mirror (4s check)...${C_RESET}"
    local fast_list=() line
    while read -r line; do
        [[ -n "$line" ]] && fast_list+=("$line")
    done <<< "$(probe_fast_goproxies)"

    local ipf; ipf="$(curl_ip_flag)"
    local sumdb_ok=0
    if curl ${ipf:+$ipf} -fsSL --http1.1 --connect-timeout 4 --max-time 5 "https://sum.golang.org/latest" >/dev/null 2>&1; then
        sumdb_ok=1
    fi

    if (( ${#fast_list[@]} == 0 )); then
        echo -e "${C_YELLOW}⚠ No fast GOPROXY responded with HTTP 200 — trying pipe-fallback chain...${C_RESET}"
        fast_list=("https://mirrors.aliyun.com/goproxy/" "https://goproxy.io" "https://goproxy.cn" "https://proxy.golang.org")
    else
        echo -e "  ${C_GREEN}✔ Fastest reachable GOPROXY: ${fast_list[0]}${C_RESET}"
    fi

    # Build pipe-separated ('|') fallback chain so Go falls back on ANY network error/timeout
    # (unlike ',' which only falls back on HTTP 404/410!).
    local joined=""
    for line in "${fast_list[@]}"; do
        joined="${joined:+${joined}|}${line}"
    done
    joined="${joined}|direct"

    # Try each working proxy directly with a 90s cap so go mod tidy NEVER hangs 10 minutes!
    local p tidy_ok=0
    for p in "${fast_list[@]}"; do
        export GOPROXY="${p}|${joined}"
        if [[ "$p" == "https://proxy.golang.org" && "$sumdb_ok" -eq 1 ]]; then
            export GOSUMDB="sum.golang.org"
        else
            export GOSUMDB="off"
        fi
        go env -w GOPROXY="$GOPROXY" GOSUMDB="$GOSUMDB" 2>/dev/null || true
        echo -e "  ${C_DIM}Fetching Go modules via ${p} (timeout 90s)...${C_RESET}"
        if timeout 90 go mod tidy; then
            tidy_ok=1
            break
        fi
        echo -e "  ${C_YELLOW}⚠ Mirror ${p} stalled/failed — switching to next mirror...${C_RESET}"
    done

    if (( tidy_ok != 1 )); then
        echo -e "${C_RED}✖ Failed to fetch Go modules from all mirrors.${C_RESET}"
        echo -e "${C_YELLOW}  Fast 10s workaround: copy pre-built binaries from your other server:${C_RESET}"
        echo -e "    scp /usr/local/bin/nexus* root@THIS_IP:/usr/local/bin/"
        return 1
    fi
    return 0
}

build_project() {
    install_dependencies
    mkdir -p "$INSTANCES_ROOT" "$CACHE_ROOT"

    sync_source_code || return 1

    cd "$INSTALL_DIR"
    run_go_mod_tidy_fast || return 1

    # Protect 1GB micro VPS from swap-thrashing during compilation
    local ram_mb build_flags=()
    ram_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 2048)"
    if (( ram_mb <= 1200 )); then
        export GOMAXPROCS=1
        build_flags=(-p 1)
    fi

    echo -e "${C_BLUE}▶ Compiling 4 static binaries (${VERSION})...${C_RESET}"
    echo -e "  ${C_DIM}[1/4] Building nexus-edge...${C_RESET}"
    CGO_ENABLED=0 go build "${build_flags[@]}" -ldflags="-s -w" -o "${BIN_DIR}/nexus-edge" ./cmd/edge
    echo -e "  ${C_DIM}[2/4] Building nexus-core...${C_RESET}"
    CGO_ENABLED=0 go build "${build_flags[@]}" -ldflags="-s -w" -o "${BIN_DIR}/nexus-core" ./cmd/core
    echo -e "  ${C_DIM}[3/4] Building nexus-bench...${C_RESET}"
    CGO_ENABLED=0 go build "${build_flags[@]}" -ldflags="-s -w" -o "${BIN_DIR}/nexus-bench" ./cmd/nexus-bench
    echo -e "  ${C_DIM}[4/4] Building nexus-sni...${C_RESET}"
    CGO_ENABLED=0 go build "${build_flags[@]}" -ldflags="-s -w" -o "${BIN_DIR}/nexus-sni" ./cmd/nexus-sni
    chmod +x "${BIN_DIR}/nexus-edge" "${BIN_DIR}/nexus-core" "${BIN_DIR}/nexus-bench" "${BIN_DIR}/nexus-sni"

    cp "${INSTALL_DIR}/scripts/nexus.sh" "${BIN_DIR}/nexus"
    chmod +x "${BIN_DIR}/nexus"
    install_systemd_templates

    restart_running_tunnels
    echo -e "${C_GREEN}✔ Source build complete (${VERSION})! Binaries: edge, core, bench, sni.${C_RESET}"
}

restart_running_tunnels() {
    local restarted=0 nm svc
    while read -r nm; do
        [[ -z "$nm" ]] && continue
        svc="$(get_active_service "$nm")"
        if [[ "$svc" != "none" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
            systemctl restart "$svc" 2>/dev/null && echo -e "  ${C_GREEN}✔ Restarted ${svc}${C_RESET}" && ((restarted++)) || true
        fi
    done <<< "$(list_instances)"
    (( restarted > 0 )) && echo -e "  ${C_DIM}(Restarted ${restarted} active tunnel(s))${C_RESET}" || true
}

release_asset_urls() {
    local asset="$1"
    local slug="${GITHUB_REPO#https://github.com/}"
    slug="${slug%.git}"
    local direct="https://github.com/${slug}/releases/latest/download/${asset}"
    echo "$direct"
    echo "https://ghfast.top/${direct}"
    echo "https://gh-proxy.com/${direct}"
    echo "https://ghproxy.net/${direct}"
    echo "https://gh-proxy.org/${direct}"
    echo "https://mirror.ghproxy.com/${direct}"
}

# Standard Zero-Go Production Installer: downloads static binaries (~12MB) built by GitHub Actions,
# verifies gzip + SHA256 + executable integrity, installs systemd units, and restarts tunnels in ~5s!
install_prebuilt_release() {
    install_runtime_dependencies
    mkdir -p "$INSTANCES_ROOT" "$CACHE_ROOT"

    local arch="amd64"
    case "$(uname -m)" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *)
            echo -e "${C_RED}✖ Unsupported CPU architecture: $(uname -m). Use [2] Build from Source.${C_RESET}"
            return 1
            ;;
    esac

    local ipf; ipf="$(curl_ip_flag)"
    local asset="nexus-tunnel-linux-${arch}.tar.gz"
    local tmp_dir tmp_tgz tmp_sum
    tmp_dir="$(mktemp -d /tmp/nexus-rel.XXXXXX)"
    tmp_tgz="${tmp_dir}/${asset}"
    tmp_sum="${tmp_dir}/SHA256SUMS.txt"

    echo -e "${C_BLUE}▶ Downloading pre-built static binaries (${asset} — Zero Go required)...${C_RESET}"
    local ok=0 u used_mirror=""
    while read -r u; do
        [[ -z "$u" ]] && continue
        echo -e "  ${C_DIM}Trying ${u}...${C_RESET}"
        rm -f "$tmp_tgz"
        if curl ${ipf:+$ipf} -fsSL --http1.1 --connect-timeout 6 --speed-limit 10000 --speed-time 12 --max-time 90 "$u" -o "$tmp_tgz" 2>/dev/null \
           && gzip -t "$tmp_tgz" 2>/dev/null; then
            ok=1
            used_mirror="$u"
            break
        fi
    done <<< "$(release_asset_urls "$asset")"

    if (( ok != 1 )); then
        rm -rf "$tmp_dir"
        echo -e "${C_RED}✖ Could not fetch pre-built release (${asset}) from GitHub or mirrors.${C_RESET}"
        echo -e "${C_YELLOW}  Possible reasons:${C_RESET}"
        echo -e "    1) GitHub Actions has not published the release yet (wait ~60s after git push and retry)."
        echo -e "    2) This datacenter blocks ALL external HTTPS mirrors — run [1] -> [3] on your Foreign server to push binaries cleanly via SSH!"
        return 1
    fi

    # Optional SHA256 checksum verification (from same mirror prefix if reachable)
    local sum_url="${used_mirror%/${asset}}/SHA256SUMS.txt"
    if command -v sha256sum >/dev/null 2>&1 \
       && curl ${ipf:+$ipf} -fsSL --http1.1 --connect-timeout 5 --max-time 15 "$sum_url" -o "$tmp_sum" 2>/dev/null \
       && grep -q "$asset" "$tmp_sum"; then
        local want got
        want="$(awk -v f="$asset" '$2==f || $2=="*"f {print $1; exit}' "$tmp_sum")"
        got="$(sha256sum "$tmp_tgz" | awk '{print $1}')"
        if [[ -n "$want" && "$want" != "$got" ]]; then
            rm -rf "$tmp_dir"
            echo -e "${C_RED}✖ SHA256 mismatch! Expected ${want}, got ${got}. Aborting install.${C_RESET}"
            return 1
        fi
        echo -e "  ${C_GREEN}✔ SHA256 checksum verified!${C_RESET}"
    fi

    mkdir -p "${tmp_dir}/ext"
    if ! tar -xzf "$tmp_tgz" -C "${tmp_dir}/ext" 2>/dev/null; then
        rm -rf "$tmp_dir"
        echo -e "${C_RED}✖ Archive extraction failed.${C_RESET}"
        return 1
    fi

    local b
    for b in nexus-edge nexus-core nexus-bench nexus-sni; do
        if [[ ! -f "${tmp_dir}/ext/${b}" ]]; then
            rm -rf "$tmp_dir"
            echo -e "${C_RED}✖ Incomplete release archive (missing ${b}).${C_RESET}"
            return 1
        fi
    done

    # Smoke-test binary before atomic install
    chmod +x "${tmp_dir}/ext/nexus-edge" "${tmp_dir}/ext/nexus-core" "${tmp_dir}/ext/nexus-bench" "${tmp_dir}/ext/nexus-sni"
    if ! "${tmp_dir}/ext/nexus-edge" -h >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        echo -e "${C_RED}✖ Downloaded binary failed executable verification for $(uname -m).${C_RESET}"
        return 1
    fi

    install -m 0755 "${tmp_dir}/ext/nexus-edge"  "${BIN_DIR}/nexus-edge"
    install -m 0755 "${tmp_dir}/ext/nexus-core"  "${BIN_DIR}/nexus-core"
    install -m 0755 "${tmp_dir}/ext/nexus-bench" "${BIN_DIR}/nexus-bench"
    install -m 0755 "${tmp_dir}/ext/nexus-sni"   "${BIN_DIR}/nexus-sni"
    if [[ -f "${tmp_dir}/ext/nexus" ]]; then
        install -m 0755 "${tmp_dir}/ext/nexus" "${BIN_DIR}/nexus"
    fi
    rm -rf "$tmp_dir"

    install_systemd_templates
    restart_running_tunnels
    echo -e "${C_GREEN}✔ Fast binary install complete! (Zero Go needed — ready for [2] Edge or [3] Core)${C_RESET}"
}

# Built-in 1-Click Remote Deployer: run on Foreign (Core) server to push verified static
# binaries + nexus script + systemd templates to ANY firewalled Iran server via SSH!
deploy_remote_server() {
    echo -e "${C_CYAN}${C_BOLD}── 1-Click Remote Deploy to Iran / Isolated Server (via SSH) ──${C_RESET}"
    echo -e "${C_DIM}Pushes verified static binaries from THIS server to any Iran VPS with zero GitHub/Go needed there.${C_RESET}"
    echo ""

    if [[ ! -x "${BIN_DIR}/nexus-edge" || ! -x "${BIN_DIR}/nexus-core" || ! -x "${BIN_DIR}/nexus" ]]; then
        echo -e "${C_YELLOW}▶ Local binaries not installed yet — installing locally first...${C_RESET}"
        install_prebuilt_release || build_project || return 1
    fi

    local r_ip r_port r_user
    read -rp "Target Server IP (Iran Edge): " r_ip
    [[ -z "$r_ip" ]] && { echo -e "${C_RED}✖ Target IP is required.${C_RESET}"; return 1; }
    read -rp "Target SSH Port [22]: " r_port
    r_port="${r_port:-22}"
    read -rp "Target SSH User [root]: " r_user
    r_user="${r_user:-root}"

    # Verify remote CPU architecture matches local binaries before pushing!
    local local_arch remote_arch
    local_arch="$(uname -m)"
    echo -e "${C_BLUE}▶ Connecting to ${r_user}@${r_ip}:${r_port} (checking architecture & runtime deps)...${C_RESET}"
    local ssh_opts=(-p "$r_port" -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
    local scp_opts=(-P "$r_port" -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)

    remote_arch="$(ssh "${ssh_opts[@]}" "${r_user}@${r_ip}" 'uname -m' 2>/dev/null || true)"
    if [[ -z "$remote_arch" ]]; then
        echo -e "${C_RED}✖ Could not connect via SSH to ${r_user}@${r_ip}:${r_port}.${C_RESET}"
        return 1
    fi
    if [[ "$remote_arch" != "$local_arch" ]]; then
        echo -e "${C_RED}✖ Architecture mismatch: local=${local_arch}, remote=${remote_arch}.${C_RESET}"
        echo -e "${C_YELLOW}  Use GitHub Release tarball for ${remote_arch} instead.${C_RESET}"
        return 1
    fi

    echo -e "${C_BLUE}▶ Transferring static binaries (nexus, edge, core, bench, sni) + systemd units...${C_RESET}"
    scp "${scp_opts[@]}" \
        "${BIN_DIR}/nexus" "${BIN_DIR}/nexus-edge" "${BIN_DIR}/nexus-core" "${BIN_DIR}/nexus-bench" "${BIN_DIR}/nexus-sni" \
        "${r_user}@${r_ip}:/usr/local/bin/" || { echo -e "${C_RED}✖ Binary transfer failed.${C_RESET}"; return 1; }

    scp "${scp_opts[@]}" \
        /etc/systemd/system/nexus-edge@.service /etc/systemd/system/nexus-core@.service \
        "${r_user}@${r_ip}:/etc/systemd/system/" || { echo -e "${C_RED}✖ Systemd unit transfer failed.${C_RESET}"; return 1; }

    echo -e "${C_BLUE}▶ Finalizing runtime packages & verifying binaries on ${r_ip}...${C_RESET}"
    ssh "${ssh_opts[@]}" "${r_user}@${r_ip}" '
        set -e
        chmod +x /usr/local/bin/nexus /usr/local/bin/nexus-edge /usr/local/bin/nexus-core /usr/local/bin/nexus-bench /usr/local/bin/nexus-sni
        mkdir -p /etc/nexus-tunnel/instances /var/lib/nexus-tunnel/cache
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true -o Acquire::http::Timeout=10 -o Acquire::Retries=1 update -qq || true
            DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true -o Acquire::http::Timeout=10 -o Acquire::Retries=1 install -y -qq jq nftables openssl iproute2 curl ca-certificates
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q jq nftables openssl iproute curl ca-certificates
        fi
        systemctl daemon-reload
        /usr/local/bin/nexus-edge -h >/dev/null 2>&1
    ' || { echo -e "${C_RED}✖ Remote verification failed on ${r_ip}.${C_RESET}"; return 1; }

    echo -e "${C_GREEN}✔ Successfully deployed Nexus Tunnel (${VERSION}) to ${r_ip}!${C_RESET}"
    echo -e "${C_CYAN}  Now SSH into ${r_ip}, run 'nexus', and jump straight to [2] Setup Iran Server (Edge)!${C_RESET}"
}

install_or_update_menu() {
    echo -e "${C_CYAN}${C_BOLD}── Install / Update Nexus Tunnel (${VERSION}) ──${C_RESET}"
    echo -e "${C_DIM}Recommended: Pre-built static binaries install in ~5s with ZERO Go compiler needed.${C_RESET}"
    echo "  1) Fast Binary Install / Update from GitHub Release  (Recommended — Zero Go!)"
    echo "  2) Build from Source Locally (Go 1.24 + GOPROXY — For Custom Code/Forks)"
    echo "  3) Push Ready Binaries to Iran / Isolated Server via SSH (100% Firewall-Proof)"
    echo "  0) Back"
    local ic
    read -rp "Select [1]: " ic
    case "${ic:-1}" in
        1) install_prebuilt_release ;;
        2) build_project ;;
        3) deploy_remote_server ;;
        0) return 0 ;;
        *) echo -e "${C_RED}Invalid option.${C_RESET}" ;;
    esac
}

generate_cert() {
    mkdir -p "$CERT_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "${CERT_DIR}/server.key" -out "${CERT_DIR}/server.crt" \
        -days 365 -nodes -subj "/CN=${1:-edge.local}" >/dev/null 2>&1
    chmod 600 "${CERT_DIR}/server.key"
}

choose_protocols() {
    echo "" >&2
    echo -e "${C_CYAN}${C_BOLD}Select Next-Gen ${VERSION} Mux-Free Anti-DPI Stack:${C_RESET}" >&2
    echo "  1) Mux-Free Dual-Layer TCP (Recommended): reality-direct ──▶ xhttp-h2" >&2
    echo "  2) Native HTTP/2 First (Max DPI Stealth): xhttp-h2 ──▶ reality-direct" >&2
    echo "  3) Full 3-Protocol Ecosystem (+ QUIC-v2): reality-direct ──▶ xhttp-h2 ──▶ quic-v2" >&2
    echo "  4) Native XHTTP-H2 Only:                  xhttp-h2" >&2
    echo "  5) Custom (comma-separated: reality-direct,xhttp-h2,quic-v2)" >&2
    local c custom
    read -rp "Choice [1]: " c
    case "${c:-1}" in
        1) echo "reality-direct xhttp-h2" ;;
        2) echo "xhttp-h2 reality-direct" ;;
        3) echo "reality-direct xhttp-h2 quic-v2" ;;
        4) echo "xhttp-h2" ;;
        5) read -rp "Protocols: " custom; echo "$custom" | tr ',' ' ' ;;
        *) echo "reality-direct xhttp-h2" ;;
    esac
}

yaml_list() {
    local ind="$1"; shift
    for x in "$@"; do echo "${ind}- \"${x}\""; done
}

# ==============================================================================
# PORT FORWARDING
# ==============================================================================
sync_forwards_to_yaml() {
    [[ ! -f "$CONFIG_FILE" ]] && return 0
    local tb to
    tb="$(mktemp)"; to="$(mktemp)"
    {
        echo "  # --- BEGIN_FORWARDS ---"
        if [[ -s "$FORWARDS_DB" ]]; then
            echo "  forwards:"
            while IFS=$'\t' read -r n p l t; do
                [[ -z "$n" ]] && continue
                echo "    - name: \"${n}\""
                echo "      protocol: \"${p}\""
                echo "      listen: \"${l}\""
                echo "      target: \"${t}\""
            done < "$FORWARDS_DB"
        else
            echo "  forwards: []"
        fi
        echo "  # --- END_FORWARDS ---"
    } > "$tb"
    if grep -q "# --- BEGIN_FORWARDS ---" "$CONFIG_FILE"; then
        awk -v bf="$tb" '
            /# --- BEGIN_FORWARDS ---/ { while((getline line < bf)>0) print line; close(bf); skip=1; next }
            /# --- END_FORWARDS ---/ { skip=0; next }
            !skip { print }
        ' "$CONFIG_FILE" > "$to"
        mv "$to" "$CONFIG_FILE"
    else
        cat "$CONFIG_FILE" "$tb" > "$to"
        mv "$to" "$CONFIG_FILE"
    fi
    rm -f "$tb" "$to"
}

apply_forwards_live() {
    sync_forwards_to_yaml
    local svc; svc="$(get_active_service)"
    if [[ "$svc" != "none" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl restart "$svc"
        echo -e "${C_GREEN}✔ Forwards applied and ${svc} restarted.${C_RESET}"
    else
        echo -e "${C_GREEN}✔ Forwards saved.${C_RESET}"
    fi
}

print_forwards() {
    echo -e "${C_BOLD}Forwards [${ACTIVE_INSTANCE}]:${C_RESET}"
    [[ ! -s "$FORWARDS_DB" ]] && { echo -e "  ${C_DIM}(none)${C_RESET}"; return; }
    printf "  ${C_BOLD}%-3s %-18s %-6s %-22s %-22s${C_RESET}\n" "#" "NAME" "PROTO" "IRAN LISTEN" "FOREIGN TARGET"
    local i=1 n p l t
    while IFS=$'\t' read -r n p l t; do
        [[ -z "$n" ]] && continue
        printf "  ${C_CYAN}%-3d${C_RESET} %-18s ${C_YELLOW}%-6s${C_RESET} %-22s ${C_GREEN}%-22s${C_RESET}\n" "$i" "$n" "$p" "$l" "$t"
        ((i++))
    done < "$FORWARDS_DB"
}

add_forward_rule() {
    mkdir -p "$INSTANCE_DIR"; touch "$FORWARDS_DB"
    echo "  Protocol: 1) TCP  2) UDP  3) Both (TCP+UDP)"
    local pc proto lport lhost thost tport name
    read -rp "  Choice [3]: " pc
    case "${pc:-3}" in
        1|tcp) proto="tcp" ;;
        2|udp) proto="udp" ;;
        *) proto="both" ;;
    esac
    read -rp "  Iran Listen Port or Range (e.g. 1194 or 50000-50005): " lport
    [[ -z "$lport" ]] && { echo -e "${C_RED}✖ Port required.${C_RESET}"; return; }
    if [[ "$lport" =~ ^[0-9]+$ ]]; then
        local busy=0
        if [[ "$proto" == "tcp" || "$proto" == "both" ]] && is_port_busy tcp "$lport" "$ACTIVE_INSTANCE"; then busy=1; fi
        if [[ "$proto" == "udp" || "$proto" == "both" ]] && is_port_busy udp "$lport" "$ACTIVE_INSTANCE"; then busy=1; fi
        if (( busy == 1 )); then
            echo -e "  ${C_YELLOW}⚠ Port ${lport} is already used by another tunnel or service on this server!${C_RESET}"
            echo -e "  ${C_DIM}  Tip: Each tunnel on the same Iran server needs a unique Iran Listen Port (e.g. 1194 for tunnel 1, 1195 for tunnel 2).${C_RESET}"
            read -rp "  Continue anyway? (y/n) [n]: " force_p
            [[ ! "$force_p" =~ ^[Yy]$ ]] && return
        fi
    fi
    read -rp "  Iran Bind IP [0.0.0.0]: " lhost; lhost="${lhost:-0.0.0.0}"
    read -rp "  Foreign Target IP [127.0.0.1]: " thost; thost="${thost:-127.0.0.1}"
    read -rp "  Foreign Target Port/Range [${lport}]: " tport; tport="${tport:-$lport}"
    read -rp "  Rule Name [${proto}-${lport}]: " name; name="${name:-${proto}-${lport}}"
    name="${name//	/_}"

    printf "%s\t%s\t%s:%s\t%s:%s\n" "$name" "$proto" "$lhost" "$lport" "$thost" "$tport" >> "$FORWARDS_DB"
    fw_open_port "$ACTIVE_INSTANCE" "$proto" "$lport" "nexus:${ACTIVE_INSTANCE}:${name}"
    apply_forwards_live
}

delete_forward_rule() {
    [[ ! -s "$FORWARDS_DB" ]] && { echo -e "${C_YELLOW}No rules.${C_RESET}"; return; }
    print_forwards; echo ""
    local tot idx; tot="$(count_forwards)"
    read -rp "Rule # to DELETE [1-${tot}, or 'all']: " idx
    if [[ "$idx" == "all" ]]; then
        local n p l t
        while IFS=$'\t' read -r n p l t; do [[ -n "$n" ]] && fw_close_port "$ACTIVE_INSTANCE" "$p" "${l##*:}"; done < "$FORWARDS_DB"
        : > "$FORWARDS_DB"; apply_forwards_live; return
    fi
    if ! [[ "$idx" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > tot )); then
        echo -e "${C_RED}✖ Invalid #.${C_RESET}"; return
    fi
    local line n p l t
    line="$(sed -n "${idx}p" "$FORWARDS_DB")"
    IFS=$'\t' read -r n p l t <<< "$line"
    fw_close_port "$ACTIVE_INSTANCE" "$p" "${l##*:}"
    sed -i "${idx}d" "$FORWARDS_DB"
    apply_forwards_live
}

forwards_menu() {
    mkdir -p "$INSTANCE_DIR"; touch "$FORWARDS_DB"
    while true; do
        draw_banner
        print_forwards; echo ""
        echo -e "  ${C_GREEN}[1]${C_RESET} Add Forward Port (Auto Opens Firewall)"
        echo -e "  ${C_RED}[2]${C_RESET} Delete Forward Port (Auto Closes Firewall)"
        echo -e "  ${C_BLUE}[3]${C_RESET} Sync & Restart Service"
        echo -e "  ${C_DIM}[0]${C_RESET} Back"
        read -rp "$(echo -e "${C_CYAN}forwards ❯ ${C_RESET}")" fc
        case "$fc" in
            1) add_forward_rule; pause ;;
            2) delete_forward_rule; pause ;;
            3) apply_forwards_live; pause ;;
            0) return ;;
        esac
    done
}

# ==============================================================================
# [2] SETUP IRAN (EDGE) & [3] SETUP FOREIGN (CORE)
# ==============================================================================
# ==============================================================================
# [14] WARTIME ASYM-L3 & FOREIGN SPOOF IP MANAGER
# ==============================================================================
valid_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<< "$1"
    (( o1 <= 255 && o2 <= 255 && o3 <= 255 && o4 <= 255 ))
}

prompt_spoof_ips() {
    echo "" >&2
    echo -e "${C_YELLOW}Foreign Core Spoof Source IP(s) [Optional]:${C_RESET}" >&2
    echo -e "${C_DIM}  Leave empty (Enter) for normal non-spoofed mode, or enter 1 or more IPv4s separated by comma (e.g. 1.1.1.1,8.8.8.8).${C_RESET}" >&2
    local raw item valid=()
    while true; do
        read -rp "  Spoof Source IP(s) [Enter = none]: " raw
        raw="$(echo "$raw" | tr ',' ' ')"
        valid=()
        local bad=0
        for item in $raw; do
            if valid_ipv4 "$item"; then
                valid+=("$item")
            else
                echo -e "  ${C_RED}✖ Invalid IPv4: ${item}${C_RESET}" >&2
                bad=1
            fi
        done
        (( bad == 0 )) && break
    done
    echo "${valid[*]}"
}

emit_asym_l3_yaml() {
    local enabled="$1" tx="$2" rx="$3" txp="$4" rxp="$5" peer="$6" rot="$7" tbl="$8"
    shift 8
    local sp_ips=("$@")
    cat <<EOF
  asym_l3:
    enabled: ${enabled}
    tx_carrier: "${tx}"
    rx_carrier: "${rx}"
    tx_port: ${txp}
    rx_port: ${rxp}
    peer_ip: "${peer}"
    wire_mtu: 1360
    fec_data: 5
    fec_interleave: 2
    manage_nft: true
    nft_table: "${tbl}"
    spoof_rotate_pkts: ${rot}
EOF
    if (( ${#sp_ips[@]} > 0 )); then
        echo "    spoof_ips:"
        for ip in "${sp_ips[@]}"; do
            echo "      - \"${ip}\""
        done
    else
        echo "    spoof_ips: []"
    fi
}

update_asym_l3_in_config() {
    local block_file="$1"
    [[ ! -f "$CONFIG_FILE" ]] && return 1
    local role tmp_out
    role="$(get_instance_role "$ACTIVE_INSTANCE")"
    tmp_out="$(mktemp)"
    if grep -q '^  asym_l3:' "$CONFIG_FILE"; then
        awk -v bf="$block_file" '
            /^  asym_l3:/ {
                while ((getline line < bf) > 0) print line
                close(bf)
                skip = 1
                next
            }
            skip && /^    / { next }
            { skip = 0; print }
        ' "$CONFIG_FILE" > "$tmp_out"
    elif [[ "$role" == "edge" ]]; then
        awk -v bf="$block_file" '
            /^  port_hopping:/ {
                while ((getline line < bf) > 0) print line
                close(bf)
            }
            { print }
        ' "$CONFIG_FILE" > "$tmp_out"
    else
        awk -v bf="$block_file" '
            /^  failover:/ {
                while ((getline line < bf) > 0) print line
                close(bf)
            }
            { print }
        ' "$CONFIG_FILE" > "$tmp_out"
    fi
    mv "$tmp_out" "$CONFIG_FILE"
}


sync_asym_l3_protocol_pref() {
    local enable="$1"
    [[ ! -f "$CONFIG_FILE" ]] && return 0
    local tmp_out
    tmp_out="$(mktemp)"
    if [[ "$enable" == "true" ]]; then
        awk '
            /^(  )(enabled_protocols|prefer_protocols):/ {
                print
                print "    - \"asym-l3\""
                in_list = 1
                next
            }
            in_list && /^    - / {
                if ($0 ~ /"asym-l3"/) next
                print
                next
            }
            { in_list = 0; print }
        ' "$CONFIG_FILE" > "$tmp_out"
    else
        awk '
            /^(  )(enabled_protocols|prefer_protocols):/ {
                print
                in_list = 1
                next
            }
            in_list && /^    - / {
                if ($0 ~ /"asym-l3"/) next
                print
                next
            }
            { in_list = 0; print }
        ' "$CONFIG_FILE" > "$tmp_out"
    fi
    mv "$tmp_out" "$CONFIG_FILE"
}

safe_restart_service() {
    local svc="$1"
    [[ -z "$svc" || "$svc" == "none" ]] && return 0
    if ! timeout 15 systemctl restart "$svc"; then
        echo -e "${C_YELLOW}⚠ systemctl restart ${svc} timed out or failed; check: journalctl -u ${svc} -n 20${C_RESET}"
        return 1
    fi
    return 0
}

asym_l3_manager_menu() {
    [[ ! -f "$CONFIG_FILE" ]] && { echo -e "${C_RED}✖ No active tunnel configured.${C_RESET}"; return; }
    local role; role="$(get_instance_role "$ACTIVE_INSTANCE")"
    local tbl="nexus_asym_$(echo "$ACTIVE_INSTANCE" | tr '-' '_')"

    echo -e "${C_CYAN}${C_BOLD}── Wartime Asym-L3 & Foreign Spoof IP Manager [${ACTIVE_INSTANCE} | ${role}] ──${C_RESET}"
    if grep -q '^  asym_l3:' "$CONFIG_FILE"; then
        echo -e "${C_DIM}Current config:${C_RESET}"
        awk '/^  asym_l3:/{f=1} f{print "  " $0} f && !/^  asym_l3:/ && !/^    /{exit}' "$CONFIG_FILE" | head -n 18
        echo ""
    fi
    echo "  1) Enable / Configure Asym-L3 Split-Carrier (Carriers + Spoof IPs)"
    echo "  2) Quick-Edit Foreign Spoof IP(s) Only (Add / Replace / Clear)"
    echo "  3) Disable Asym-L3 (Revert cleanly to normal TCP/QUIC stack)"
    echo "  0) Back"
    read -rp "Select [0-3]: " ac
    local tmpb; tmpb="$(mktemp)"
    case "$ac" in
        1)
            local def_tx="sit41" def_rx="udp53" def_peer=""
            if [[ "$role" == "core" ]]; then
                def_tx="udp53"; def_rx="sit41"
                def_peer="$(awk '/edge_tls_addr:/{gsub(/"/,"",$2); sub(/:.*/,"",$2); print $2; exit}' "$CONFIG_FILE" 2>/dev/null || true)"
            fi
            read -rp "Remote Peer real IPv4 [${def_peer}]: " peer; peer="${peer:-$def_peer}"
            while ! valid_ipv4 "$peer"; do read -rp "Valid IPv4 required: " peer; done
            echo -e "${C_DIM}  Carriers: udp53 | tcpack | esp50 | sit41 | sctp132 | ah51 | udp123${C_RESET}"
            read -rp "TX Carrier (outgoing from THIS server) [${def_tx}]: " tx; tx="${tx:-$def_tx}"
            read -rp "RX Carrier (incoming to THIS server)   [${def_rx}]: " rx; rx="${rx:-$def_rx}"
            read -rp "TX Port (used by udp53/udp123/tcpack) [53530]: " txp; txp="${txp:-53530}"
            read -rp "RX Port (used by udp53/udp123/tcpack) [53530]: " rxp; rxp="${rxp:-53530}"
            local sp_str="" rot="48" sp_arr=()
            if [[ "$role" == "core" ]]; then
                sp_str="$(prompt_spoof_ips)"
                # shellcheck disable=SC2206
                sp_arr=($sp_str)
                if (( ${#sp_arr[@]} > 1 )); then
                    read -rp "Rotate Spoof IP every N packets [48]: " rot; rot="${rot:-48}"
                fi
            fi
            emit_asym_l3_yaml "true" "$tx" "$rx" "$txp" "$rxp" "$peer" "$rot" "$tbl" "${sp_arr[@]}" > "$tmpb"
            update_asym_l3_in_config "$tmpb"
            sync_asym_l3_protocol_pref "true"
            rm -f "$tmpb"
            install_systemd_templates
            local svc; svc="$(get_active_service)"
            safe_restart_service "$svc" && echo -e "${C_GREEN}✔ Asym-L3 saved & ${svc} restarted!${C_RESET}" || true
            ;;
        2)
            [[ "$role" != "core" ]] && { echo -e "${C_YELLOW}⚠ Spoof Source IPs are configured on Foreign (Core) instances.${C_RESET}"; rm -f "$tmpb"; return; }
            if ! grep -q '^  asym_l3:' "$CONFIG_FILE"; then
                echo -e "${C_YELLOW}⚠ Enable Asym-L3 via option [1] first.${C_RESET}"; rm -f "$tmpb"; return
            fi
            local sp_str rot="48" sp_arr=()
            sp_str="$(prompt_spoof_ips)"
            # shellcheck disable=SC2206
            sp_arr=($sp_str)
            if (( ${#sp_arr[@]} > 1 )); then
                read -rp "Rotate Spoof IP every N packets [48]: " rot; rot="${rot:-48}"
            fi
            {
                echo "    spoof_rotate_pkts: ${rot}"
                if (( ${#sp_arr[@]} > 0 )); then
                    echo "    spoof_ips:"
                    for ip in "${sp_arr[@]}"; do echo "      - \"${ip}\""; done
                else
                    echo "    spoof_ips: []"
                fi
            } > "$tmpb"
            local tmp_out; tmp_out="$(mktemp)"
            awk -v bf="$tmpb" '
                /^    spoof_rotate_pkts:/ { next }
                /^    spoof_ips:/ {
                    while ((getline line < bf) > 0) print line
                    close(bf)
                    in_sp = 1
                    next
                }
                in_sp && /^      -/ { next }
                { in_sp = 0; print }
            ' "$CONFIG_FILE" > "$tmp_out"
            mv "$tmp_out" "$CONFIG_FILE"
            rm -f "$tmpb"
            local svc; svc="$(get_active_service)"
            safe_restart_service "$svc" && echo -e "${C_GREEN}✔ Foreign spoof_ips updated (${#sp_arr[@]} IP(s)) & ${svc} restarted!${C_RESET}" || true
            ;;
        3)
            emit_asym_l3_yaml "false" "sit41" "udp53" "53530" "53530" "" "48" "$tbl" > "$tmpb"
            update_asym_l3_in_config "$tmpb"
            sync_asym_l3_protocol_pref "false"
            rm -f "$tmpb"
            nft delete table inet "$tbl" 2>/dev/null || true
            local svc; svc="$(get_active_service)"
            safe_restart_service "$svc" && echo -e "${C_GREEN}✔ Asym-L3 disabled & nftables cleaned.${C_RESET}" || true
            ;;
        *) rm -f "$tmpb" ;;
    esac
}

setup_edge_wizard() {
    echo -e "${C_CYAN}${C_BOLD}── Setup Iran Server (EDGE — REALITY Stealth Gate + XHTTP + Auto-FW) ──${C_RESET}"
    [[ ! -x "${BIN_DIR}/nexus-edge" ]] && (install_prebuilt_release || build_project)

    local def_name inst_in
    def_name="$(suggest_instance_name "edge")"
    read -rp "Instance Name [${def_name}] (e.g. default, de1, fi2): " inst_in
    inst_in="$(sanitize_name "${inst_in:-$def_name}")"
    [[ -z "$inst_in" ]] && inst_in="$def_name"
    if [[ -f "${INSTANCES_ROOT}/${inst_in}/config.yaml" ]]; then
        read -rp "Instance '${inst_in}' exists. Overwrite? (y/n) [n]: " ow
        [[ ! "$ow" =~ ^[Yy]$ ]] && return
        fw_close_instance "$inst_in"
    fi
    set_instance_vars "$inst_in"

    local def_psk def_tok def_tls def_quic def_dash def_fb="mirror.init7.net:443"
    def_psk="$(openssl rand -hex 32)"
    def_tok="$(openssl rand -hex 16)"
    def_tls="$(next_free_tls_port "$ACTIVE_INSTANCE")"
    def_quic="$(next_free_quic_port "$ACTIVE_INSTANCE")"
    def_dash="$(next_free_dash_port "$ACTIVE_INSTANCE")"

    if [[ -x "${BIN_DIR}/nexus-sni" ]]; then
        read -rp "Auto-scan cleanest underground SNI for REALITY Dest Fallback? (y/n) [y]: " sc_en
        sc_en="${sc_en:-y}"
        if [[ "$sc_en" =~ ^[Yy]$ ]]; then
            local best_sni
            best_sni="$("${BIN_DIR}/nexus-sni" -top 1 -timeout 3 -plain 2>/dev/null | head -n1 || true)"
            if [[ -n "$best_sni" ]]; then
                def_fb="${best_sni}:443"
                echo -e "  ${C_GREEN}✔ Cleanest REALITY Fallback Target found: ${def_fb}${C_RESET}"
            fi
        fi
    fi

    read -rp "Pre-Shared Key (PSK) [Enter for auto]: " psk; psk="${psk:-$def_psk}"
    if (( $(count_instances) > 0 )); then
        echo -e "  ${C_CYAN}ℹ Multi-Tunnel Mode: auto-picked free ports for '${ACTIVE_INSTANCE}' -> TLS=:${def_tls}, Dashboard=:${def_dash}${C_RESET}"
    fi
    read -rp "Stealth Gate TLS Listen [0.0.0.0:${def_tls}]: " tls_listen; tls_listen="${tls_listen:-0.0.0.0:${def_tls}}"
    local tls_port="${tls_listen##*:}"
    if is_port_busy tcp "$tls_port" "$ACTIVE_INSTANCE"; then
        echo -e "  ${C_RED}⚠ TCP port ${tls_port} is already in use by another tunnel/service!${C_RESET}"
        read -rp "  Enter a free TLS port [${def_tls}]: " retry_tls
        tls_port="${retry_tls:-$def_tls}"
        tls_listen="0.0.0.0:${tls_port}"
    fi
    read -rp "REALITY Dest Fallback (real HTTPS site for active probes) [${def_fb}]: " fb_addr; fb_addr="${fb_addr:-$def_fb}"

    local proto_str; proto_str="$(choose_protocols)"
    # shellcheck disable=SC2206
    local protos=($proto_str)

    local quic_listen="" quic_port=""
    if [[ " ${proto_str} " == *" quic-v2 "* ]]; then
        read -rp "QUIC UDP Listen Port [${def_quic}]: " quic_port; quic_port="${quic_port:-$def_quic}"
        quic_listen="0.0.0.0:${quic_port}"
    fi

    local asym_en="false" asym_tx="sit41" asym_rx="udp53" asym_txp="53530" asym_rxp="53530" asym_peer=""
    read -rp "Enable Wartime Asym-L3 Layer (Iran non-spoof <-> Foreign spoof)? (y/n) [n]: " a_yn
    if [[ "$a_yn" =~ ^[Yy]$ ]]; then
        asym_en="true"
        read -rp "  Foreign (Core) real IPv4 for uplink replies: " asym_peer
        while ! valid_ipv4 "$asym_peer"; do read -rp "  Valid Foreign IPv4 required: " asym_peer; done
        read -rp "  Iran TX Carrier (upload)   [sit41]  (sit41/esp50/tcpack): " asym_tx; asym_tx="${asym_tx:-sit41}"
        read -rp "  Iran RX Carrier (download) [udp53]  (udp53/tcpack/esp50/sctp132): " asym_rx; asym_rx="${asym_rx:-udp53}"
        read -rp "  Iran RX Port [53530]: " asym_rxp; asym_rxp="${asym_rxp:-53530}"
    fi

    read -rp "Local Dashboard Port [${def_dash}]: " dash_port; dash_port="${dash_port:-$def_dash}"
    read -rp "Dashboard Token [Enter for auto]: " dash_tok; dash_tok="${dash_tok:-$def_tok}"

    mkdir -p "$INSTANCE_DIR" "$CERT_DIR" "$CACHE_DIR"
    touch "$FORWARDS_DB" "$FW_PORTS_DB"
    [[ ! -f "${CERT_DIR}/server.crt" ]] && generate_cert "${fb_addr%%:*}"

    {
        cat <<EOF
role: "edge"
instance: "${ACTIVE_INSTANCE}"
psk: "${psk}"
cache_dir: "${CACHE_DIR}"
auto_tune: true

dashboard:
  enabled: true
  listen: "127.0.0.1:${dash_port}"
  auth_token: "${dash_tok}"

edge:
  tls_listen: "${tls_listen}"
  quic_listen: "${quic_listen}"
  fallback_addr: "${fb_addr}"
  mimic_cert: true
  auto_firewall: true
  allowed_fallback_snis:
    - "${fb_addr%%:*}"
  cert_file: "${CERT_DIR}/server.crt"
  key_file: "${CERT_DIR}/server.key"
  quic_packet_size: 1200
  idle_rotate_min: 20
  relay_idle_min: 120
  prefer_protocols:
EOF
        yaml_list "    " "${protos[@]}"
        emit_asym_l3_yaml "$asym_en" "$asym_tx" "$asym_rx" "$asym_txp" "$asym_rxp" "$asym_peer" "48" "nexus_asym_$(echo "$ACTIVE_INSTANCE" | tr '-' '_')"
        cat <<EOF
  port_hopping:
    enabled: false
    start_port: 20000
    end_port: 24999
    interval_sec: 45
    nft_table: "${NFT_TABLE}"
  # --- BEGIN_FORWARDS ---
  forwards: []
  # --- END_FORWARDS ---
EOF
    } > "$CONFIG_FILE"

    echo -e "${C_BLUE}▶ Opening required ports in active firewall...${C_RESET}"
    fw_open_port "$ACTIVE_INSTANCE" "tcp" "$tls_port" "nexus:${ACTIVE_INSTANCE}:tls"
    [[ -n "$quic_port" ]] && fw_open_port "$ACTIVE_INSTANCE" "udp" "$quic_port" "nexus:${ACTIVE_INSTANCE}:quic"

    read -rp "Add forward ports now? (y/n) [y]: " an; an="${an:-y}"
    while [[ "$an" =~ ^[Yy]$ ]]; do
        add_forward_rule
        read -rp "Add another forward port? (y/n) [n]: " an; an="${an:-n}"
    done
    sync_forwards_to_yaml

    echo "$ACTIVE_INSTANCE" > "$ACTIVE_INST_FILE"
    install_systemd_templates
    systemctl disable --now "nexus-core@${ACTIVE_INSTANCE}" 2>/dev/null || true
    systemctl enable "nexus-edge@${ACTIVE_INSTANCE}" >/dev/null 2>&1 || true
    systemctl restart "nexus-edge@${ACTIVE_INSTANCE}"
    sleep 1
    if systemctl is-active --quiet "nexus-edge@${ACTIVE_INSTANCE}"; then
        echo -e "${C_GREEN}✔ nexus-edge@${ACTIVE_INSTANCE} is RUNNING on ${tls_listen}!${C_RESET}"
    else
        echo -e "${C_RED}✖ nexus-edge@${ACTIVE_INSTANCE} failed to start! Recent logs:${C_RESET}"
        journalctl -u "nexus-edge@${ACTIVE_INSTANCE}" -n 15 --no-pager || true
    fi

    echo ""
    echo -e "${C_YELLOW}★ CREDENTIALS FOR FOREIGN (CORE) SERVER [${ACTIVE_INSTANCE}]:${C_RESET}"
    echo -e "  PSK:             ${C_GREEN}${psk}${C_RESET}"
    echo -e "  TLS Port:        ${C_CYAN}${tls_port}${C_RESET}"
    echo -e "  REALITY Dest:    ${C_GREEN}${fb_addr}${C_RESET} (use ${fb_addr%%:*} as SNI on Core!)"
    [[ -n "$quic_port" ]] && echo -e "  QUIC Port:       ${C_CYAN}${quic_port}${C_RESET}"
    echo -e "  Protocols:       ${C_GREEN}${proto_str}${C_RESET}"
    echo -e "  Dashboard:       ${C_CYAN}127.0.0.1:${dash_port} (Token: ${dash_tok})${C_RESET}"
}

setup_core_wizard() {
    echo -e "${C_CYAN}${C_BOLD}── Setup Foreign Server (CORE — Modern Anti-DPI Dialer) ──${C_RESET}"
    [[ ! -x "${BIN_DIR}/nexus-core" ]] && (install_prebuilt_release || build_project)

    local def_name inst_in
    def_name="$(suggest_instance_name "core")"
    read -rp "Instance Name [${def_name}] (e.g. default, iran1, iran2): " inst_in
    inst_in="$(sanitize_name "${inst_in:-$def_name}")"
    [[ -z "$inst_in" ]] && inst_in="$def_name"
    if [[ -f "${INSTANCES_ROOT}/${inst_in}/config.yaml" ]]; then
        read -rp "Instance '${inst_in}' exists. Overwrite? (y/n) [n]: " ow
        [[ ! "$ow" =~ ^[Yy]$ ]] && return
    fi
    set_instance_vars "$inst_in"

    local def_tok def_dash iran_ip psk tls_port quic_port
    def_tok="$(openssl rand -hex 16)"
    def_dash="$(next_free_dash_port "$ACTIVE_INSTANCE")"

    read -rp "Iran (Edge) Server IP: " iran_ip
    while [[ -z "$iran_ip" ]]; do read -rp "Iran IP required: " iran_ip; done
    read -rp "Pre-Shared Key (exact match with Edge): " psk
    while [[ -z "$psk" ]]; do read -rp "PSK required: " psk; done
    read -rp "Edge TLS Port [443]: " tls_port; tls_port="${tls_port:-443}"

    local proto_str; proto_str="$(choose_protocols)"
    # shellcheck disable=SC2206
    local protos=($proto_str)

    quic_port="4443"
    if [[ " ${proto_str} " == *" quic-v2 "* ]]; then
        read -rp "Edge QUIC UDP Port [4443]: " quic_port; quic_port="${quic_port:-4443}"
    fi

    local snis=("mirror.init7.net" "ftp.fau.de" "ftp.nluug.nl")
    if [[ -x "${BIN_DIR}/nexus-sni" ]]; then
        read -rp "Auto-scan top 3 underground TLS 1.3 + H2 SNIs now? (y/n) [y]: " sc_en
        sc_en="${sc_en:-y}"
        if [[ "$sc_en" =~ ^[Yy]$ ]]; then
            local found=() line
            while read -r line; do
                [[ -n "$line" ]] && found+=("$line")
            done <<< "$("${BIN_DIR}/nexus-sni" -top 3 -timeout 3 -plain 2>/dev/null || true)"
            if (( ${#found[@]} > 0 )); then
                snis=("${found[@]}")
                echo -e "  ${C_GREEN}✔ Selected clean underground SNIs: ${snis[*]}${C_RESET}"
            fi
        else
            read -rp "Primary SNI [${snis[0]}]: " custom_sni
            [[ -n "$custom_sni" ]] && snis=("$custom_sni" "ftp.fau.de" "ftp.nluug.nl")
        fi
    fi

    read -rp "Enable TLS ClientHello Fragmentation (Anti-DPI SNI Split)? (y/n) [y]: " fr_en
    fr_en="${fr_en:-y}"
    local frag_bool="true"
    [[ "$fr_en" =~ ^[Nn]$ ]] && frag_bool="false"

    local asym_en="false" asym_tx="udp53" asym_rx="sit41" asym_txp="53530" asym_rxp="53530" asym_rot="48" asym_spoof_arr=()
    read -rp "Enable Wartime Asym-L3 Layer (Foreign Spoof-TX -> Iran)? (y/n) [n]: " a_yn
    if [[ "$a_yn" =~ ^[Yy]$ ]]; then
        asym_en="true"
        read -rp "  Foreign TX Carrier (download to Iran) [udp53] (udp53/tcpack/esp50/sctp132): " asym_tx; asym_tx="${asym_tx:-udp53}"
        read -rp "  Foreign TX Port [53530]: " asym_txp; asym_txp="${asym_txp:-53530}"
        read -rp "  Foreign RX Carrier (upload from Iran) [sit41] (sit41/esp50/tcpack): " asym_rx; asym_rx="${asym_rx:-sit41}"
        local sp_str; sp_str="$(prompt_spoof_ips)"
        # shellcheck disable=SC2206
        asym_spoof_arr=($sp_str)
        if (( ${#asym_spoof_arr[@]} > 1 )); then
            read -rp "  Rotate Spoof IP every N packets [48]: " asym_rot; asym_rot="${asym_rot:-48}"
        fi
    fi

    read -rp "Local Dashboard Port [${def_dash}]: " dash_port; dash_port="${dash_port:-$def_dash}"
    read -rp "Dashboard Token [Enter for auto]: " dash_tok; dash_tok="${dash_tok:-$def_tok}"

    mkdir -p "$INSTANCE_DIR" "$CACHE_DIR"
    {
        cat <<EOF
role: "core"
instance: "${ACTIVE_INSTANCE}"
psk: "${psk}"
cache_dir: "${CACHE_DIR}"
auto_tune: true

dashboard:
  enabled: true
  listen: "127.0.0.1:${dash_port}"
  auth_token: "${dash_tok}"

core:
  edge_tls_addr: "${iran_ip}:${tls_port}"
  edge_quic_addr: "${iran_ip}:${quic_port}"
  tls_fragment: ${frag_bool}
  quic_packet_size: 1200
  relay_idle_min: 120
  udp_strict_source_ip: true
  enabled_protocols:
EOF
        yaml_list "    " "${protos[@]}"
        echo "  prefer_protocols:"
        yaml_list "    " "${protos[@]}"
        echo "  sni_pool:"
        yaml_list "    " "${snis[@]}"
        cat <<EOF
  direct:
    pool_size: 0
    idle_rotate_min: 20
  xhttp:
    h2_conns: 0
    idle_streams: 0
    path: ""
EOF
        emit_asym_l3_yaml "$asym_en" "$asym_tx" "$asym_rx" "$asym_txp" "$asym_rxp" "$iran_ip" "$asym_rot" "nexus_asym_$(echo "$ACTIVE_INSTANCE" | tr '-' '_')" "${asym_spoof_arr[@]}"
        cat <<EOF
  failover:
    probe_interval_sec: 6
    fail_threshold: 3
    recover_checks: 2
    base_hold_sec: 10
    max_hold_sec: 120
EOF
    } > "$CONFIG_FILE"

    echo "$ACTIVE_INSTANCE" > "$ACTIVE_INST_FILE"
    install_systemd_templates
    systemctl disable --now "nexus-edge@${ACTIVE_INSTANCE}" 2>/dev/null || true
    systemctl enable "nexus-core@${ACTIVE_INSTANCE}" >/dev/null 2>&1 || true
    systemctl restart "nexus-core@${ACTIVE_INSTANCE}"
    sleep 1
    if systemctl is-active --quiet "nexus-core@${ACTIVE_INSTANCE}"; then
        echo -e "${C_GREEN}✔ nexus-core@${ACTIVE_INSTANCE} is RUNNING -> ${iran_ip}:${tls_port} (${proto_str})${C_RESET}"
    else
        echo -e "${C_RED}✖ nexus-core@${ACTIVE_INSTANCE} failed to start! Recent logs:${C_RESET}"
        journalctl -u "nexus-core@${ACTIVE_INSTANCE}" -n 15 --no-pager || true
    fi
}

# ==============================================================================
# MULTI-TUNNEL & SINGLE-TUNNEL DELETE
# ==============================================================================
print_instances_table() {
    printf "  ${C_BOLD}%-3s %-15s %-6s %-10s %-22s %-5s %-16s${C_RESET}\n" "#" "INSTANCE" "ROLE" "STATUS" "ENDPOINT" "FWDS" "DASHBOARD"
    echo "  ────────────────────────────────────────────────────────────────────────────────"
    local insts; insts="$(list_instances)"
    [[ -z "$insts" ]] && { echo -e "  ${C_DIM}(no tunnels configured)${C_RESET}"; return 1; }
    local i=1 name
    while read -r name; do
        [[ -z "$name" ]] && continue
        local r s st ep fw dp mark=" "
        r="$(get_instance_role "$name")"
        s="$(get_active_service "$name")"
        ep="$(get_instance_endpoint "$name")"
        fw="$(count_forwards "${INSTANCES_ROOT}/${name}/forwards.tsv")"
        if [[ "$s" != "none" ]] && systemctl is-active --quiet "$s" 2>/dev/null; then
            st="${C_GREEN}RUNNING${C_RESET}"
        else
            st="${C_RED}STOPPED${C_RESET}"
        fi
        dp="$(awk '/^dashboard:/{f=1;next} /^[^ ]/{f=0} f && /listen:/{gsub(/"/,"",$2); print $2; exit}' "${INSTANCES_ROOT}/${name}/config.yaml" 2>/dev/null || echo "-")"
        [[ "$name" == "$ACTIVE_INSTANCE" ]] && mark="*"
        printf "  ${C_CYAN}%-2d${C_YELLOW}%s${C_RESET} %-14s %-6s %-19b %-22s %-5s %-16s\n" "$i" "$mark" "$name" "${r:-none}" "$st" "$ep" "$fw" "$dp"
        ((i++))
    done <<< "$insts"
    return 0
}

delete_single_tunnel() {
    echo -e "${C_RED}${C_BOLD}── Delete a Single Tunnel (Leaves All Other Tunnels Untouched) ──${C_RESET}"
    print_instances_table || return
    echo ""
    local names=() n
    while read -r n; do [[ -n "$n" ]] && names+=("$n"); done <<< "$(list_instances)"
    read -rp "Tunnel # [1-${#names[@]}] or name to DELETE (0 cancel): " sel
    [[ -z "$sel" || "$sel" == "0" ]] && return

    local del=""
    if [[ "$sel" =~ ^[0-9]+$ ]] && (( sel >= 1 && sel <= ${#names[@]} )); then
        del="${names[$((sel - 1))]}"
    else
        del="$(sanitize_name "$sel")"
    fi
    [[ -z "$del" || ! -d "${INSTANCES_ROOT}/${del}" ]] && { echo -e "${C_RED}✖ Not found.${C_RESET}"; return; }

    read -rp "Type '${del}' to confirm deletion: " cnf
    [[ "$cnf" != "$del" ]] && { echo -e "${C_YELLOW}Cancelled.${C_RESET}"; return; }

    systemctl disable --now "nexus-edge@${del}" "nexus-core@${del}" 2>/dev/null || true
    [[ "$del" == "default" ]] && systemctl disable --now nexus-edge nexus-core 2>/dev/null || true
    systemctl reset-failed "nexus-edge@${del}" "nexus-core@${del}" 2>/dev/null || true
    fw_close_instance "$del"
    nft delete table inet "nexus_$(echo "$del" | tr '-' '_')" 2>/dev/null || true
    nft delete table inet "nexus_asym_$(echo "$del" | tr '-' '_')" 2>/dev/null || true
    if [[ "$(fw_detect)" == "ufw" ]]; then
        ufw status numbered 2>/dev/null | awk -v tag="nexus:${del}:auto" 'index($0, tag){gsub(/[^0-9]/,"",$1); print $1}' | sort -rn | while read -r rnum; do
            [[ -n "$rnum" ]] && yes | ufw delete "$rnum" >/dev/null 2>&1 || true
        done
    fi
    rm -f "/etc/cron.d/nexus-restart-${del}"
    rm -rf "${INSTANCES_ROOT}/${del}" "${CACHE_ROOT}/${del}"

    local next; next="$(list_instances | head -n1 || true)"
    echo "${next:-default}" > "$ACTIVE_INST_FILE"
    [[ -n "$next" ]] && install_systemd_templates
    load_instance_vars
    echo -e "${C_GREEN}✔ Tunnel '${del}' completely removed.${C_RESET}"
}

multi_tunnel_menu() {
    while true; do
        draw_banner
        print_instances_table || true
        echo ""
        echo -e "  ${C_GREEN}[1]${C_RESET} Switch Active Tunnel"
        echo -e "  ${C_CYAN}[2]${C_RESET} Add New Iran (Edge) Tunnel"
        echo -e "  ${C_CYAN}[3]${C_RESET} Add New Foreign (Core) Tunnel"
        echo -e "  ${C_RED}[4]${C_RESET} Delete a Single Tunnel"
        echo -e "  ${C_BLUE}[5]${C_RESET} Restart ALL Tunnels"
        echo -e "  ${C_GREEN}[6]${C_RESET} Live Status of ALL Tunnels (Health & Active Protocol)"
        echo -e "  ${C_DIM}[0]${C_RESET} Back"
        read -rp "$(echo -e "${C_CYAN}tunnels ❯ ${C_RESET}")" ch
        case "$ch" in
            1)
                local names=() n
                while read -r n; do [[ -n "$n" ]] && names+=("$n"); done <<< "$(list_instances)"
                (( ${#names[@]} == 0 )) && { pause; continue; }
                read -rp "Select # [1-${#names[@]}] or name: " t
                local p=""
                if [[ "$t" =~ ^[0-9]+$ ]] && (( t >= 1 && t <= ${#names[@]} )); then p="${names[$((t - 1))]}"; else p="$(sanitize_name "$t")"; fi
                if [[ -n "$p" && -d "${INSTANCES_ROOT}/${p}" ]]; then
                    echo "$p" > "$ACTIVE_INST_FILE"; load_instance_vars
                    echo -e "${C_GREEN}✔ Active tunnel: ${p}${C_RESET}"
                else
                    echo -e "${C_RED}✖ Not found.${C_RESET}"
                fi
                pause
                ;;
            2) setup_edge_wizard; pause ;;
            3) setup_core_wizard; pause ;;
            4) delete_single_tunnel; pause ;;
            5)
                local nm svc
                while read -r nm; do
                    [[ -z "$nm" ]] && continue
                    svc="$(get_active_service "$nm")"
                    [[ "$svc" != "none" ]] && timeout 15 systemctl restart "$svc" 2>/dev/null && echo -e "  ${C_GREEN}✔ Restarted ${svc}${C_RESET}" || true
                done <<< "$(list_instances)"
                pause
                ;;
            6)
                local saved="$ACTIVE_INSTANCE" nm
                while read -r nm; do
                    [[ -z "$nm" ]] && continue
                    set_instance_vars "$nm"
                    show_live_status
                    echo ""
                done <<< "$(list_instances)"
                set_instance_vars "$saved"
                pause
                ;;
            0) return ;;
        esac
    done
}

# ==============================================================================
# [7] LIVE STATUS, [9] BENCHMARK, [12] SERVICE/LOGS/DASH/TESTS, [13] UNINSTALL
# ==============================================================================
show_live_status() {
    echo -e "${C_CYAN}${C_BOLD}── Live Failover Health & Active Protocol [${ACTIVE_INSTANCE}] ──${C_RESET}"
    local json
    if ! json="$(api_call GET /api/status)"; then
        echo -e "${C_RED}✖ Cannot reach Nexus API (${DASHBOARD_URL}). Is the service running?${C_RESET}"
        return
    fi
    if command -v jq >/dev/null 2>&1; then
        echo -e "Version:         ${C_CYAN}$(echo "$json" | jq -r '.version // "v5.0.0"')${C_RESET}"
        echo -e "Role / Instance: ${C_YELLOW}$(echo "$json" | jq -r '.role') [${ACTIVE_INSTANCE}]${C_RESET}"
        echo -e "Active Protocol: ${C_GREEN}${C_BOLD}$(echo "$json" | jq -r '.active_protocol')${C_RESET}"
        echo -e "Active Flows:    TCP=${C_CYAN}$(echo "$json" | jq -r '.active_tcp // 0')${C_RESET} | UDP=${C_CYAN}$(echo "$json" | jq -r '.active_udp // 0')${C_RESET} | DPI Probes Blocked=${C_YELLOW}$(echo "$json" | jq -r '.probes_blocked // 0')${C_RESET}"
        echo ""
        printf "  ${C_BOLD}%-13s %-10s %-7s %-10s %-10s %-9s %-6s %-24s${C_RESET}\n" "PROTOCOL" "STATE" "LANES" "RTT(ms)" "JITTER" "FAIL(%)" "FLAPS" "LAST ERROR"
        echo "  ─────────────────────────────────────────────────────────────────────────────────────────"
        echo "$json" | jq -r '.protocols // [] | .[] | [.protocol, .state, (.live_lanes|tostring), (.rtt_ms|tostring), (.jitter_ms|tostring), ((.probe_fail_pct // 0)|tostring), (.flaps|tostring), (.last_error // "-")] | @tsv' \
            | while IFS=$'\t' read -r p st ln rtt jit loss fl err; do
                printf "  %-13s %-10s %-7s %-10.1f %-10.2f %-9.2f %-6s %-24s\n" "$p" "$st" "$ln" "$rtt" "$jit" "$loss" "$fl" "$err"
            done
    else
        echo "$json"
    fi
}

benchmark_menu() {
    echo -e "${C_CYAN}${C_BOLD}── Speedtest, Loaded Download/Upload Ping & UDP Jitter Benchmark ──${C_RESET}"
    echo "  1) Start Benchmark SINK on this server (run on Foreign Core: TCP :9001 / UDP :9002)"
    echo "  2) Run Full Speedtest + Loaded Ping + UDP Jitter against Edge IP"
    echo "  0) Back"
    read -rp "Select [0-2]: " bc
    case "$bc" in
        1)
            echo -e "${C_YELLOW}▶ Starting nexus-bench sink on TCP :9001 & UDP :9002 (Ctrl+C to stop)...${C_RESET}"
            "${BIN_DIR}/nexus-bench" sink -tcp :9001 -udp :9002 || true
            ;;
        2)
            read -rp "Edge TCP IP:Port (e.g. 1.2.3.4:9001): " ta
            [[ -z "$ta" ]] && return
            read -rp "Edge UDP IP:Port (optional, e.g. 1.2.3.4:9002): " ua
            if [[ -n "$ua" ]]; then
                "${BIN_DIR}/nexus-bench" run -addr "$ta" -udp "$ua" -conns 6 -dur 12s || true
            else
                "${BIN_DIR}/nexus-bench" run -addr "$ta" -conns 6 -dur 12s || true
            fi
            ;;
    esac
}

service_tools_menu() {
    local svc; svc="$(get_active_service)"
    echo -e "${C_CYAN}${C_BOLD}── Service, Logs, Config, Dashboard & Go Tests [${ACTIVE_INSTANCE} -> ${svc}] ──${C_RESET}"
    echo "  1) Start    2) Stop    3) Restart    4) Status"
    echo "  5) Live Logs (journalctl -f)"
    echo "  6) Edit config.yaml (${CONFIG_FILE})"
    echo "  7) Show Web Dashboard SSH Tunnel & URL"
    echo "  8) Run Full Go Vet & Concurrency Race Tests (go test -race ./...)"
    echo "  0) Back"
    read -rp "Select [0-8]: " sc
    case "$sc" in
        1) [[ "$svc" != "none" ]] && systemctl start "$svc" && echo -e "${C_GREEN}✔ Started.${C_RESET}" ;;
        2) [[ "$svc" != "none" ]] && systemctl stop "$svc" && echo -e "${C_YELLOW}✔ Stopped.${C_RESET}" ;;
        3) safe_restart_service "$svc" && echo -e "${C_GREEN}✔ Restarted.${C_RESET}" || true ;;
        4) [[ "$svc" != "none" ]] && systemctl status "$svc" --no-pager || true ;;
        5) [[ "$svc" != "none" ]] && journalctl -u "$svc" -f -n 40 --no-pager || true ;;
        6) ${EDITOR:-nano} "$CONFIG_FILE" ;;
        7)
            local tok port ip
            tok="$(get_dashboard_token)"
            port="${DASHBOARD_URL##*:}"
            ip="$(curl -s4 --max-time 4 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
            echo -e "  SSH Tunnel: ${C_YELLOW}ssh -L ${port}:127.0.0.1:${port} root@${ip}${C_RESET}"
            echo -e "  URL:        ${C_GREEN}http://127.0.0.1:${port}/?token=${tok}${C_RESET}"
            ;;
        8)
            export PATH="/usr/local/go/bin:$PATH"
            cd "$INSTALL_DIR"
            go vet ./...
            go test -v -race -count=1 ./...
            echo -e "${C_GREEN}✔ All ${VERSION} tests PASSED!${C_RESET}"
            ;;
    esac
}

uninstall_all() {
    echo -e "${C_RED}${C_BOLD}⚠ COMPLETE UNINSTALL (ALL TUNNELS + 100% OS/FIREWALL/KERNEL REVERT)${C_RESET}"
    read -rp "Type 'yes' to remove EVERYTHING and restore system defaults: " ans
    [[ "$ans" != "yes" ]] && return

    local name unit tbl
    while read -r name; do
        [[ -z "$name" ]] && continue
        systemctl disable --now "nexus-edge@${name}" "nexus-core@${name}" 2>/dev/null || true
        fw_close_instance "$name"
    done <<< "$(list_instances)"
    if [[ "$(fw_detect)" == "ufw" ]]; then
        ufw status numbered 2>/dev/null | awk '/nexus:.*:auto/{gsub(/[^0-9]/,"",$1); print $1}' | sort -rn | while read -r rnum; do
            [[ -n "$rnum" ]] && yes | ufw delete "$rnum" >/dev/null 2>&1 || true
        done
    fi

    while read -r unit; do
        [[ -z "$unit" ]] && continue
        systemctl disable --now "$unit" 2>/dev/null || true
    done <<< "$(systemctl list-units --all --no-legend 'nexus-*' 2>/dev/null | awk '{print $1}')"
    systemctl disable --now nexus-edge nexus-core 2>/dev/null || true
    rm -f /etc/systemd/system/multi-user.target.wants/nexus-*.service \
          /etc/systemd/system/nexus-edge.service /etc/systemd/system/nexus-core.service \
          /etc/systemd/system/nexus-edge@.service /etc/systemd/system/nexus-core@.service
    systemctl daemon-reload
    systemctl reset-failed 2>/dev/null || true

    if command -v nft >/dev/null 2>&1; then
        while read -r tbl; do
            [[ -n "$tbl" ]] && nft delete table inet "$tbl" 2>/dev/null || true
        done <<< "$(nft list tables inet 2>/dev/null | awk '$2 == "inet" && $3 ~ /^nexus_/ {print $3}')"
    fi
    rm -f /etc/cron.d/nexus-*
    restore_kernel_defaults

    if [[ -f /etc/profile ]]; then
        sed -i '/# nexus-tunnel-go-path$/d' /etc/profile 2>/dev/null || true
        sed -i '/^export PATH=\$PATH:\/usr\/local\/go\/bin$/d' /etc/profile 2>/dev/null || true
    fi

    rm -rf "$INSTALL_DIR" "$CONFIG_ROOT" "$VAR_ROOT"
    rm -f "${BIN_DIR}/nexus-edge" "${BIN_DIR}/nexus-core" "${BIN_DIR}/nexus-bench" "${BIN_DIR}/nexus-sni" "${BIN_DIR}/nexus-stress" "${BIN_DIR}/nexus"
    echo -e "${C_GREEN}✔ Nexus Tunnel completely uninstalled and 100% of OS settings reverted.${C_RESET}"
    exit 0
}

draw_banner() {
    load_instance_vars
    clear
    local svc st bbr fw tot run fwds qdisc_live
    svc="$(get_active_service)"
    tot="$(count_instances)"
    run="$(count_running_instances)"
    fwds="$(count_forwards)"
    if [[ "$svc" != "none" ]] && systemctl is-active --quiet "$svc" 2>/dev/null; then
        st="${C_GREEN}● RUNNING${C_RESET} (${svc})"
    elif [[ "$svc" != "none" ]]; then
        st="${C_RED}● STOPPED${C_RESET} (${svc})"
    else
        st="${C_DIM}○ NOT CONFIGURED${C_RESET}"
    fi
    local def_if; def_if="$(ip route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    if [[ -n "$def_if" ]]; then
        qdisc_live="$(tc qdisc show dev "$def_if" 2>/dev/null | awk 'NR==1 {print $2}' || echo default)"
    else
        qdisc_live="$(tc qdisc show 2>/dev/null | awk 'NR==1 {print $2}' || echo default)"
    fi
    [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)" == "bbr" ]] && bbr="${C_GREEN}BBR+${qdisc_live}${C_RESET}" || bbr="${C_YELLOW}DEFAULT${C_RESET}"
    local fn; fn="$(fw_detect)"
    [[ "$fn" != "none" ]] && fw="${C_GREEN}${fn^^} AUTO${C_RESET}" || fw="${C_DIM}OFF${C_RESET}"

    echo -e "${C_CYAN}╔════════════════════════════════════════════════════════════════════════════╗${C_RESET}"
    echo -e "${C_CYAN}║${C_RESET}  ${C_BOLD}${C_WHITE}⚡ NEXUS TUNNEL ${VERSION}${C_RESET}  ${C_DIM}— Mux-Free REALITY-Direct + Native XHTTP-H2 + SNI${C_RESET}  ${C_CYAN}║${C_RESET}"
    echo -e "${C_CYAN}╠════════════════════════════════════════════════════════════════════════════╣${C_RESET}"
    echo -e "${C_CYAN}║${C_RESET}  Active: ${C_BOLD}${C_YELLOW}${ACTIVE_INSTANCE}${C_RESET}  |  Tunnels: ${C_GREEN}${run}${C_RESET}/${tot}  |  Forwards: ${C_CYAN}${fwds}${C_RESET}"
    echo -e "${C_CYAN}║${C_RESET}  Status: ${st}"
    echo -e "${C_CYAN}║${C_RESET}  Kernel: ${bbr}  |  Firewall: ${fw}"
    echo -e "${C_CYAN}╚════════════════════════════════════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

main_menu() {
    require_root
    while true; do
        draw_banner
        echo -e "  ${C_CYAN}[1]${C_RESET}  Install / Update Nexus Tunnel (${VERSION} — Pre-built Binary / SSH Deploy)"
        echo -e "  ${C_CYAN}[2]${C_RESET}  Setup ${C_BOLD}Iran Server (Edge)${C_RESET} — REALITY Fallback + Auto-Port + Auto-FW"
        echo -e "  ${C_CYAN}[3]${C_RESET}  Setup ${C_BOLD}Foreign Server (Core)${C_RESET} — Mux-Free REALITY-Direct + XHTTP-H2 + SNI"
        echo -e "  ${C_CYAN}[4]${C_RESET}  Multi-Tunnel Manager (Switch / Add / Restart All)"
        echo -e "  ${C_RED}[5]${C_RESET}  Delete a Single Tunnel (Clean Remove + Close Its Ports)"
        echo -e "  ${C_CYAN}[6]${C_RESET}  Manage Forward Ports (TCP / UDP / Both — Auto-FW)"
        echo -e "  ${C_DIM}────────────────────────────────────────────────────────────────────────${C_RESET}"
        echo -e "  ${C_GREEN}[7]${C_RESET}  Live Status, Failover Health & Active Protocol Report"
        echo -e "  ${C_YELLOW}[8]${C_RESET}  ${C_BOLD}Underground SNI Scanner${C_RESET} (Test 40+ Clean TLS1.3+H2 SNIs & Auto-Apply)"
        echo -e "  ${C_GREEN}[9]${C_RESET}  Speedtest, Loaded Download/Upload Ping & UDP Jitter Benchmark"
        echo -e "  ${C_GREEN}[10]${C_RESET} Anti-Bufferbloat Kernel & Auto CAKE Bandwidth Calibrator (BBR + CAKE)"
        echo -e "  ${C_YELLOW}[11]${C_RESET} OpenVPN Wi-Fi MTU Auto-Fixer (Fixes 'Connects on Wi-Fi, No Data')"
        echo -e "  ${C_GREEN}[12]${C_RESET} Service Control, Logs, Config, Web Dashboard & Go Tests"
        echo -e "  ${C_RED}[13]${C_RESET} Complete Uninstall (ALL Tunnels + 100% OS/FW/Kernel Revert)"
        echo -e "  ${C_YELLOW}[14]${C_RESET} ${C_BOLD}Wartime Asym-L3 & Foreign Spoof IP Manager${C_RESET} (Edit Spoof IPs / Carriers)"
        echo -e "  ${C_DIM}[0]${C_RESET}  Exit"
        echo ""
        read -rp "$(echo -e "${C_BOLD}${C_CYAN}nexus[${ACTIVE_INSTANCE}] ❯ ${C_RESET}")" ch
        echo ""
        case "$ch" in
            1)  install_or_update_menu; pause ;;
            2)  setup_edge_wizard; pause ;;
            3)  setup_core_wizard; pause ;;
            4)  multi_tunnel_menu ;;
            5)  delete_single_tunnel; pause ;;
            6)  forwards_menu ;;
            7)  show_live_status; pause ;;
            8)  sni_scanner_menu; pause ;;
            9)  benchmark_menu; pause ;;
            10) optimize_kernel_menu; pause ;;
            11) openvpn_wifi_fixer; pause ;;
            12) service_tools_menu; pause ;;
            13) uninstall_all ;;
            14) asym_l3_manager_menu; pause ;;
            0)  echo -e "${C_CYAN}Goodbye!${C_RESET}"; exit 0 ;;
            *)  echo -e "${C_RED}Invalid option.${C_RESET}"; sleep 1 ;;
        esac
    done
}

main_menu
