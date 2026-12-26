# Airgosbx dev2 — L5 Three-Tier Host Environment Check & Prioritized Doctor (P5/S5.3, #49, #09, D-3)
# Guarantees:
# - `agsbx check [basic|local|full]` defaults to `local` with strictly ZERO external network requests.
# - Read-only: never creates deployment directories, never installs packages (D-3), never mutates host.
# - Parallel external probes in `basic`/`full` run with stripped env (#12), closed lock FDs (8>&- 9>&-),
#   bounded timeout, and explicit `agsbx_proc_wait_pids` (redline #09: zero bare `wait`).
# - External diagnostic failures emit stderr warnings and NEVER taint exit code (returns 0; #24).
# - `agsbx doctor [local|full]` inspects under shared lock, prioritizes unfinished tx/sub recovery first,
#   never blocks in non-TTY, acquires exclusive lock ONLY for confirmed fixes, and re-checks afterward.

[ -n "${_AGSBX_MOD_DIAG_VPS_CHECK_LOADED:-}" ] && return 0
_AGSBX_MOD_DIAG_VPS_CHECK_LOADED=1

AGSBX_DIAG_IP4_URL="${AGSBX_DIAG_IP4_URL:-https://api4.ipify.org}"
AGSBX_DIAG_IP6_URL="${AGSBX_DIAG_IP6_URL:-https://api6.ipify.org}"
AGSBX_DIAG_IPINFO_BASE="${AGSBX_DIAG_IPINFO_BASE:-https://ipinfo.io}"
AGSBX_DIAG_PROBE_TIMEOUT="${AGSBX_DIAG_PROBE_TIMEOUT:-5}"
AGSBX_DIAG_RESOLV_CONF="${AGSBX_DIAG_RESOLV_CONF:-/etc/resolv.conf}"

# --- 1. Local-Only Host Inspection Helpers (Zero External Network) ---

_agsbx_diag_local_global_ips() {
  local family="${1:-4}"
  command -v ip >/dev/null 2>&1 || return 0
  ip "-${family}" -o addr show scope global 2>/dev/null \
    | LC_ALL=C awk '
      {
        sub(/\/.*/, "", $4)
        if ($4 != "" && !seen[$4]++) {
          out = (out == "" ? $4 : out ", " $4)
        }
      }
      END { if (out != "") print out }
    '
}

_agsbx_diag_dns_servers() {
  local resolv="${AGSBX_DIAG_RESOLV_CONF:-/etc/resolv.conf}"
  [ -r "$resolv" ] || return 0
  LC_ALL=C awk '
    /^[ \t]*nameserver[ \t]+/ {
      ns = $2
      if (ns != "" && !seen[ns]++) out = (out == "" ? ns : out ", " ns)
    }
    END { if (out != "") print out }
  ' "$resolv" 2>/dev/null
}

# Print "<state>|<detail>" where state is synced|unsynced|unknown (read-only)
_agsbx_diag_ntp_status() {
  local td_val='' chr_out=''
  if command -v timedatectl >/dev/null 2>&1; then
    td_val=$(timedatectl show -p NTPSynchronized --value 2>/dev/null) || td_val=''
    if [ "$td_val" = 'yes' ]; then
      printf 'synced|systemd-timesyncd/NTP synchronized\n'
      return 0
    elif [ "$td_val" = 'no' ]; then
      printf 'unsynced|NTP not synchronized (Mieru and ACME require accurate clock)\n'
      return 0
    fi
  fi
  if command -v chronyc >/dev/null 2>&1; then
    chr_out=$(chronyc tracking 2>/dev/null) || chr_out=''
    if printf '%s\n' "$chr_out" | grep -qiE 'Leap status[[:space:]]*:[[:space:]]*Normal'; then
      printf 'synced|chronyd synchronized\n'
      return 0
    elif [ -n "$chr_out" ]; then
      printf 'unsynced|chronyd not synced (Mieru and ACME require accurate clock)\n'
      return 0
    fi
  fi
  printf 'unknown|unable to query NTP sync state\n'
  return 0
}

# Read-only tool inventory check (D-3: NEVER installs packages; outputs manual hints for missing tools)
_agsbx_diag_tools_check() {
  local IFS=$' \t\n'
  local pm='' spec='' alt='' rest='' found=0
  local req_missing='' opt_missing='' hints='' hint='' first_t=''
  local req_specs='bash awk sha256sum tar gzip mktemp flock stat chmod mv cp mkdir rmdir rm curl|wget openssl ip ss'
  local opt_specs='crontab unzip xz iptables|nft busybox'

  pm=$(agsbx_sys_detect_pkg_mgr 2>/dev/null) || pm='unknown'

  for spec in $req_specs; do
    found=0
    rest="$spec"
    while [ -n "$rest" ]; do
      case "$rest" in
        *\|*) alt="${rest%%|*}"; rest="${rest#*|}" ;;
        *)    alt="$rest"; rest='' ;;
      esac
      if command -v "$alt" >/dev/null 2>&1; then
        found=1
        break
      fi
    done
    if [ "$found" -eq 0 ]; then
      req_missing="${req_missing}${req_missing:+ }${spec}"
      first_t="${spec%%|*}"
      hint=$(agsbx_sys_pkg_hint_for_tool "$pm" "$first_t")
      case " ${hints} " in
        *" ${hint} "*) ;;
        *) hints="${hints}${hints:+ }${hint}" ;;
      esac
    fi
  done

  for spec in $opt_specs; do
    found=0
    rest="$spec"
    while [ -n "$rest" ]; do
      case "$rest" in
        *\|*) alt="${rest%%|*}"; rest="${rest#*|}" ;;
        *)    alt="$rest"; rest='' ;;
      esac
      if command -v "$alt" >/dev/null 2>&1; then
        found=1
        break
      fi
    done
    if [ "$found" -eq 0 ]; then
      opt_missing="${opt_missing}${opt_missing:+ }${spec}"
    fi
  done

  if agsbx_ui_is_human; then
    local c_g='' c_r='' c_d='' c_0=''
    if agsbx_tty_supports_color 1; then
      c_g=$'\033[32m'; c_r=$'\033[31m'; c_d=$'\033[2m'; c_0=$'\033[0m'
    fi
    if [ -z "$req_missing" ]; then
      agsbx_ui_kv_row '必備工具：' "${c_g}✓ 全部齊全${c_0}" 14
    else
      agsbx_ui_kv_row '必備工具：' "${c_r}✗ 缺少 [${req_missing}]${c_0}" 14
      agsbx_ui_note "手動安裝提示 (${pm})：${hints:-請透過套件管理器補齊}"
    fi
    if [ -z "$opt_missing" ]; then
      agsbx_ui_kv_row '選用工具：' "${c_g}✓ 全部齊全${c_0}" 14
    else
      agsbx_ui_kv_row '選用工具：' "${c_d}未安裝 [${opt_missing}]（僅 cron/zip/xz/跳埠/訂閱需要）${c_0}" 14
    fi
  else
    if [ -z "$req_missing" ]; then
      printf '  Required Tools: OK (all present)\n'
    else
      printf '  Required Tools: MISSING [%s] (D-3 manual install hint via %s: %s)\n' \
        "$req_missing" "$pm" "${hints:-install missing tools}"
    fi
    if [ -z "$opt_missing" ]; then
      printf '  Optional Tools: OK (all present)\n'
    else
      printf '  Optional Tools: absent [%s] (needed only for cron/zip/xz/hop/subscription features)\n' "$opt_missing"
    fi
  fi
  return 0
}

# --- 2. Clean-Env External HTTPS Diagnostic Probes (ONLY for `basic` / `full`) ---

# Probe HTTPS URL into <out_file> with stripped env (#12) and closed lock FDs (8>&- 9>&-)
_agsbx_diag_https_get() {
  local fam="${1:-any}"
  local url="${2:-}"
  local out_file="${3:-}"
  local tout="${AGSBX_DIAG_PROBE_TIMEOUT:-5}"
  local client=''
  local -a fam_flag=()

  case "$url" in
    https://*) ;;
    *) return 2 ;;
  esac
  client=$(agsbx_http_detect_client 2>/dev/null) || return 6

  if [ "$client" = 'curl' ]; then
    [ "$fam" = '4' ] && fam_flag=( -4 )
    [ "$fam" = '6' ] && fam_flag=( -6 )
    agsbx_http_run_clean_env curl -fsS --proto '=https' --max-redirs 2 \
      --connect-timeout "$tout" --max-time "$tout" "${fam_flag[@]}" \
      -- "$url" > "$out_file" 2>/dev/null
    return $?
  fi

  [ "$fam" = '4' ] && fam_flag=( -4 )
  [ "$fam" = '6' ] && fam_flag=( -6 )
  agsbx_http_run_clean_env wget -q -O "$out_file" --https-only --max-redirect=2 \
    -T "$tout" -t 1 "${fam_flag[@]}" -- "$url" 2>/dev/null
}

# Run parallel public IPv4/IPv6 (and optional IPinfo geo/ASN in `full`) probes with explicit PID wait (#09)
_agsbx_diag_probe_external_net() {
  local mode="${1:-basic}"
  local out_ns="${2:-DIAG_EXT}"
  local work_dir='' pid4='' pid6='' pid_g4='' pid_g6=''
  local pub4='' pub6='' geo4='' geo6='' raw=''
  local -a pids=()

  agsbx_kv_clear "$out_ns" || return 1
  work_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-diag-net.XXXXXX") || return 1
  chmod 0700 -- "$work_dir" || { rm -rf -- "$work_dir"; return 1; }

  agsbx_ui_wait_start '正在並發探測公網 IPv4／IPv6 位址（完成立即退出）' "${AGSBX_DIAG_PROBE_TIMEOUT:-5}"
  ( _agsbx_diag_https_get 4 "${AGSBX_DIAG_IP4_URL}" "${work_dir}/ip4.txt" ) </dev/null 3>&- 8>&- 9>&- &
  pid4=$!
  ( _agsbx_diag_https_get 6 "${AGSBX_DIAG_IP6_URL}" "${work_dir}/ip6.txt" ) </dev/null 3>&- 8>&- 9>&- &
  pid6=$!
  pids=( "$pid4" "$pid6" )
  agsbx_proc_wait_pids "${pids[@]}"
  agsbx_ui_wait_end clear

  if [ -s "${work_dir}/ip4.txt" ]; then
    raw=$(LC_ALL=C tr -d ' \t\r\n' < "${work_dir}/ip4.txt")
    agsbx_valid_ipv4 "$raw" && pub4="$raw"
  fi
  if [ -s "${work_dir}/ip6.txt" ]; then
    raw=$(LC_ALL=C tr -d ' \t\r\n' < "${work_dir}/ip6.txt")
    agsbx_valid_ipv6 "$raw" && pub6="$raw"
  fi

  if [ "$mode" = 'full' ]; then
    pids=()
    if [ -n "$pub4" ]; then
      ( _agsbx_diag_https_get 4 "${AGSBX_DIAG_IPINFO_BASE}/${pub4}/json" "${work_dir}/geo4.json" ) </dev/null 3>&- 8>&- 9>&- &
      pid_g4=$!
      pids+=( "$pid_g4" )
    fi
    if [ -n "$pub6" ]; then
      ( _agsbx_diag_https_get 6 "${AGSBX_DIAG_IPINFO_BASE}/${pub6}/json" "${work_dir}/geo6.json" ) </dev/null 3>&- 8>&- 9>&- &
      pid_g6=$!
      pids+=( "$pid_g6" )
    fi
    if [ "${#pids[@]}" -gt 0 ]; then
      agsbx_ui_wait_start '正在查詢公網 IP 歸屬地與 ASN 資訊（完成立即退出）' "${AGSBX_DIAG_PROBE_TIMEOUT:-5}"
      agsbx_proc_wait_pids "${pids[@]}"
      agsbx_ui_wait_end clear
    fi

    if [ -s "${work_dir}/geo4.json" ]; then
      geo4=$(_agsbx_diag_parse_ipinfo_summary "${work_dir}/geo4.json" 2>/dev/null) || geo4=''
    fi
    if [ -s "${work_dir}/geo6.json" ]; then
      geo6=$(_agsbx_diag_parse_ipinfo_summary "${work_dir}/geo6.json" 2>/dev/null) || geo6=''
    fi
  fi

  rm -rf -- "$work_dir"
  agsbx_kv_set "$out_ns" 'pub_ipv4' "$pub4" || return 1
  agsbx_kv_set "$out_ns" 'pub_ipv6' "$pub6" || return 1
  agsbx_kv_set "$out_ns" 'geo_ipv4' "$geo4" || return 1
  agsbx_kv_set "$out_ns" 'geo_ipv6' "$geo6" || return 1
  return 0
}

# Extract redacted "country / city | org" from IPinfo JSON using isolated agsbx_json_flatten (single pass)
_agsbx_diag_parse_ipinfo_summary() {
  local jfile="${1:-}"
  local flat='' ptr='' jtype='' jval='' cc='' city='' org=''
  flat=$(agsbx_json_flatten "$jfile" 2>/dev/null) || return 1
  while IFS=$'\t' read -r ptr jtype jval; do
    [ "$jtype" = 'string' ] || continue
    case "$ptr" in
      /country) cc=$(agsbx_json_unescape_str "$jval" 2>/dev/null) || cc='' ;;
      /city)    city=$(agsbx_json_unescape_str "$jval" 2>/dev/null) || city='' ;;
      /org)     org=$(agsbx_json_unescape_str "$jval" 2>/dev/null) || org='' ;;
    esac
  done <<EOF_IPINFO_FLAT
$flat
EOF_IPINFO_FLAT
  [ -n "$cc" ] || [ -n "$org" ] || return 1
  printf '%s%s%s\n' "${cc:-?}" "${city:+/${city}}" "${org:+ (${org})}"
}

# --- 3. Public CLI Entrypoint: `agsbx check [basic|local|full]` (Default: local, Zero External Net) ---

agsbx_diag_check_run() {
  local mode="${1:-local}"
  local own_lock=0 lock_rc=0
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local os_name='' os_rel='' kernel='' arch='' init_be='' pm=''
  local cpu_model='' cpu_cores='' mem_tot='unknown' mem_avail='unknown'
  local disk_tot='unknown' disk_used='unknown' disk_avail='unknown' disk_pct='unknown'
  local cc='unknown' bbr='unavailable' ntp_line='' ntp_st='' ntp_det=''
  local loc4='' loc6='' dns_s='' pub4='' pub6='' geo4='' geo6=''

  case "$mode" in
    basic|local|full) ;;
    *)
      agsbx_log_err "unknown check mode '${mode}' (expected: basic|local|full)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if ! agsbx_lock_is_held any; then
    agsbx_lock_acquire shared || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    own_lock=1
  fi

  os_name=$(agsbx_sys_detect_os 2>/dev/null) || os_name='unknown'
  os_rel=$(agsbx_sys_detect_os_release 2>/dev/null) || os_rel='unknown unknown'
  kernel=$(uname -r 2>/dev/null) || kernel='unknown'
  arch=$(agsbx_sys_detect_arch 2>/dev/null) || arch='unknown'
  init_be=$(agsbx_sys_detect_init 2>/dev/null) || init_be='noinit'
  pm=$(agsbx_sys_detect_pkg_mgr 2>/dev/null) || pm='unknown'

  if [ -r "${proc_root}/cpuinfo" ]; then
    cpu_model=$(LC_ALL=C awk -F: '
      /model name|Hardware|Processor/ {
        v = $2
        sub(/^[ \t]+/, "", v)
        if (v != "") { print v; exit }
      }
    ' "${proc_root}/cpuinfo" 2>/dev/null) || cpu_model=''
  fi
  [ -n "$cpu_model" ] || cpu_model=$(uname -m 2>/dev/null) || cpu_model='unknown'

  cpu_cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null) || cpu_cores=''
  case "$cpu_cores" in
    ''|*[!0-9]*|0)
      if [ -r "${proc_root}/cpuinfo" ]; then
        cpu_cores=$(LC_ALL=C awk '/^processor[ \t]*:/ { c++ } END { print c + 0 }' "${proc_root}/cpuinfo" 2>/dev/null) || cpu_cores='unknown'
      else
        cpu_cores='unknown'
      fi
      ;;
  esac

  if [ -r "${proc_root}/meminfo" ]; then
    local m_tot_kb='' m_av_kb=''
    m_tot_kb=$(LC_ALL=C awk '/^MemTotal:/ { print $2; exit }' "${proc_root}/meminfo" 2>/dev/null) || m_tot_kb=''
    m_av_kb=$(LC_ALL=C awk '/^MemAvailable:/ { print $2; exit }' "${proc_root}/meminfo" 2>/dev/null) || m_av_kb=''
    case "$m_tot_kb" in ''|*[!0-9]*) ;; *) mem_tot="$(( m_tot_kb / 1024 )) MiB" ;; esac
    case "$m_av_kb" in ''|*[!0-9]*) ;; *) mem_avail="$(( m_av_kb / 1024 )) MiB" ;; esac
  fi

  local df_line=''
  df_line=$(df -hP / 2>/dev/null | LC_ALL=C awk 'NR == 2 { print $2, $3, $4, $5; exit }') || df_line=''
  if [ -n "$df_line" ]; then
    IFS=' ' read -r disk_tot disk_used disk_avail disk_pct <<EOF_DF
$df_line
EOF_DF
  fi

  if command -v sysctl >/dev/null 2>&1; then
    cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null) || cc='unknown'
    if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
      bbr='available'
    fi
  fi
  ntp_line=$(_agsbx_diag_ntp_status)
  ntp_st="${ntp_line%%|*}"
  ntp_det="${ntp_line#*|}"

  local human=0 c_g='' c_y='' c_d='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'; c_y=$'\033[33m'; c_d=$'\033[2m'; c_0=$'\033[0m'
  fi

  if [ "$human" -eq 1 ]; then
    case "$mode" in
      local) agsbx_ui_section 'AirGoSBX 本機環境檢查' 'mode=local | 唯讀 | 零外網請求' ;;
      basic) agsbx_ui_section 'AirGoSBX 公網 IP 探測' 'mode=basic | 唯讀' ;;
      full)  agsbx_ui_section 'AirGoSBX 完整環境與網路診斷' 'mode=full | 唯讀' ;;
    esac
    agsbx_ui_subsection '系統硬體與核心環境'
    agsbx_ui_kv_row '作業系統：' "${os_name} (${os_rel}) | kernel ${kernel} | ${arch}" 14
    agsbx_ui_kv_row '服務管理：' "${init_be}  |  套件管理器：${pm}" 14
    agsbx_ui_kv_row 'CPU / 記憶體：' "${cpu_model} (${cpu_cores} 核)  |  RAM ${mem_tot}（可用 ${mem_avail}）" 14
    agsbx_ui_kv_row '根分區磁碟：' "已用 ${disk_used} / 總計 ${disk_tot} (${disk_pct})  |  可用 ${disk_avail}" 14
    agsbx_ui_kv_row 'TCP / 時鐘：' "擁塞控制 ${cc} | BBR $([ "$bbr" = 'available' ] && printf '%s可用%s' "$c_g" "$c_0" || printf '%s不可用%s' "$c_d" "$c_0") | 時鐘 $([ "$ntp_st" = 'synced' ] && printf '%s已同步%s' "$c_g" "$c_0" || printf '%s%s%s' "$c_y" "$ntp_st" "$c_0")" 14

    agsbx_ui_subsection '網路位址與 DNS'
    case "$mode" in
      local)
        loc4=$(_agsbx_diag_local_global_ips 4)
        loc6=$(_agsbx_diag_local_global_ips 6)
        dns_s=$(_agsbx_diag_dns_servers)
        agsbx_ui_kv_row '本機 IPv4：' "${loc4:-無（零外網探測）}" 14 '36'
        agsbx_ui_kv_row '本機 IPv6：' "${loc6:-無（零外網探測）}" 14 '36'
        agsbx_ui_kv_row '系統 DNS：'  "${dns_s:-未知}" 14
        agsbx_ui_note "local 模式零外網請求；如需公網 IP 與 GeoIP/ASN 請執行 agsbx check full。"
        ;;
      basic)
        if _agsbx_diag_probe_external_net 'basic' DIAG_CHK_EXT; then
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv4' pub4 || pub4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv6' pub6 || pub6=''
        else
          agsbx_log_warn "external public IP probe failed during check basic (non-fatal)"
        fi
        [ -n "$pub4" ] || [ -n "$pub6" ] || agsbx_log_warn "no public IPv4 or IPv6 detected by external probe"
        agsbx_ui_kv_row '公網 IPv4：' "${pub4:-不可用}" 14 '32'
        agsbx_ui_kv_row '公網 IPv6：' "${pub6:-不可用}" 14 '32'
        agsbx_ui_note 'basic 模式僅探測公網 IPv4/IPv6（不含 GeoIP/ASN 與 OpenSSH 掃描）。'
        ;;
      full)
        loc4=$(_agsbx_diag_local_global_ips 4)
        loc6=$(_agsbx_diag_local_global_ips 6)
        dns_s=$(_agsbx_diag_dns_servers)
        if _agsbx_diag_probe_external_net 'full' DIAG_CHK_EXT; then
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv4' pub4 || pub4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv6' pub6 || pub6=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'geo_ipv4' geo4 || geo4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'geo_ipv6' geo6 || geo6=''
        else
          agsbx_log_warn "external network diagnostic probe failed during check full (non-fatal)"
        fi
        agsbx_ui_kv_row 'IPv4 位址：' "本機 ${loc4:-無}  |  公網 ${pub4:-不可用}${geo4:+ [${geo4}]}" 14 '36'
        agsbx_ui_kv_row 'IPv6 位址：' "本機 ${loc6:-無}  |  公網 ${pub6:-不可用}${geo6:+ [${geo6}]}" 14 '36'
        agsbx_ui_kv_row '系統 DNS：'  "${dns_s:-未知}" 14
        ;;
    esac

    agsbx_ui_subsection '系統工具檢查（唯讀）'
    _agsbx_diag_tools_check
  else
    printf 'Airgosbx Environment Check [mode=%s] (read-only)\n' "$mode"
    printf '  OS/Distro:   %s (%s) | kernel=%s | arch=%s\n' "$os_name" "$os_rel" "$kernel" "$arch"
    printf '  Init/PkgMgr: init=%s | pkg_mgr=%s\n' "$init_be" "$pm"
    printf '  CPU/Mem:     %s (%s cores) | RAM total=%s avail=%s\n' "$cpu_model" "$cpu_cores" "$mem_tot" "$mem_avail"
    printf '  Root Disk:   total=%s used=%s (%s) avail=%s\n' "$disk_tot" "$disk_used" "$disk_pct" "$disk_avail"
    printf '  TCP/Clock:   congestion=%s bbr=%s | clock=%s (%s)\n' "$cc" "$bbr" "$ntp_st" "$ntp_det"

    case "$mode" in
      local)
        loc4=$(_agsbx_diag_local_global_ips 4)
        loc6=$(_agsbx_diag_local_global_ips 6)
        dns_s=$(_agsbx_diag_dns_servers)
        printf '  Local IPv4:  %s\n' "${loc4:-none (zero external probes run)}"
        printf '  Local IPv6:  %s\n' "${loc6:-none (zero external probes run)}"
        printf '  System DNS:  %s\n' "${dns_s:-unknown}"
        printf '  Scope Note:  local mode performs ZERO external network requests (use '\''agsbx check full'\'' for public IP/GeoIP)\n'
        ;;
      basic)
        if _agsbx_diag_probe_external_net 'basic' DIAG_CHK_EXT; then
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv4' pub4 || pub4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv6' pub6 || pub6=''
        else
          agsbx_log_warn "external public IP probe failed during check basic (non-fatal)"
        fi
        [ -n "$pub4" ] || [ -n "$pub6" ] || agsbx_log_warn "no public IPv4 or IPv6 detected by external probe"
        printf '  Public IPv4: %s\n' "${pub4:-unavailable}"
        printf '  Public IPv6: %s\n' "${pub6:-unavailable}"
        printf '  Scope Note:  basic mode probes public IPv4/IPv6 only (no GeoIP/ASN or OpenSSH scan)\n'
        ;;
      full)
        loc4=$(_agsbx_diag_local_global_ips 4)
        loc6=$(_agsbx_diag_local_global_ips 6)
        dns_s=$(_agsbx_diag_dns_servers)
        if _agsbx_diag_probe_external_net 'full' DIAG_CHK_EXT; then
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv4' pub4 || pub4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'pub_ipv6' pub6 || pub6=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'geo_ipv4' geo4 || geo4=''
          _agsbx_kv_get_into DIAG_CHK_EXT 'geo_ipv6' geo6 || geo6=''
        else
          agsbx_log_warn "external network diagnostic probe failed during check full (non-fatal)"
        fi
        printf '  Local IPv4:  %s | Public IPv4: %s%s\n' "${loc4:-none}" "${pub4:-unavailable}" "${geo4:+ [${geo4}]}"
        printf '  Local IPv6:  %s | Public IPv6: %s%s\n' "${loc6:-none}" "${pub6:-unavailable}" "${geo6:+ [${geo6}]}"
        printf '  System DNS:  %s\n' "${dns_s:-unknown}"
        ;;
    esac

    printf 'Tooling Check (D-3 read-only):\n'
    _agsbx_diag_tools_check
  fi

  if [ "$mode" = 'local' ] || [ "$mode" = 'full' ]; then
    if declare -F agsbx_diag_pqc_check_openssl_ssh >/dev/null 2>&1; then
      agsbx_diag_pqc_check_openssl_ssh || true
    fi
  fi

  # Include concise redacted deployment health snapshot when state exists
  if [ -f "${AGSBX_FILE_INSTALL_JSON:-}" ] || [ -d "${AGSBX_DIR_TX:-}" ] || [ -e "${AGSBX_FILE_SUB_PENDING:-}" ]; then
    printf '\n'
    agsbx_summary_print_redacted "check:${mode}" || true
    if [ "$mode" != 'basic' ] && declare -F agsbx_diag_pqc_report_cores >/dev/null 2>&1; then
      agsbx_diag_pqc_report_cores || true
    fi
  fi

  [ "$own_lock" -eq 1 ] && agsbx_lock_release
  return 0
}

# --- 4. Doctor Findings Collector & Confirmed Repair Engine ---

_agsbx_doc_add_finding() {
  local ns="${1:-DOC_FIND}"
  local sev="${2:-WARN}"
  local code="${3:-GENERIC}"
  local summary="${4:-}"
  local action="${5:-manual}"
  local cnt='0'

  _agsbx_kv_get_into "$ns" 'count' cnt || cnt='0'
  cnt=$(( cnt + 1 ))
  agsbx_kv_set "$ns" 'count' "$cnt" || return 1
  agsbx_kv_set "$ns" "f.${cnt}.sev" "$sev" || return 1
  agsbx_kv_set "$ns" "f.${cnt}.code" "$code" || return 1
  agsbx_kv_set "$ns" "f.${cnt}.summary" "$summary" || return 1
  agsbx_kv_set "$ns" "f.${cnt}.action" "$action" || return 1
  return 0
}

# Read-only structured diagnostic scan; caller should hold shared lock.
# Priority 1 is ALWAYS unfinished transactions / pending subscription recovery.
agsbx_diag_doctor_collect_findings() {
  local out_ns="${1:-DOC_FIND}"
  local IFS=$' \t\n'
  local takeover_st='unknown' sub_en='no' cores='' core='' insp_rc=0 active_st=''
  local rpc_st='' rpc_rc=0 stopped_list='' ip_rc=0 sec_rc=0

  agsbx_kv_clear "$out_ns" || return 1
  agsbx_kv_set "$out_ns" 'count' '0' || return 1
  agsbx_kv_set "$out_ns" 'blocking' 'no' || return 1
  agsbx_kv_set "$out_ns" 'has_tx_recovery' 'no' || return 1
  agsbx_kv_set "$out_ns" 'has_ip_restore' 'no' || return 1
  agsbx_kv_set "$out_ns" 'stopped_cores' '' || return 1

  # Priority 1: Unfinished transaction or pending subscription state (ALWAYS FIRST)
  takeover_st=$(agsbx_tx_classify_takeover_state 2>/dev/null) || true
  [ -n "$takeover_st" ] || takeover_st='corrupted_unknown'
  case "$takeover_st" in
    pending_tx)
      agsbx_kv_set "$out_ns" 'blocking' 'yes' || return 1
      agsbx_kv_set "$out_ns" 'has_tx_recovery' 'yes' || return 1
      _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'TX_PENDING' \
        "Unfinished transaction detected under ${AGSBX_DIR_TX}; conflicting mutations are blocked until recovered" \
        'tx_recover' || return 1
      ;;
    pending_sub)
      agsbx_kv_set "$out_ns" 'blocking' 'yes' || return 1
      agsbx_kv_set "$out_ns" 'has_tx_recovery' 'yes' || return 1
      _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'SUB_PENDING' \
        "Pending subscription state (${AGSBX_FILE_SUB_PENDING}); public subscription entry remains fail-closed (R3-06)" \
        'tx_recover' || return 1
      ;;
    corrupted_unknown)
      agsbx_kv_set "$out_ns" 'blocking' 'yes' || return 1
      _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'STATE_CORRUPT' \
        "Deployment state is corrupted or unverified (${AGSBX_FILE_INSTALL_JSON}); inspect manually before mutating" \
        'manual' || return 1
      ;;
  esac

  # Priority 2..5: Committed deployment integrity checks
  if [ "$takeover_st" = 'ready_committed' ] \
    && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY:-}" DOC_DEP 'deployment' 1 2>/dev/null; then
    _agsbx_kv_get_into DOC_DEP 'sub_enabled' sub_en || sub_en='no'
    _agsbx_kv_get_into DOC_DEP 'cores' cores || cores=''

    # Priority 2: Subscription consistency (R3-05)
    if [ "$sub_en" = 'yes' ] && declare -F agsbx_sub_verify_live_consistent >/dev/null 2>&1; then
      if ! agsbx_sub_verify_live_consistent "${AGSBX_DIR_SUB:-}" "${AGSBX_DIR_SECRETS:-}" "${AGSBX_WEBSBX_DIR:-}" 'yes' 2>/dev/null; then
        agsbx_kv_set "$out_ns" 'blocking' 'yes' || return 1
        _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'SUB_ANOMALY' \
          "Subscription auth/config/payload consistency check failed; public entry must stay closed (R3-05)" \
          'sub_close_or_rep' || return 1
      fi
    fi

    # Priority 3: Secondary Sing-box bridge integrity (#36)
    if [ -f "${AGSBX_DIR_SECONDARY:-}/index.kv" ] && declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
      sec_rc=0
      agsbx_sec_check_bridge_state any "${AGSBX_DIR_SECONDARY}" "${AGSBX_DIR_SECRETS}" 2>/dev/null || sec_rc=$?
      if [ "$sec_rc" -eq 2 ]; then
        agsbx_kv_set "$out_ns" 'blocking' 'yes' || return 1
        _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'BRIDGE_BROKEN' \
          "Secondary Sing-box bridge state is corrupt or stopped (#36); dependent cores refuse direct fallback" \
          'restart:singbox' || return 1
      fi
    fi

    # Priority 4: Deployed services & Mita four-state RPC (R3-23)
    for core in $cores; do
      insp_rc=0 active_st='unknown'
      agsbx_svc_inspect "$core" DOC_SVC 2>/dev/null || insp_rc=$?
      [ "$insp_rc" -eq 0 ] && { _agsbx_kv_get_into DOC_SVC 'active_state' active_st || active_st='unknown'; }
      if [ "$core" = 'mita' ]; then
        if [ "$active_st" != 'active' ]; then
          stopped_list="${stopped_list}${stopped_list:+ }mita"
          _agsbx_doc_add_finding "$out_ns" 'WARN' 'SERVICE_STOPPED' \
            "Managed service [mita] daemon is ${active_st}" \
            'restart:mita' || return 1
        elif declare -F agsbx_core_mita_rpc_status >/dev/null 2>&1; then
          rpc_rc=0 rpc_st='UNKNOWN'
          rpc_st=$(agsbx_core_mita_rpc_status 2>/dev/null) || rpc_rc=$?
          if [ "$rpc_rc" -eq 1 ] || [ "$rpc_st" = 'IDLE' ]; then
            stopped_list="${stopped_list}${stopped_list:+ }mita"
            _agsbx_doc_add_finding "$out_ns" 'WARN' 'MITA_IDLE' \
              "Mita daemon is active but proxy RPC state is IDLE (not listening)" \
              'restart:mita' || return 1
          elif [ "$rpc_rc" -ne 0 ] || [ "$rpc_st" != 'RUNNING' ]; then
            _agsbx_doc_add_finding "$out_ns" 'WARN' 'MITA_RPC_UNKNOWN' \
              "Mita daemon is active but RPC status query failed (UNKNOWN; R3-23 — do not assume running or IDLE)" \
              'manual' || return 1
          fi
        fi
      else
        if [ "$active_st" != 'active' ]; then
          stopped_list="${stopped_list}${stopped_list:+ }${core}"
          _agsbx_doc_add_finding "$out_ns" 'WARN' 'SERVICE_STOPPED' \
            "Managed service [${core}] is ${active_st}" \
            "restart:${core}" || return 1
        fi
      fi
    done

    # Priority 5: Certificate config sync & expiry window
    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && [ ! -L "${AGSBX_FILE_CERT_ACTIVE:-}" ]; then
      if agsbx_cert_load_active "${AGSBX_DIR_CERTS}" DOC_CERT 2>/dev/null; then
        local c_p='' c_k='' rem_s=''
        _agsbx_kv_get_into DOC_CERT 'cert_path' c_p || c_p=''
        _agsbx_kv_get_into DOC_CERT 'key_path' c_k || c_k=''
        if ! agsbx_cert_configs_match_paths "$cores" "$c_p" "$c_k" 2>/dev/null; then
          _agsbx_doc_add_finding "$out_ns" 'WARN' 'CERT_DRIFT' \
            "Active certificate generation paths drifted from live core configs; run 'agsbx cert rotate' or 'agsbx rep'" \
            'manual' || return 1
        fi
        if agsbx_cert_read_dates "$c_p" DOC_CD 2>/dev/null; then
          _agsbx_kv_get_into DOC_CD 'remaining_secs' rem_s || rem_s=''
          case "$rem_s" in
            ''|*[!0-9-]*) ;;
            *)
              if [ "$rem_s" -le 1209600 ]; then
                _agsbx_doc_add_finding "$out_ns" 'WARN' 'CERT_EXPIRING' \
                  "Active TLS certificate expires within 14 days (remaining_secs=${rem_s}); run 'agsbx cert rotate'" \
                  'manual' || return 1
              fi
              ;;
          esac
        fi
      else
        _agsbx_doc_add_finding "$out_ns" 'CRITICAL' 'CERT_INVALID' \
          "Active certificate metadata (${AGSBX_FILE_CERT_ACTIVE}) is invalid or mismatched" \
          'manual' || return 1
      fi
    fi
  fi

  # Priority 6: Incomplete/corrupt IP policy state (R3-14)
  if declare -F agsbx_ip_policy_read_active_mode >/dev/null 2>&1; then
    ip_rc=0
    agsbx_ip_policy_read_active_mode >/dev/null 2>&1 || ip_rc=$?
    if [ "$ip_rc" -eq 2 ]; then
      agsbx_kv_set "$out_ns" 'has_ip_restore' 'yes' || return 1
      _agsbx_doc_add_finding "$out_ns" 'WARN' 'IP_POLICY_INCOMPLETE' \
        "Incomplete or corrupted IP policy state under ${AGSBX_DIR_IP_POLICY}; restore with 'agsbx restore-ip'" \
        'restore_ip' || return 1
    fi
  fi

  agsbx_kv_set "$out_ns" 'stopped_cores' "$stopped_list" || return 1
  return 0
}

_agsbx_diag_doctor_print_findings() {
  local ns="${1:-DOC_FIND}"
  local cnt='0' i=1 sev='' code='' summ='' act='' hint=''
  local human=0 c_r='' c_y='' c_c='' c_d='' c_0=''

  _agsbx_kv_get_into "$ns" 'count' cnt || cnt='0'
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ]; then
    if agsbx_tty_supports_color 1; then
      c_r=$'\033[1;31m'; c_y=$'\033[33m'; c_c=$'\033[36m'; c_d=$'\033[2m'; c_0=$'\033[0m'
    fi
    agsbx_ui_subsection "診斷結論（共 ${cnt} 項）"
    if [ "$cnt" -eq 0 ]; then
      agsbx_ui_ok_line '未偵測到需要處理的異常項目。'
      return 0
    fi
    while [ "$i" -le "$cnt" ]; do
      _agsbx_kv_get_into "$ns" "f.${i}.sev" sev || sev='WARN'
      _agsbx_kv_get_into "$ns" "f.${i}.code" code || code='UNKNOWN'
      _agsbx_kv_get_into "$ns" "f.${i}.summary" summ || summ=''
      _agsbx_kv_get_into "$ns" "f.${i}.action" act || act='manual'
      case "$act" in
        tx_recover)       hint='agsbx tx recover' ;;
        restore_ip)       hint='agsbx restore-ip' ;;
        restart:*)        hint="agsbx restart ${act#restart:}" ;;
        sub_close_or_rep) hint='關閉公網訂閱並攜明確 subauth=y|n 執行 agsbx rep' ;;
        *)                hint='請人工檢視相關日誌與狀態證據' ;;
      esac
      if [ "$sev" = 'CRITICAL' ]; then
        printf '  %d. %s[嚴重]%s %s(%s)%s %s\n' "$i" "$c_r" "$c_0" "$c_d" "$code" "$c_0" "$summ"
      else
        printf '  %d. %s[警告]%s %s(%s)%s %s\n' "$i" "$c_y" "$c_0" "$c_d" "$code" "$c_0" "$summ"
      fi
      printf '     %s建議處理：%s %s\n' "$c_c" "$c_0" "$hint"
      i=$(( i + 1 ))
    done
    return 0
  fi

  printf 'Doctor Findings (total=%s):\n' "$cnt"
  if [ "$cnt" -eq 0 ]; then
    printf '  [OK] No actionable issues detected.\n'
    return 0
  fi

  while [ "$i" -le "$cnt" ]; do
    _agsbx_kv_get_into "$ns" "f.${i}.sev" sev || sev='WARN'
    _agsbx_kv_get_into "$ns" "f.${i}.code" code || code='UNKNOWN'
    _agsbx_kv_get_into "$ns" "f.${i}.summary" summ || summ=''
    _agsbx_kv_get_into "$ns" "f.${i}.action" act || act='manual'
    case "$act" in
      tx_recover)       hint='agsbx tx recover' ;;
      restore_ip)       hint='agsbx restore-ip' ;;
      restart:*)        hint="agsbx restart ${act#restart:}" ;;
      sub_close_or_rep) hint='close public entry & redeploy with explicit subauth=y|n via agsbx rep' ;;
      *)                hint='inspect evidence manually' ;;
    esac
    printf '  %d. [%s] (%s) %s\n     Suggested fix: %s\n' "$i" "$sev" "$code" "$summ" "$hint"
    i=$(( i + 1 ))
  done
  return 0
}

# Execute ONE explicitly confirmed repair action under exclusive lock (never runs unconfirmed)
agsbx_diag_doctor_apply_confirmed_fix() {
  local action="${1:-}"
  local rc=0

  case "$action" in
    tx_recover)
      agsbx_tx_cli_run recover || rc=$?
      return "$rc"
      ;;
    restore_ip)
      agsbx_engine_restore_ip || rc=$?
      return "$rc"
      ;;
    restart:*)
      local target="${action#restart:}"
      agsbx_engine_service_ctl 'restart' "$target" || rc=$?
      return "$rc"
      ;;
    *)
      agsbx_log_err "doctor cannot auto-apply manual or unknown action: ${action}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Public CLI Entrypoint: `agsbx doctor [local|full]`
# Lock discipline (cli-schema.json): shared lock for read-only scan -> release -> exclusive lock ONLY on confirmed fix.
agsbx_diag_doctor_run() {
  local mode="${1:-local}"
  local lock_rc=0 cnt='0' blocking='no' has_tx='no' has_ip='no' stopped=''
  local did_fix='no' ans='' core='' fix_rc=0

  case "$mode" in
    local|full) ;;
    *)
      agsbx_log_err "unknown doctor mode '${mode}' (expected: local|full)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  # Phase 1: Brief shared lock for prioritized findings (ALWAYS printed first!) + environment check
  local we_lock=0
  if ! agsbx_lock_is_held any; then
    agsbx_lock_acquire shared || lock_rc=$?
    [ "$lock_rc" -eq 0 ] || return "$lock_rc"
    we_lock=1
  fi

  agsbx_diag_doctor_collect_findings DOC_RUN || {
    [ "$we_lock" -eq 1 ] && agsbx_lock_release
    return 1
  }
  _agsbx_diag_doctor_print_findings DOC_RUN
  printf '\n'
  agsbx_diag_check_run "$mode" || true
  [ "$we_lock" -eq 1 ] && agsbx_lock_release

  _agsbx_kv_get_into DOC_RUN 'count' cnt || cnt='0'
  _agsbx_kv_get_into DOC_RUN 'blocking' blocking || blocking='no'
  _agsbx_kv_get_into DOC_RUN 'has_tx_recovery' has_tx || has_tx='no'
  _agsbx_kv_get_into DOC_RUN 'has_ip_restore' has_ip || has_ip='no'
  _agsbx_kv_get_into DOC_RUN 'stopped_cores' stopped || stopped=''

  if [ "$cnt" -eq 0 ]; then
    return 0
  fi

  # Non-TTY never blocks for keyboard input
  if [ ! -t 0 ] || [ ! -t 1 ]; then
    if [ "$blocking" = 'yes' ]; then
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    return 0
  fi

  # Phase 2 (Interactive TTY): Offer confirmed repairs in strict priority order
  if [ "$has_tx" = 'yes' ]; then
    printf '\n  是否立即執行優先修復 (agsbx tx recover)？[y/N]: '
    IFS= read -r ans || ans=''
    case "$ans" in
      y|Y|yes|YES)
        agsbx_diag_doctor_apply_confirmed_fix 'tx_recover' || fix_rc=$?
        did_fix='yes'
        if [ "$fix_rc" -ne 0 ]; then
          agsbx_log_err "transaction recovery exited with rc=${fix_rc}; stopping further repairs"
          return "$fix_rc"
        fi
        ;;
      *)
        agsbx_log_warn "unfinished transaction/pending state left unresolved; skipping conflicting service repairs"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
  elif [ "$blocking" = 'yes' ]; then
    agsbx_log_warn "blocking anomaly requires manual review or explicit 'agsbx rep' before automatic service restart"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$has_ip" = 'yes' ]; then
    printf '\n  是否還原不完整的 IP 優先策略 (agsbx restore-ip)？[y/N]: '
    IFS= read -r ans || ans=''
    case "$ans" in
      y|Y|yes|YES)
        agsbx_diag_doctor_apply_confirmed_fix 'restore_ip' || fix_rc=$?
        did_fix='yes'
        ;;
    esac
  fi

  if [ -n "$stopped" ] && [ "$has_tx" != 'yes' ]; then
    local IFS=$' \t\n'
    for core in $stopped; do
      printf '\n  是否重啟已停止的受管核心 [%s] (agsbx restart %s)？[y/N]: ' "$core" "$core"
      IFS= read -r ans || ans=''
      case "$ans" in
        y|Y|yes|YES)
          agsbx_diag_doctor_apply_confirmed_fix "restart:${core}" || fix_rc=$?
          did_fix='yes'
          ;;
      esac
    done
  fi

  # Phase 3: Re-check after confirmed fixes under brief shared lock
  if [ "$did_fix" = 'yes' ]; then
    if agsbx_ui_is_human; then
      agsbx_ui_subsection '修復後自動複查'
    else
      printf '\nRe-checking system state after repair...\n'
    fi
    agsbx_lock_acquire shared || return $?
    agsbx_diag_doctor_collect_findings DOC_RECHK || { agsbx_lock_release; return 1; }
    _agsbx_diag_doctor_print_findings DOC_RECHK
    _agsbx_kv_get_into DOC_RECHK 'blocking' blocking || blocking='no'
    agsbx_lock_release
    [ "$blocking" != 'yes' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    return "$fix_rc"
  fi
  return 0
}
