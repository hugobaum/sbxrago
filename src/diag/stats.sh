# Airgosbx dev2 — L5 Single-Pass Runtime Stats & Traffic Collector (P5/S5.3, #50, R3-23, #24)
# Guarantees:
# - Uses managed MainPID via agsbx_svc_inspect (zero `pgrep -x`; #42/#50).
# - Single shared parallel CPU window calibrated by /proc/uptime (never N sequential sleeps).
# - Single `ss -H -tnp state established` snapshot across all active PIDs.
# - Mita four-state RPC separation (R3-23): separates daemon active from proxy RUNNING / IDLE / UNKNOWN;
#   RPC failure is explicitly labeled `unknown (daemon active, RPC query failed)` — NEVER running or IDLE.
# - Zero `awk -v`, zero `local x=$(...)`, zero plaintext credentials, always returns 0 (#24).

[ -n "${_AGSBX_MOD_DIAG_STATS_LOADED:-}" ] && return 0
_AGSBX_MOD_DIAG_STATS_LOADED=1

AGSBX_STATS_CPU_WINDOW_SEC="${AGSBX_STATS_CPU_WINDOW_SEC:-1}"

# Human-readable byte formatter (pure LC_ALL=C awk via ENVIRON, no `awk -v`)
_agsbx_diag_stats_human_bytes() {
  local raw="${1:-0}"
  AGSBX_HB="$raw" LC_ALL=C awk '
    BEGIN {
      b = ENVIRON["AGSBX_HB"] + 0
      n = split("B KiB MiB GiB TiB", u, " ")
      i = 1
      while (b >= 1024 && i < n) {
        b /= 1024
        i++
      }
      if (i == 1) printf "%.0f %s\n", b, u[i]
      else printf "%.2f %s\n", b, u[i]
    }
  '
}

_agsbx_diag_stats_read_uptime() {
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  [ -r "${proc_root}/uptime" ] || return 1
  LC_ALL=C awk '{ print $1; exit }' "${proc_root}/uptime" 2>/dev/null
}

# Inspect deployed/present cores + single-pass /proc & ss metrics + NIC & Cloudflare TCP snapshot.
# Strictly read-only, redacted, and non-tainting (always returns 0).
agsbx_diag_stats_print() {
  local IFS=$' \t\n'
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local win_sec="${AGSBX_STATS_CPU_WINDOW_SEC:-1}"
  local clk='' dep_cores='' sub_en='no' comp='' cfg_f='' insp_rc=0 active_st='' pid=''
  local rpc_st='' rpc_rc=0 any_running=0 active_pids='' idx=0 cnt=0
  local t0='' t1='' elapsed='0' sample='' b0='' st0='' b1='' st1=''
  local ss_ok='no' estab_snap='' conn_counts=''
  local st_key=() st_state=() st_pid=() st_b0=() st_st0=() st_s0=() st_b1=() st_st1=() st_s1=()

  clk=$(getconf CLK_TCK 2>/dev/null) || clk='100'
  case "$clk" in ''|*[!0-9]*|0) clk='100' ;; esac

  if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && [ ! -L "${AGSBX_FILE_STATE_DEPLOY:-}" ]; then
    if agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" STATS_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into STATS_DEP 'cores' dep_cores || dep_cores=''
      _agsbx_kv_get_into STATS_DEP 'sub_enabled' sub_en || sub_en='no'
    fi
  fi

  local targets=''
  for comp in xray singbox caddy mita cloudflared sub_httpd; do
    local want='no'
    case " ${dep_cores} " in
      *" ${comp} "*) want='yes' ;;
    esac
    if [ "$comp" = 'sub_httpd' ] && [ "$sub_en" = 'yes' ]; then
      want='yes'
    fi
    if [ "$want" != 'yes' ]; then
      case "$comp" in
        xray)      cfg_f="${AGSBX_DIR_CONFIG:-}/xray.json" ;;
        singbox)   cfg_f="${AGSBX_DIR_CONFIG:-}/sing-box.json" ;;
        caddy)     cfg_f="${AGSBX_DIR_CONFIG:-}/Caddyfile" ;;
        mita)      cfg_f="${AGSBX_DIR_CONFIG:-}/mita.json" ;;
        sub_httpd) cfg_f="${AGSBX_FILE_SUB_CONFIG:-}" ;;
        *)         cfg_f='' ;;
      esac
      [ -n "$cfg_f" ] && [ -f "$cfg_f" ] && [ ! -L "$cfg_f" ] && want='yes'
    fi
    [ "$want" = 'yes' ] && targets="${targets}${targets:+ }${comp}"
  done

  local human=0 c_c='' c_g='' c_y='' c_r='' c_d='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_c=$'\033[36m'; c_g=$'\033[32m'; c_y=$'\033[33m'; c_r=$'\033[31m'; c_d=$'\033[2m'; c_0=$'\033[0m'
  fi

  if [ -n "$targets" ]; then
    for comp in $targets; do
      insp_rc=0 active_st='unknown' pid='0'
      agsbx_svc_inspect "$comp" STATS_SVC 2>/dev/null || insp_rc=$?
      if [ "$insp_rc" -eq 0 ]; then
        _agsbx_kv_get_into STATS_SVC 'active_state' active_st || active_st='unknown'
        _agsbx_kv_get_into STATS_SVC 'main_pid' pid || pid='0'
      fi

      st_key[$cnt]="$comp"
      st_pid[$cnt]="$pid"
      st_b0[$cnt]='0'; st_st0[$cnt]='0'; st_s0[$cnt]='no'
      st_b1[$cnt]='0'; st_st1[$cnt]='0'; st_s1[$cnt]='no'

      if [ "$comp" = 'mita' ]; then
        if [ "$active_st" != 'active' ]; then
          st_state[$cnt]='stopped'
        else
          rpc_rc=0 rpc_st='UNKNOWN'
          if declare -F agsbx_core_mita_rpc_status >/dev/null 2>&1; then
            rpc_st=$(agsbx_core_mita_rpc_status 2>/dev/null) || rpc_rc=$?
          else
            rpc_rc=2
          fi
          if [ "$rpc_rc" -eq 0 ] && [ "$rpc_st" = 'RUNNING' ] && agsbx_proc_valid_pid "$pid"; then
            st_state[$cnt]='running'
            any_running=1
            active_pids="${active_pids}${active_pids:+ }${pid}"
          elif [ "$rpc_rc" -eq 1 ] || [ "$rpc_st" = 'IDLE' ]; then
            st_state[$cnt]='mita_idle'
          else
            # R3-23: NEVER mark RPC failure as running or IDLE
            st_state[$cnt]='mita_rpc_unknown'
          fi
        fi
      else
        if [ "$active_st" = 'active' ] && agsbx_proc_valid_pid "$pid"; then
          st_state[$cnt]='running'
          any_running=1
          active_pids="${active_pids}${active_pids:+ }${pid}"
        else
          st_state[$cnt]='stopped'
        fi
      fi
      cnt=$(( cnt + 1 ))
    done

    # Single shared parallel CPU sample window (#50)
    if [ "$any_running" -eq 1 ]; then
      t0=$(_agsbx_diag_stats_read_uptime 2>/dev/null) || t0='0'
      idx=0
      while [ "$idx" -lt "$cnt" ]; do
        if [ "${st_state[$idx]}" = 'running' ]; then
          if sample=$(agsbx_proc_stat_sample "${st_pid[$idx]}" 2>/dev/null); then
            b0="${sample%% *}"
            st0="${sample##* }"
            st_b0[$idx]="$b0"
            st_st0[$idx]="$st0"
            st_s0[$idx]='yes'
          fi
        fi
        idx=$(( idx + 1 ))
      done

      if [ "$win_sec" != '0' ]; then
        agsbx_ui_wait_start "正在採樣運行中核心的即時 CPU 與連線狀態（${win_sec} 秒）" "$win_sec"
        sleep "$win_sec" 2>/dev/null || sleep 1 2>/dev/null || true
        agsbx_ui_wait_end clear
      fi

      t1=$(_agsbx_diag_stats_read_uptime 2>/dev/null) || t1='0'
      idx=0
      while [ "$idx" -lt "$cnt" ]; do
        if [ "${st_state[$idx]}" = 'running' ]; then
          if sample=$(agsbx_proc_stat_sample "${st_pid[$idx]}" 2>/dev/null); then
            b1="${sample%% *}"
            st1="${sample##* }"
            st_b1[$idx]="$b1"
            st_st1[$idx]="$st1"
            st_s1[$idx]='yes'
          fi
        fi
        idx=$(( idx + 1 ))
      done

      elapsed=$(AGSBX_T0="${t0:-0}" AGSBX_T1="${t1:-0}" LC_ALL=C awk '
        BEGIN {
          t0 = ENVIRON["AGSBX_T0"] + 0
          t1 = ENVIRON["AGSBX_T1"] + 0
          d = t1 - t0
          if (t0 > 0 && t1 > 0 && d > 0.05) printf "%.4f\n", d
          else printf "0\n"
        }
      ')

      # Single ss snapshot across all active managed PIDs (#50)
      if command -v ss >/dev/null 2>&1; then
        if estab_snap=$(ss -H -tnp state established 2>/dev/null); then
          if [ -z "$estab_snap" ] || printf '%s\n' "$estab_snap" | grep -q 'pid='; then
            ss_ok='yes'
            conn_counts=$(printf '%s\n' "$estab_snap" | AGSBX_PIDS="$active_pids" LC_ALL=C awk '
              BEGIN {
                n = split(ENVIRON["AGSBX_PIDS"], arr, /[ \t]+/)
                for (i = 1; i <= n; i++) {
                  if (arr[i] != "") {
                    target[arr[i]] = 1
                    cnt[arr[i]] = 0
                  }
                }
              }
              {
                for (p in target) {
                  if ($0 ~ ("(^|[^A-Za-z0-9_])pid=" p "([,)]|$)")) cnt[p]++
                }
              }
              END {
                for (p in target) printf "%s|%d\n", p, cnt[p]
              }
            ')
          fi
        fi
      fi
    fi

    if [ "$human" -eq 1 ]; then
      agsbx_ui_subsection '核心資源與連線監控'
      printf '  %s%-12s %-8s %-7s %-11s %-9s %-8s %s%s\n' "$c_c" 'Core' 'PID' 'CPU%' 'Mem-RSS' 'Uptime' 'Conn' '狀態' "$c_0"
      printf '  %s%-12s %-8s %-7s %-11s %-9s %-8s %s%s\n' "$c_d" '------------' '--------' '-------' '-----------' '---------' '--------' '--------------' "$c_0"
    else
      printf 'Core Runtime Stats (single /proc + ss snapshot):\n'
      printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' 'Core' 'PID' 'CPU%' 'RSS' 'Uptime' 'TCPConn' 'State'
    fi
    idx=0
    while [ "$idx" -lt "$cnt" ]; do
      comp="${st_key[$idx]}"
      pid="${st_pid[$idx]}"
      case "${st_state[$idx]}" in
        stopped)
          if [ "$human" -eq 1 ]; then
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s已停止%s\n' "$comp" '-' '-' '-' '-' '-' "$c_d" "$c_0"
          else
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" '-' '-' '-' '-' '-' 'stopped'
          fi
          idx=$(( idx + 1 ))
          continue
          ;;
        mita_idle)
          if [ "$human" -eq 1 ]; then
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s代理閒置 (daemon 在線)%s\n' "$comp" "${pid:-0}" '-' '-' '-' '-' "$c_y" "$c_0"
          else
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" "${pid:-0}" '-' '-' '-' '-' 'stopped (daemon active, proxy IDLE)'
          fi
          idx=$(( idx + 1 ))
          continue
          ;;
        mita_rpc_unknown)
          if [ "$human" -eq 1 ]; then
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %sRPC 未知 (查詢失敗 R3-23)%s\n' "$comp" "${pid:-0}" '-' '-' '-' '-' "$c_r" "$c_0"
          else
            printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" "${pid:-0}" '-' '-' '-' '-' 'unknown (daemon active, RPC query failed; R3-23)'
          fi
          idx=$(( idx + 1 ))
          continue
          ;;
      esac

      if [ "${st_s1[$idx]}" != 'yes' ]; then
        if [ "$human" -eq 1 ]; then
          printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s已退出%s\n' "$comp" "$pid" 'N/A' '-' '-' '-' "$c_y" "$c_0"
        else
          printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" "$pid" 'N/A' '-' '-' '-' 'exited'
        fi
        idx=$(( idx + 1 ))
        continue
      fi
      if [ "${st_s0[$idx]}" = 'yes' ] && [ "${st_st1[$idx]}" != "${st_st0[$idx]}" ]; then
        if [ "$human" -eq 1 ]; then
          printf '  %-12s %-8s %-7s %-11s %-9s %-8s %sPID 變更%s\n' "$comp" "$pid" 'N/A' '-' '-' '-' "$c_y" "$c_0"
        else
          printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" "$pid" 'N/A' '-' '-' '-' 'pid-changed'
        fi
        idx=$(( idx + 1 ))
        continue
      fi

      local cpu_str='N/A' rss_kb='' rss_str='-' up_str='-' conn_str='N/A' c_pid='' c_val=''
      if [ "${st_s0[$idx]}" = 'yes' ]; then
        cpu_str=$(AGSBX_B0="${st_b0[$idx]}" AGSBX_B1="${st_b1[$idx]}" AGSBX_CLK="$clk" AGSBX_EL="$elapsed" LC_ALL=C awk '
          BEGIN {
            b0 = ENVIRON["AGSBX_B0"] + 0
            b1 = ENVIRON["AGSBX_B1"] + 0
            c  = ENVIRON["AGSBX_CLK"] + 0
            el = ENVIRON["AGSBX_EL"] + 0
            if (el <= 0.05 || c <= 0 || b1 < b0) { printf "N/A\n"; exit }
            printf "%.1f%%\n", (b1 - b0) * 100.0 / (c * el)
          }
        ')
      fi
      if rss_kb=$(agsbx_proc_read_rss_kb "$pid" 2>/dev/null); then
        rss_str=$(AGSBX_KB="$rss_kb" LC_ALL=C awk 'BEGIN { printf "%.1f MiB\n", (ENVIRON["AGSBX_KB"] + 0) / 1024.0 }')
      fi
      up_str=$(AGSBX_SU="${t1:-0}" AGSBX_ST="${st_st1[$idx]}" AGSBX_CLK="$clk" LC_ALL=C awk '
        BEGIN {
          su = ENVIRON["AGSBX_SU"] + 0
          st = ENVIRON["AGSBX_ST"] + 0
          c  = ENVIRON["AGSBX_CLK"] + 0
          if (su <= 0 || c <= 0) { printf "-\n"; exit }
          s = su - st / c
          if (s < 0) s = 0
          d = int(s / 86400); h = int((s % 86400) / 3600); m = int((s % 3600) / 60)
          if (d > 0) printf "%dd%dh\n", d, h
          else if (h > 0) printf "%dh%dm\n", h, m
          else printf "%dm\n", m
        }
      ')
      if [ "$ss_ok" = 'yes' ]; then
        conn_str='0'
        while IFS='|' read -r c_pid c_val; do
          if [ "$c_pid" = "$pid" ]; then
            conn_str="$c_val"
            break
          fi
        done <<EOF_CONN_MAP
$conn_counts
EOF_CONN_MAP
      fi
      if [ "$comp" = 'mita' ] && [ -f "${AGSBX_FILE_STATE_MITA:-}" ] && agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" STATS_MITA 'mita_state' 1 2>/dev/null; then
        local m_proto=''
        _agsbx_kv_get_into STATS_MITA 'protocol' m_proto || m_proto=''
        if [ "$m_proto" = 'UDP' ] && { [ "$conn_str" = '0' ] || [ "$conn_str" = 'N/A' ]; }; then
          conn_str='UDP'
        fi
      fi
      if [ "$human" -eq 1 ]; then
        printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s運行中%s\n' "$comp" "$pid" "$cpu_str" "$rss_str" "$up_str" "$conn_str" "$c_g" "$c_0"
      else
        printf '  %-12s %-8s %-7s %-11s %-9s %-8s %s\n' "$comp" "$pid" "$cpu_str" "$rss_str" "$up_str" "$conn_str" 'running'
      fi
      idx=$(( idx + 1 ))
    done
  fi

  # System overview (loadavg + meminfo)
  local load_str='unknown' mem_str='unknown'
  if [ -r "${proc_root}/loadavg" ]; then
    load_str=$(LC_ALL=C awk '{ print $1 ", " $2 ", " $3; exit }' "${proc_root}/loadavg" 2>/dev/null) || load_str='unknown'
  fi
  if [ -r "${proc_root}/meminfo" ]; then
    mem_str=$(LC_ALL=C awk '
      /^MemTotal:/     { t = $2 }
      /^MemAvailable:/ { a = $2 }
      END {
        if (t > 0) printf "used %.0f MiB / total %.0f MiB (avail %.0f MiB)\n", (t - a) / 1024, t / 1024, a / 1024
        else printf "unknown\n"
      }
    ' "${proc_root}/meminfo" 2>/dev/null) || mem_str='unknown'
  fi
  if [ "$human" -eq 1 ]; then
    agsbx_ui_subsection '系統負載與網卡流量'
    agsbx_ui_kv_row '系統負載：' "$load_str" 14
    agsbx_ui_kv_row '記憶體：' "$mem_str" 14
  else
    printf 'System Overview: load=[%s]  |  memory=[%s]\n' "$load_str" "$mem_str"
  fi

  # NIC cumulative RX/TX since boot (/proc/net/dev)
  if [ -r "${proc_root}/net/dev" ]; then
    if [ "$human" -eq 1 ]; then
      printf '\n  %s%-12s %-18s %-18s%s\n' "$c_c" '網卡介面' '累計下載 (RX)' '累計上傳 (TX)' "$c_0"
      printf '  %s%-12s %-18s %-18s%s\n' "$c_d" '------------' '--------------' '--------------' "$c_0"
      AGSBX_C_G="$c_g" AGSBX_C_C="$c_c" AGSBX_C_0="$c_0" LC_ALL=C awk '
        function h(b,  u,a,i,n) {
          n = split("B KiB MiB GiB TiB", a, " ")
          i = 1
          while (b >= 1024 && i < n) { b /= 1024; i++ }
          return sprintf((i == 1 ? "%.0f %s" : "%.2f %s"), b, a[i])
        }
        NR > 2 {
          sub(/:/, " ")
          ifc = $1
          if (ifc == "lo" || ifc ~ /^(docker|veth|br-|virbr|tailscale|wg|tun|cni)/) next
          printf "  %-12s %s%-14s%s   %s%-14s%s\n", ifc, ENVIRON["AGSBX_C_G"], h($2 + 0), ENVIRON["AGSBX_C_0"], ENVIRON["AGSBX_C_C"], h($10 + 0), ENVIRON["AGSBX_C_0"]
          trx += ($2 + 0); ttx += ($10 + 0); c++
        }
        END {
          if (c > 1) printf "  %-12s %s%-14s%s   %s%-14s%s\n", "Total", ENVIRON["AGSBX_C_G"], h(trx), ENVIRON["AGSBX_C_0"], ENVIRON["AGSBX_C_C"], h(ttx), ENVIRON["AGSBX_C_0"]
          if (c == 0) print "  （未發現可計費實體網卡介面）"
        }
      ' "${proc_root}/net/dev" 2>/dev/null || true
    else
      printf 'NIC Traffic (since boot):\n'
      LC_ALL=C awk '
        function h(b,  u,a,i,n) {
          n = split("B KiB MiB GiB TiB", a, " ")
          i = 1
          while (b >= 1024 && i < n) { b /= 1024; i++ }
          return sprintf((i == 1 ? "%.0f %s" : "%.2f %s"), b, a[i])
        }
        NR > 2 {
          sub(/:/, " ")
          ifc = $1
          if (ifc == "lo" || ifc ~ /^(docker|veth|br-|virbr|tailscale|wg|tun|cni)/) next
          printf "  %-12s RX=%-14s TX=%-14s\n", ifc, h($2 + 0), h($10 + 0)
          trx += ($2 + 0); ttx += ($10 + 0); c++
        }
        END {
          if (c > 1) printf "  %-12s RX=%-14s TX=%-14s\n", "Total", h(trx), h(ttx)
          if (c == 0) print "  (no billable network interfaces found)"
        }
      ' "${proc_root}/net/dev" 2>/dev/null || true
    fi
  fi

  # Cloudflare active ESTABLISHED TCP snapshot (excludes UDP/QUIC/WARP)
  if command -v ss >/dev/null 2>&1; then
    local cf_ranges cf_filt='' r='' cf_line='' cf_conn='0' cf_out='0' cf_in='0' cf_in_h='0 B' cf_out_h='0 B'
    cf_ranges='104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 162.158.0.0/15 173.245.48.0/20 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 198.41.128.0/17 131.0.72.0/22 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 197.234.240.0/22 2606:4700::/32 2400:cb00::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32'
    for r in $cf_ranges; do
      cf_filt="${cf_filt:+${cf_filt} or }dst ${r}"
    done
    cf_filt="( ${cf_filt} )"
    cf_line=$(ss -tinH state established "$cf_filt" 2>/dev/null | LC_ALL=C awk '
      /^[^ \t]/ { c++ }
      /bytes_sent:|bytes_received:/ {
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^bytes_sent:/) { split($i, a, ":"); s += (a[2] + 0) }
          if ($i ~ /^bytes_received:/) { split($i, a, ":"); r += (a[2] + 0) }
        }
      }
      END { printf "%d %.0f %.0f\n", c + 0, s + 0, r + 0 }
    ') || cf_line='0 0 0'
    IFS=' ' read -r cf_conn cf_out cf_in <<EOF_CF_STAT
${cf_line:-0 0 0}
EOF_CF_STAT
    cf_in_h=$(_agsbx_diag_stats_human_bytes "${cf_in:-0}") || cf_in_h='0 B'
    cf_out_h=$(_agsbx_diag_stats_human_bytes "${cf_out:-0}") || cf_out_h='0 B'
    if [ "$human" -eq 1 ]; then
      printf '\n'
      agsbx_ui_kv_row 'CF TCP 快照：' "${cf_conn:-0} 條活躍連線  |  RX ${cf_in_h}  |  TX ${cf_out_h}  ${c_d}(僅 ESTABLISHED TCP，不含 UDP/QUIC)${c_0}" 14
    else
      printf 'Cloudflare TCP Snapshot: active_conns=%s rx=%s tx=%s (active ESTABLISHED TCP only; excludes UDP/QUIC)\n' \
        "${cf_conn:-0}" "$cf_in_h" "$cf_out_h"
    fi
  fi
  return 0
}
