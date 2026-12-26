# Airgosbx dev2 — L5 Three-State Post-Quantum Cryptography Diagnostics (P5/S5.3, #49)
# Strictly separates evidence tiers:
#   - verified-live        : local TLS 1.3 handshake negotiated an ML-KEM hybrid group
#   - configured (unprobed): explicit config (VLESS ENC mlkem768x25519plus, SS-2022 256-bit,
#                            Caddy explicit ML-KEM curves, or sshd -T effective KexAlgorithms)
#   - inferred (unprobed)  : runtime default (Go >= 1.24 without GODEBUG/config block, or ssh -Q kex)
#   - classical-fallback / misconfigured / stopped / unready / unknown
# Read-only, zero external network calls, zero secret or SSH public key output, non-tainting (returns 0).

[ -n "${_AGSBX_MOD_DIAG_PQC_LOADED:-}" ] && return 0
_AGSBX_MOD_DIAG_PQC_LOADED=1

# Normalize "go1.24" or "go1.24.2" into 3-segment SemVer ("1.24.0" / "1.24.2") for agsbx_semver_ge
_agsbx_diag_pqc_extract_go_ver() {
  local raw="${1:-}"
  local gv=''
  gv=$(printf '%s\n' "$raw" | LC_ALL=C awk '
    {
      s = $0
      if (match(s, /go[0-9]+\.[0-9]+(\.[0-9]+)?/)) {
        v = substr(s, RSTART + 2, RLENGTH - 2)
        n = split(v, a, ".")
        if (n == 2) print a[1] "." a[2] ".0"
        else if (n >= 3) print a[1] "." a[2] "." a[3]
        exit
      }
    }
  ')
  [ -n "$gv" ] || return 1
  printf '%s\n' "$gv"
}

# Read /proc/<pid>/environ for GODEBUG flags that disable ML-KEM
agsbx_diag_pqc_check_proc_godebug() {
  local pid="${1:-}"
  local out_ns="${2:-PQC_GODEBUG}"
  local proc_root="${AGSBX_SYS_PROC_ROOT:-/proc}"
  local gd='' blocked='no' secp_dis='no'

  agsbx_kv_clear "$out_ns" || return 1
  if agsbx_proc_valid_pid "$pid" && [ -r "${proc_root}/${pid}/environ" ]; then
    gd=$(LC_ALL=C tr '\000' '\n' < "${proc_root}/${pid}/environ" 2>/dev/null \
      | LC_ALL=C awk -F= '$1 == "GODEBUG" { sub(/^[^=]*=/, ""); print; exit }')
    case ",${gd}," in
      *',tlsmlkem=0,'*) blocked='yes' ;;
    esac
    case ",${gd}," in
      *',tlssecpmlkem=0,'*) secp_dis='yes' ;;
    esac
  fi
  agsbx_kv_set "$out_ns" 'mlkem_blocked' "$blocked" || return 1
  agsbx_kv_set "$out_ns" 'secp_disabled' "$secp_dis" || return 1
  return 0
}

# List ML-KEM hybrid TLS groups supported by local OpenSSL (colon-separated; single-pass awk)
agsbx_diag_pqc_openssl_mlkem_groups() {
  local groups_out='' matched=''
  command -v openssl >/dev/null 2>&1 || return 1
  groups_out=$(openssl list -tls-groups 2>/dev/null) || return 1
  matched=$(printf '%s\n' "$groups_out" | LC_ALL=C awk '
    {
      s = tolower($0)
      if (s ~ /(^|[^a-z0-9_])x25519mlkem768([^a-z0-9_]|$)/) g1 = 1
      if (s ~ /(^|[^a-z0-9_])secp256r1mlkem768([^a-z0-9_]|$)/) g2 = 1
      if (s ~ /(^|[^a-z0-9_])secp384r1mlkem1024([^a-z0-9_]|$)/) g3 = 1
    }
    END {
      out = ""
      if (g1) out = out (out != "" ? ":" : "") "X25519MLKEM768"
      if (g2) out = out (out != "" ? ":" : "") "SecP256r1MLKEM768"
      if (g3) out = out (out != "" ? ":" : "") "SecP384r1MLKEM1024"
      if (out != "") print out
    }
  ')
  [ -n "$matched" ] || return 1
  printf '%s\n' "$matched"
}

# Probe local loopback TCP TLS 1.3 port using ML-KEM-capable OpenSSL (zero external traffic)
agsbx_diag_pqc_probe_local_tls13() {
  local port="${1:-}"
  local sni="${2:-}"
  local out_ns="${3:-PQC_PROBE}"
  local ossl_ver='' mlkem_groups='' has_mlkem='no' state='skipped' neg_group=''
  local ep='' probe_out=''
  local -a sni_args=()

  agsbx_kv_clear "$out_ns" || return 1
  if command -v openssl >/dev/null 2>&1; then
    ossl_ver=$(openssl version 2>/dev/null | LC_ALL=C awk '{ print $2; exit }')
    if mlkem_groups=$(agsbx_diag_pqc_openssl_mlkem_groups); then
      has_mlkem='yes'
    fi
  fi

  if [ "$has_mlkem" = 'yes' ] && agsbx_valid_port "$port" && agsbx_proc_timeout_probe; then
    if [ -n "$sni" ] && agsbx_valid_domain "$sni"; then
      sni_args=( -servername "$sni" )
    fi
    state='connect_failed'
    for ep in "127.0.0.1:${port}" "[::1]:${port}"; do
      probe_out=$(agsbx_proc_run_timeout 5 openssl s_client -connect "$ep" "${sni_args[@]}" \
        -tls1_3 -groups "${mlkem_groups}:X25519" </dev/null 2>&1) || true
      if printf '%s\n' "$probe_out" | grep -qE 'New, TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3'; then
        neg_group=$(printf '%s\n' "$probe_out" | LC_ALL=C awk -F: '
          /Negotiated TLS1\.3 group/ {
            v = $2
            gsub(/^[ \t]+|[ \t]+$/, "", v)
            if (v != "") { print v; exit }
          }
        ')
        if [ -z "$neg_group" ]; then
          neg_group=$(printf '%s\n' "$probe_out" | LC_ALL=C awk -F: '
            /(Server|Peer) Temp Key/ {
              v = $2
              sub(/,.*$/, "", v)
              gsub(/^[ \t]+|[ \t]+$/, "", v)
              if (v != "") { print v; exit }
            }
          ')
        fi
        if printf '%s' "$neg_group" | grep -qi 'mlkem'; then
          state='pqc_ok'
        else
          state='classical_fallback'
        fi
        break
      fi
    done
  fi

  agsbx_kv_set "$out_ns" 'state' "$state" || return 1
  agsbx_kv_set "$out_ns" 'group' "$neg_group" || return 1
  agsbx_kv_set "$out_ns" 'openssl_ver' "$ossl_ver" || return 1
  agsbx_kv_set "$out_ns" 'openssl_has_mlkem' "$has_mlkem" || return 1
  return 0
}

# Emit one core PQC status line (human-readable colored CJK kv_row on TTY; exact canonical line on non-TTY)
_agsbx_diag_pqc_emit_core() {
  local core="${1:-}" tier="${2:-unknown}" detail="${3:-}"
  if ! agsbx_ui_is_human; then
    printf '  PQC [%s]: %s (%s)\n' "$core" "$tier" "$detail"
    return 0
  fi

  local label="$core" badge="$tier" c_b='' c_d='' c_0=''
  case "$core" in
    xray)    label='Xray：' ;;
    singbox) label='Sing-box：' ;;
    caddy)   label='Caddy：' ;;
    *)       label="${core}：" ;;
  esac
  if agsbx_tty_supports_color 1; then
    c_d=$'\033[2m'; c_0=$'\033[0m'
    case "$tier" in
      verified-live)            c_b=$'\033[1;32m'; badge='實測生效' ;;
      'configured (unprobed)')  c_b=$'\033[32m';   badge='已配置（未探測）' ;;
      'inferred (unprobed)')    c_b=$'\033[36m';   badge='推斷支援（未探測）' ;;
      partial)                  c_b=$'\033[33m';   badge='部分支援' ;;
      classical-fallback)       c_b=$'\033[31m';   badge='回落傳統演算法' ;;
      misconfigured)            c_b=$'\033[1;31m'; badge='配置異常' ;;
      stopped)                  c_b=$'\033[2m';    badge='已停止' ;;
      unready)                  c_b=$'\033[33m';   badge='未就緒' ;;
      *)                        c_b=$'\033[2m';    badge="$tier" ;;
    esac
  else
    case "$tier" in
      verified-live)            badge='實測生效' ;;
      'configured (unprobed)')  badge='已配置（未探測）' ;;
      'inferred (unprobed)')    badge='推斷支援（未探測）' ;;
      partial)                  badge='部分支援' ;;
      classical-fallback)       badge='回落傳統演算法' ;;
      misconfigured)            badge='配置異常' ;;
      stopped)                  badge='已停止' ;;
      unready)                  badge='未就緒' ;;
    esac
  fi
  agsbx_ui_kv_row "$label" "${c_b}${badge}${c_0}  ${c_d}(${detail})${c_0}" 14
}

# Check Xray PQC posture (VLESS ENC mlkem768x25519plus + TLS/Go 1.24+ + loopback handshake)
agsbx_diag_pqc_check_xray() {
  local xr_bin="${AGSBX_DIR_BIN:-}/xray"
  local xr_cfg="${AGSBX_DIR_CONFIG:-}/xray.json"
  local xr_out='' xr_ver='' go_ver='' go_ok='unknown' go_desc='X25519MLKEM768'
  local has_vless_enc='no' has_legacy_vlpt='no' has_std_tls='no' cfg_blocked='no'
  local xr_pid='' xr_run='no' gd_blk='no' gd_secp='no'
  local probe_port='' probe_sni='' p_st='skipped' p_grp='' p_ossl='' p_has_ml='no'
  local ver_info='' reason='' detail='' curve_line=''

  [ -f "$xr_cfg" ] && [ ! -L "$xr_cfg" ] && [ -s "$xr_cfg" ] || return 0
  if [ ! -x "$xr_bin" ] || [ -L "$xr_bin" ]; then
    _agsbx_diag_pqc_emit_core 'xray' 'unready' 'executable binary missing'
    return 0
  fi

  xr_out=$(agsbx_http_run_clean_env "$xr_bin" version 2>/dev/null) || xr_out=''
  xr_ver=$(printf '%s\n' "$xr_out" | LC_ALL=C awk '/^Xray[ \t]+/ { print $2; exit }')
  xr_ver="${xr_ver#v}"
  agsbx_semver_valid "$xr_ver" || xr_ver=''
  go_ver=$(_agsbx_diag_pqc_extract_go_ver "$xr_out" 2>/dev/null) || go_ver=''
  if [ -n "$go_ver" ]; then
    if agsbx_semver_ge "$go_ver" '1.24.0' 2>/dev/null; then
      go_ok='yes'
      if agsbx_semver_ge "$go_ver" '1.26.0' 2>/dev/null; then
        go_desc='X25519MLKEM768+'
      fi
    else
      go_ok='no'
    fi
  fi
  ver_info="Xray ${xr_ver:-unknown}${go_ver:+ / Go ${go_ver}}"

  local xr_scan='' has_xvcdn='no' has_subproxy='no'
  xr_scan=$(LC_ALL=C awk '
    /"decryption"[ \t]*:[ \t]*"mlkem768x25519plus\./ { vless_enc = 1 }
    /"tag"[ \t]*:[ \t]*"reality-vision"/ { in_vl = 1 }
    in_vl && /"decryption"[ \t]*:[ \t]*"none"/ { legacy_vl = 1; in_vl = 0 }
    in_vl && /"streamSettings"/ { in_vl = 0 }
    /"security"[ \t]*:[ \t]*"tls"/ { std_tls = 1 }
    /"maxVersion"[ \t]*:[ \t]*"1\.[012]"/ { blocked = 1 }
    /"tag"[ \t]*:[ \t]*"vlessenc-xhttp-cdn"/ { xvcdn = 1 }
    /"tag"[ \t]*:[ \t]*"sub-https-proxy"/ { subp = 1 }
    /"curvePreferences"[ \t]*:[ \t]*\[/ {
      s = $0
      while (match(s, /"curvePreferences"[ \t]*:[ \t]*\[[^]]*\]/)) {
        seg = tolower(substr(s, RSTART, RLENGTH))
        if (index(seg, "mlkem") == 0) blocked = 1
        s = substr(s, RSTART + RLENGTH)
      }
    }
    END {
      printf "%s %s %s %s %s %s\n",
        (vless_enc ? "yes" : "no"),
        (legacy_vl ? "yes" : "no"),
        (std_tls ? "yes" : "no"),
        (blocked ? "yes" : "no"),
        (xvcdn ? "yes" : "no"),
        (subp ? "yes" : "no")
    }
  ' "$xr_cfg" 2>/dev/null) || xr_scan='no no no no no no'
  IFS=' ' read -r has_vless_enc has_legacy_vlpt has_std_tls cfg_blocked has_xvcdn has_subproxy <<EOF_XR_SCAN
$xr_scan
EOF_XR_SCAN

  if agsbx_svc_inspect xray PQC_XR_SVC 2>/dev/null; then
    local st=''
    _agsbx_kv_get_into PQC_XR_SVC 'active_state' st || st=''
    _agsbx_kv_get_into PQC_XR_SVC 'main_pid' xr_pid || xr_pid=''
    if [ "$st" = 'active' ] && agsbx_proc_valid_pid "$xr_pid"; then
      xr_run='yes'
    fi
  fi
  agsbx_diag_pqc_check_proc_godebug "$xr_pid" PQC_XR_GD
  _agsbx_kv_get_into PQC_XR_GD 'mlkem_blocked' gd_blk || gd_blk='no'
  _agsbx_kv_get_into PQC_XR_GD 'secp_disabled' gd_secp || gd_secp='no'

  if [ "$xr_run" = 'yes' ] && [ "$has_std_tls" = 'yes' ]; then
    if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" PQC_XR_P 'ports' 1 2>/dev/null; then
      if [ "$has_xvcdn" = 'yes' ]; then
        _agsbx_kv_get_into PQC_XR_P 'port.xvcdnpt' probe_port || probe_port=''
      elif [ "$has_subproxy" = 'yes' ]; then
        _agsbx_kv_get_into PQC_XR_P 'port.sub_proxy' probe_port || probe_port=''
      fi
    fi
    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" PQC_XR_C 'cert_active' 1 2>/dev/null; then
      _agsbx_kv_get_into PQC_XR_C 'sni' probe_sni || probe_sni=''
    fi
    if agsbx_valid_port "$probe_port"; then
      agsbx_diag_pqc_probe_local_tls13 "$probe_port" "$probe_sni" PQC_XR_PRB
      _agsbx_kv_get_into PQC_XR_PRB 'state' p_st || p_st='skipped'
      _agsbx_kv_get_into PQC_XR_PRB 'group' p_grp || p_grp=''
      _agsbx_kv_get_into PQC_XR_PRB 'openssl_ver' p_ossl || p_ossl=''
      _agsbx_kv_get_into PQC_XR_PRB 'openssl_has_mlkem' p_has_ml || p_has_ml='no'
    fi
  fi

  [ "$go_ok" = 'no' ] && reason="${reason:+${reason}; }Go ${go_ver} < 1.24"
  [ "$cfg_blocked" = 'yes' ] && reason="${reason:+${reason}; }xray.json restricts TLS/curves without ML-KEM"
  [ "$gd_blk" = 'yes' ] && reason="${reason:+${reason}; }process has GODEBUG=tlsmlkem=0"

  if [ "$p_st" = 'classical_fallback' ]; then
    _agsbx_diag_pqc_emit_core 'xray' 'classical-fallback' "TLS 1.3 handshake negotiated ${p_grp:-classical}; ${reason:-$ver_info}"
  elif [ -n "$reason" ]; then
    _agsbx_diag_pqc_emit_core 'xray' 'misconfigured' "${reason}; ${ver_info}"
  elif [ "$xr_run" != 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'xray' 'stopped' "${ver_info}$([ "$has_vless_enc" = 'yes' ] && printf '; VLESS ENC mlkem768x25519plus configured')"
  else
    [ "$has_vless_enc" = 'yes' ] && detail='VLESS ENC mlkem768x25519plus'
    if [ "$p_st" = 'pqc_ok' ]; then
      detail="${detail:+${detail}; }local TLS 1.3 verified: ${p_grp}"
    elif [ "$go_ok" = 'yes' ]; then
      [ "$gd_secp" = 'yes' ] && go_desc='X25519MLKEM768'
      detail="${detail:+${detail}; }TLS inferred ${go_desc} (unprobed"
      if [ "$p_has_ml" != 'yes' ] && agsbx_valid_port "$probe_port"; then
        detail="${detail}: OpenSSL ${p_ossl:-unknown} lacks ML-KEM"
      elif [ "$p_st" = 'connect_failed' ]; then
        detail="${detail}: loopback probe unreachable"
      fi
      detail="${detail})"
    fi
    if [ "$has_legacy_vlpt" = 'yes' ]; then
      _agsbx_diag_pqc_emit_core 'xray' 'partial' "${detail}; legacy vlpt decryption=none; ${ver_info}"
    elif [ "$p_st" = 'pqc_ok' ]; then
      _agsbx_diag_pqc_emit_core 'xray' 'verified-live' "${detail}; ${ver_info}"
    elif [ "$has_vless_enc" = 'yes' ]; then
      _agsbx_diag_pqc_emit_core 'xray' 'configured (unprobed)' "${detail}; ${ver_info}"
    elif [ "$go_ok" = 'yes' ]; then
      _agsbx_diag_pqc_emit_core 'xray' 'inferred (unprobed)' "${detail}; ${ver_info}"
    else
      _agsbx_diag_pqc_emit_core 'xray' 'unknown' "${ver_info}"
    fi
  fi
  return 0
}

# Check Sing-box PQC posture (TLS/QUIC + SS-2022 256-bit + Any-Reality boundary)
agsbx_diag_pqc_check_singbox() {
  local sb_bin="${AGSBX_DIR_BIN:-}/sing-box"
  local sb_cfg="${AGSBX_DIR_CONFIG:-}/sing-box.json"
  local sb_out='' sb_ver='' go_ver='' go_ok='unknown' go_desc='X25519MLKEM768'
  local has_std_tls='no' has_arpt='no' has_ss256='no' has_ss128='no' cfg_blocked='no'
  local sb_pid='' sb_run='no' gd_blk='no' gd_secp='no'
  local probe_port='' probe_sni='' p_st='skipped' p_grp='' p_ossl='' p_has_ml='no'
  local ver_info='' reason='' detail='' extra='' curve_line=''

  [ -f "$sb_cfg" ] && [ ! -L "$sb_cfg" ] && [ -s "$sb_cfg" ] || return 0
  if [ ! -x "$sb_bin" ] || [ -L "$sb_bin" ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'unready' 'executable binary missing'
    return 0
  fi

  sb_out=$(agsbx_http_run_clean_env "$sb_bin" version 2>/dev/null) || sb_out=''
  sb_ver=$(printf '%s\n' "$sb_out" | LC_ALL=C awk '/^sing-box[ \t]+version[ \t]+/ { print $3; exit }')
  sb_ver="${sb_ver#v}"
  agsbx_semver_valid "$sb_ver" || sb_ver=''
  go_ver=$(_agsbx_diag_pqc_extract_go_ver "$sb_out" 2>/dev/null) || go_ver=''
  if [ -n "$go_ver" ]; then
    if agsbx_semver_ge "$go_ver" '1.24.0' 2>/dev/null; then
      go_ok='yes'
      if agsbx_semver_ge "$go_ver" '1.26.0' 2>/dev/null; then
        go_desc='X25519MLKEM768+'
      fi
    else
      go_ok='no'
    fi
  fi
  ver_info="Sing-box ${sb_ver:-unknown}${go_ver:+ / Go ${go_ver}}"

  local sb_scan='' has_anytls='no' has_sb_subproxy='no'
  sb_scan=$(LC_ALL=C awk '
    /"tag"[ \t]*:[ \t]*"(hy2-sb|tuic5-sb|anytls-sb|sub-https-proxy)"/ { std_tls = 1 }
    /"tag"[ \t]*:[ \t]*"anyreality-sb"/ { arpt = 1 }
    /"tag"[ \t]*:[ \t]*"anytls-sb"/ { anytls = 1 }
    /"tag"[ \t]*:[ \t]*"sub-https-proxy"/ { subp = 1 }
    /"method"[ \t]*:[ \t]*"2022-blake3-aes-256-gcm"/ { ss256 = 1 }
    /"method"[ \t]*:[ \t]*"2022-blake3-aes-128-gcm"/ { ss128 = 1 }
    /"max_version"[ \t]*:[ \t]*"1\.[012]"/ { blocked = 1 }
    /"curve_preferences"[ \t]*:[ \t]*\[/ {
      s = $0
      while (match(s, /"curve_preferences"[ \t]*:[ \t]*\[[^]]*\]/)) {
        seg = tolower(substr(s, RSTART, RLENGTH))
        if (index(seg, "mlkem") == 0) blocked = 1
        s = substr(s, RSTART + RLENGTH)
      }
    }
    END {
      printf "%s %s %s %s %s %s %s\n",
        (std_tls ? "yes" : "no"),
        (arpt ? "yes" : "no"),
        (ss256 ? "yes" : "no"),
        (ss128 ? "yes" : "no"),
        (blocked ? "yes" : "no"),
        (anytls ? "yes" : "no"),
        (subp ? "yes" : "no")
    }
  ' "$sb_cfg" 2>/dev/null) || sb_scan='no no no no no no no'
  IFS=' ' read -r has_std_tls has_arpt has_ss256 has_ss128 cfg_blocked has_anytls has_sb_subproxy <<EOF_SB_SCAN
$sb_scan
EOF_SB_SCAN

  if agsbx_svc_inspect singbox PQC_SB_SVC 2>/dev/null; then
    local st=''
    _agsbx_kv_get_into PQC_SB_SVC 'active_state' st || st=''
    _agsbx_kv_get_into PQC_SB_SVC 'main_pid' sb_pid || sb_pid=''
    if [ "$st" = 'active' ] && agsbx_proc_valid_pid "$sb_pid"; then
      sb_run='yes'
    fi
  fi
  agsbx_diag_pqc_check_proc_godebug "$sb_pid" PQC_SB_GD
  _agsbx_kv_get_into PQC_SB_GD 'mlkem_blocked' gd_blk || gd_blk='no'
  _agsbx_kv_get_into PQC_SB_GD 'secp_disabled' gd_secp || gd_secp='no'

  if [ "$sb_run" = 'yes' ] && [ "$has_std_tls" = 'yes' ]; then
    if [ -f "${AGSBX_FILE_STATE_PORTS:-}" ] && agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" PQC_SB_P 'ports' 1 2>/dev/null; then
      if [ "$has_anytls" = 'yes' ]; then
        _agsbx_kv_get_into PQC_SB_P 'port.anpt' probe_port || probe_port=''
      elif [ "$has_sb_subproxy" = 'yes' ]; then
        _agsbx_kv_get_into PQC_SB_P 'port.sub_proxy' probe_port || probe_port=''
      fi
    fi
    if [ -f "${AGSBX_FILE_CERT_ACTIVE:-}" ] && agsbx_kv_load "${AGSBX_FILE_CERT_ACTIVE}" PQC_SB_C 'cert_active' 1 2>/dev/null; then
      _agsbx_kv_get_into PQC_SB_C 'sni' probe_sni || probe_sni=''
    fi
    if agsbx_valid_port "$probe_port"; then
      agsbx_diag_pqc_probe_local_tls13 "$probe_port" "$probe_sni" PQC_SB_PRB
      _agsbx_kv_get_into PQC_SB_PRB 'state' p_st || p_st='skipped'
      _agsbx_kv_get_into PQC_SB_PRB 'group' p_grp || p_grp=''
      _agsbx_kv_get_into PQC_SB_PRB 'openssl_ver' p_ossl || p_ossl=''
      _agsbx_kv_get_into PQC_SB_PRB 'openssl_has_mlkem' p_has_ml || p_has_ml='no'
    fi
  fi

  [ "$go_ok" = 'no' ] && [ "$has_std_tls" = 'yes' ] && reason="${reason:+${reason}; }Go ${go_ver} < 1.24"
  [ "$cfg_blocked" = 'yes' ] && reason="${reason:+${reason}; }sing-box.json restricts TLS/curves without ML-KEM"
  [ "$gd_blk" = 'yes' ] && [ "$has_std_tls" = 'yes' ] && reason="${reason:+${reason}; }process has GODEBUG=tlsmlkem=0"

  [ "$has_ss256" = 'yes' ] && extra="${extra:+${extra}; }SS-2022 256-bit key"
  [ "$has_ss128" = 'yes' ] && extra="${extra:+${extra}; }SS-2022 legacy 128-bit key"
  [ "$has_arpt" = 'yes' ] && extra="${extra:+${extra}; }Any-Reality limited by upstream REALITY"

  if [ "$p_st" = 'classical_fallback' ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'classical-fallback' "TLS 1.3 handshake negotiated ${p_grp:-classical}; ${reason:-$ver_info}"
  elif [ -n "$reason" ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'misconfigured' "${reason}; ${ver_info}"
  elif [ "$sb_run" != 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'stopped' "${ver_info}${extra:+; ${extra}}"
  elif [ "$p_st" = 'pqc_ok' ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'verified-live' "local TLS 1.3 verified: ${p_grp}${extra:+; ${extra}}; ${ver_info}"
  elif [ "$has_std_tls" = 'yes' ] && [ "$go_ok" = 'yes' ]; then
    [ "$gd_secp" = 'yes' ] && go_desc='X25519MLKEM768'
    detail="TLS inferred ${go_desc} (unprobed"
    if [ "$p_has_ml" != 'yes' ] && agsbx_valid_port "$probe_port"; then
      detail="${detail}: OpenSSL ${p_ossl:-unknown} lacks ML-KEM"
    elif [ "$p_st" = 'connect_failed' ]; then
      detail="${detail}: loopback probe unreachable"
    fi
    detail="${detail})"
    _agsbx_diag_pqc_emit_core 'singbox' 'inferred (unprobed)' "${detail}${extra:+; ${extra}}; ${ver_info}"
  elif [ "$has_ss256" = 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'singbox' 'configured (unprobed)' "${extra}; ${ver_info}"
  else
    _agsbx_diag_pqc_emit_core 'singbox' 'unknown' "${ver_info}${extra:+; ${extra}}"
  fi
  return 0
}

# Check Caddy / NaiveProxy PQC posture
agsbx_diag_pqc_check_caddy() {
  local cd_bin="${AGSBX_DIR_BIN:-}/caddy"
  local cd_cfg="${AGSBX_DIR_CONFIG:-}/Caddyfile"
  local cd_out='' go_ver='' go_ok='unknown' go_desc='X25519MLKEM768'
  local cfg_blocked='no' explicit_mlkem='no' cd_pid='' cd_run='no' gd_blk='no'
  local probe_sni='' p_st='skipped' p_grp='' p_ossl='' p_has_ml='no'
  local ver_info='' reason=''

  [ -f "$cd_cfg" ] && [ ! -L "$cd_cfg" ] && [ -s "$cd_cfg" ] || return 0
  if [ ! -x "$cd_bin" ] || [ -L "$cd_bin" ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'unready' 'executable binary missing'
    return 0
  fi

  cd_out=$(agsbx_http_run_clean_env "$cd_bin" version 2>/dev/null) || cd_out=''
  go_ver=$(_agsbx_diag_pqc_extract_go_ver "$cd_out" 2>/dev/null) || go_ver=''
  if [ -n "$go_ver" ]; then
    if agsbx_semver_ge "$go_ver" '1.24.0' 2>/dev/null; then
      go_ok='yes'
      agsbx_semver_ge "$go_ver" '1.26.0' 2>/dev/null && go_desc='X25519MLKEM768+'
    else
      go_ok='no'
    fi
  fi
  ver_info="Caddy${go_ver:+ / Go ${go_ver}}"

  local cd_scan=''
  cd_scan=$(LC_ALL=C awk '
    {
      s = tolower($0)
      if (s ~ /^[ \t]*protocols[ \t].*tls1\.2[ \t]*$/) blocked = 1
      if (s ~ /^[ \t]*curves[ \t]+/) {
        if (index(s, "mlkem") > 0) expl = 1
        else blocked = 1
      }
    }
    END {
      printf "%s %s\n", (blocked ? "yes" : "no"), (expl ? "yes" : "no")
    }
  ' "$cd_cfg" 2>/dev/null) || cd_scan='no no'
  IFS=' ' read -r cfg_blocked explicit_mlkem <<EOF_CD_SCAN
$cd_scan
EOF_CD_SCAN

  if agsbx_svc_inspect caddy PQC_CD_SVC 2>/dev/null; then
    local st=''
    _agsbx_kv_get_into PQC_CD_SVC 'active_state' st || st=''
    _agsbx_kv_get_into PQC_CD_SVC 'main_pid' cd_pid || cd_pid=''
    [ "$st" = 'active' ] && agsbx_proc_valid_pid "$cd_pid" && cd_run='yes'
  fi
  agsbx_diag_pqc_check_proc_godebug "$cd_pid" PQC_CD_GD
  _agsbx_kv_get_into PQC_CD_GD 'mlkem_blocked' gd_blk || gd_blk='no'

  if [ "$cd_run" = 'yes' ]; then
    if [ -f "${AGSBX_FILE_STATE_DEPLOY:-}" ] && agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" PQC_CD_DEP 'deployment' 1 2>/dev/null; then
      _agsbx_kv_get_into PQC_CD_DEP 'naive_domain' probe_sni || probe_sni=''
    fi
    agsbx_diag_pqc_probe_local_tls13 '443' "$probe_sni" PQC_CD_PRB
    _agsbx_kv_get_into PQC_CD_PRB 'state' p_st || p_st='skipped'
    _agsbx_kv_get_into PQC_CD_PRB 'group' p_grp || p_grp=''
    _agsbx_kv_get_into PQC_CD_PRB 'openssl_ver' p_ossl || p_ossl=''
    _agsbx_kv_get_into PQC_CD_PRB 'openssl_has_mlkem' p_has_ml || p_has_ml='no'
  fi

  [ "$go_ok" = 'no' ] && reason="${reason:+${reason}; }Go ${go_ver} < 1.24"
  [ "$cfg_blocked" = 'yes' ] && reason="${reason:+${reason}; }Caddyfile restricts TLS/curves without ML-KEM"
  [ "$gd_blk" = 'yes' ] && reason="${reason:+${reason}; }process has GODEBUG=tlsmlkem=0"

  if [ "$p_st" = 'classical_fallback' ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'classical-fallback' "TLS 1.3 handshake negotiated ${p_grp:-classical}; ${reason:-$ver_info}"
  elif [ -n "$reason" ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'misconfigured' "${reason}; ${ver_info}"
  elif [ "$cd_run" != 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'stopped' "${ver_info}"
  elif [ "$p_st" = 'pqc_ok' ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'verified-live' "local TLS 1.3 verified: ${p_grp}; ${ver_info}"
  elif [ "$explicit_mlkem" = 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'configured (unprobed)' "Caddyfile includes ML-KEM; OpenSSL ${p_ossl:-unknown} lacks ML-KEM or probe skipped; ${ver_info}"
  elif [ "$go_ok" = 'yes' ]; then
    _agsbx_diag_pqc_emit_core 'caddy' 'inferred (unprobed)' "default ${go_desc}; ${ver_info}"
  else
    _agsbx_diag_pqc_emit_core 'caddy' 'unknown' "${ver_info}"
  fi
  return 0
}

# Read-only OpenSSL & OpenSSH local PQC capability report (zero public key/fingerprint/comment output)
agsbx_diag_pqc_check_openssl_ssh() {
  local ossl_ver='' ossl_groups='' sshd_bin='' ssh_bin='' sshd_ver='' ssh_ver=''
  local sshd_kex='' ssh_kex='' kex_src='' kex_tier='' kex_scope='' g=''

  local human=0 c_g='' c_y='' c_d='' c_c='' c_0=''
  if agsbx_ui_is_human; then human=1; fi
  if [ "$human" -eq 1 ] && agsbx_tty_supports_color 1; then
    c_g=$'\033[32m'; c_y=$'\033[33m'; c_d=$'\033[2m'; c_c=$'\033[36m'; c_0=$'\033[0m'
  fi

  if [ "$human" -eq 1 ]; then
    agsbx_ui_subsection '系統加密與 OpenSSH 後量子能力（本機唯讀）'
  else
    printf 'Crypto & SSH PQC (local, read-only):\n'
  fi
  if command -v openssl >/dev/null 2>&1; then
    ossl_ver=$(openssl version 2>/dev/null | head -n 1)
    if ossl_groups=$(agsbx_diag_pqc_openssl_mlkem_groups); then
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row 'OpenSSL：' "${ossl_ver:-installed}  ${c_g}支援 ML-KEM (${ossl_groups})${c_0}" 14
      else
        printf '  OpenSSL: %s | ML-KEM TLS groups: supported (%s)\n' "${ossl_ver:-installed}" "$ossl_groups"
      fi
    else
      if [ "$human" -eq 1 ]; then
        agsbx_ui_kv_row 'OpenSSL：' "${ossl_ver:-installed}  ${c_d}不含 ML-KEM（需 >= 3.5；不影響 Go 核心）${c_0}" 14
      else
        printf '  OpenSSL: %s | ML-KEM TLS groups: not supported (requires OpenSSL >= 3.5; does not affect Go cores)\n' "${ossl_ver:-installed}"
      fi
    fi
  else
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSL：' "${c_y}未安裝${c_0}" 14
    else
      printf '  OpenSSL: not installed\n'
    fi
  fi

  sshd_bin=$(command -v sshd 2>/dev/null || true)
  if [ -z "$sshd_bin" ]; then
    for g in /usr/sbin/sshd /sbin/sshd /usr/local/sbin/sshd; do
      [ -x "$g" ] && { sshd_bin="$g"; break; }
    done
  fi
  ssh_bin=$(command -v ssh 2>/dev/null || true)

  if [ -n "$sshd_bin" ]; then
    sshd_ver=$("$sshd_bin" -V 2>&1 | grep -m 1 -oE 'OpenSSH_[^ ,]+' || true)
    if agsbx_sys_is_root; then
      sshd_kex=$("$sshd_bin" -T 2>/dev/null | LC_ALL=C awk '$1 == "kexalgorithms" { print $2; exit }') || sshd_kex=''
    fi
  fi
  if [ -n "$ssh_bin" ]; then
    ssh_ver=$("$ssh_bin" -V 2>&1 | grep -m 1 -oE 'OpenSSH_[^ ,]+' || true)
    ssh_kex=$("$ssh_bin" -Q kex 2>/dev/null | LC_ALL=C tr '\n' ',') || ssh_kex=''
  fi

  if [ -n "$sshd_kex" ]; then
    kex_src="$sshd_kex"
    kex_tier='configured (unprobed)'
    kex_scope='sshd -T effective KexAlgorithms'
  elif [ -n "$ssh_kex" ]; then
    kex_src="$ssh_kex"
    kex_tier='inferred (unprobed)'
    kex_scope='ssh -Q kex only (sshd effective config unconfirmed)'
  fi

  if [ -z "$sshd_bin" ] && [ -z "$ssh_bin" ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "${c_d}未安裝${c_0}" 14
    else
      printf '  OpenSSH: not installed\n'
    fi
  elif [ -z "$kex_src" ]; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "sshd=${sshd_ver:-無} ssh=${ssh_ver:-無}  ${c_d}PQC KEX 未知${c_0}" 14
    else
      printf '  OpenSSH: sshd=%s ssh=%s | PQC KEX: unknown\n' "${sshd_ver:-absent}" "${ssh_ver:-absent}"
    fi
  elif printf '%s' "$kex_src" | grep -q 'mlkem768x25519-sha256'; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "${c_g}支援 mlkem768x25519-sha256${c_0}  ${c_d}(${sshd_ver:-absent} | ${kex_tier} | ${kex_scope})${c_0}" 14
    else
      printf '  OpenSSH: sshd=%s ssh=%s | PQC KEX: %s (mlkem768x25519-sha256 via %s; no live SSH handshake)\n' \
        "${sshd_ver:-absent}" "${ssh_ver:-absent}" "$kex_tier" "$kex_scope"
    fi
  elif printf '%s' "$kex_src" | grep -q 'sntrup761x25519-sha512'; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "${c_c}支援 sntrup761x25519-sha512${c_0}  ${c_d}(${sshd_ver:-absent} | 升級 >= 10.0 可得 ML-KEM)${c_0}" 14
    else
      printf '  OpenSSH: sshd=%s ssh=%s | PQC KEX: %s (sntrup761x25519-sha512 via %s; upgrade >= 10.0 for ML-KEM)\n' \
        "${sshd_ver:-absent}" "${ssh_ver:-absent}" "$kex_tier" "$kex_scope"
    fi
  elif [ -n "$sshd_kex" ] && printf '%s' "$ssh_kex" | grep -qE 'mlkem768x25519-sha256|sntrup761x25519-sha512'; then
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "${c_y}已停用${c_0}  ${c_d}(二進位支援但 sshd KexAlgorithms 已排除)${c_0}" 14
    else
      printf '  OpenSSH: sshd=%s ssh=%s | PQC KEX: disabled (supported by binary but excluded from sshd KexAlgorithms)\n' \
        "${sshd_ver:-absent}" "${ssh_ver:-absent}"
    fi
  else
    if [ "$human" -eq 1 ]; then
      agsbx_ui_kv_row 'OpenSSH：' "${c_d}僅傳統 KEX${c_0}  ${c_d}(sshd=${sshd_ver:-無} ssh=${ssh_ver:-無})${c_0}" 14
    else
      printf '  OpenSSH: sshd=%s ssh=%s | PQC KEX: unsupported (classical KEX only)\n' \
        "${sshd_ver:-absent}" "${ssh_ver:-absent}"
    fi
  fi
  return 0
}

# Report PQC posture across all configured proxy cores (non-tainting; always returns 0)
agsbx_diag_pqc_report_cores() {
  local any='no'
  local f=''
  for f in "${AGSBX_DIR_CONFIG:-}/xray.json" "${AGSBX_DIR_CONFIG:-}/sing-box.json" "${AGSBX_DIR_CONFIG:-}/Caddyfile"; do
    if [ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ]; then
      any='yes'
      break
    fi
  done
  [ "$any" = 'yes' ] || return 0

  if agsbx_ui_is_human; then
    agsbx_ui_subsection '後量子加密 (PQC) 狀態'
  else
    printf 'Post-Quantum Cryptography (PQC):\n'
  fi
  agsbx_diag_pqc_check_xray || true
  agsbx_diag_pqc_check_singbox || true
  agsbx_diag_pqc_check_caddy || true
  return 0
}
