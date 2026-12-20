# Airgosbx dev2 — L4B Xray Core Provider (P2/S2.3: vlpt; P3/S3.1 expands to all 10 protocols)
# Registers all 5 fail-closed hooks (render, validate, health, export, inventory).
# Zero cross-core calls, zero direct service control, zero live meta/install.json mutation.

[ -n "${_AGSBX_MOD_CORES_XRAY_LOADED:-}" ] && return 0
_AGSBX_MOD_CORES_XRAY_LOADED=1

AGSBX_XRAY_MIN_VERSION='26.3.27'

# Portable JSON string body escaper (mawk/gawk/BusyBox safe; no awk -v)
_agsbx_xray_json_escape() {
  local raw="${1:-}"
  printf '%sx' "$raw" | LC_ALL=C awk '
    BEGIN {
      for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
    }
    {
      if (NR > 1) s = s "\n"
      s = s $0
    }
    END {
      s = substr(s, 1, length(s) - 1)
      out = ""
      n = length(s)
      for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        code = ord[c]
        if (c == "\\")       out = out "\\\\"
        else if (c == "\"")  out = out "\\\""
        else if (code == 8)  out = out "\\b"
        else if (code == 12) out = out "\\f"
        else if (code == 10) out = out "\\n"
        else if (code == 13) out = out "\\r"
        else if (code == 9)  out = out "\\t"
        else if (code < 32)  out = out sprintf("\\u%04x", code)
        else out = out c
      }
      printf "%s", out
    }
  '
}

# Derive Xray listen address & freedom domainStrategy from SPEC ipv.* and optional HOST facts
_agsbx_xray_resolve_ip_settings() {
  local ipv_act ipv_val has_v6 listen_addr='::' strat='UseIP'

  ipv_act=$(agsbx_kv_get SPEC 'ipv.action' 2>/dev/null) || ipv_act='keep'
  ipv_val=$(agsbx_kv_get SPEC 'ipv.value' 2>/dev/null) || ipv_val=''
  has_v6=$(agsbx_kv_get HOST 'host.has_ipv6' 2>/dev/null) || has_v6='yes'

  if [ "$ipv_act" = 'apply' ]; then
    case "$ipv_val" in
      4)     listen_addr='0.0.0.0'; strat='ForceIPv4' ;;
      6)     listen_addr='::';      strat='ForceIPv6' ;;
      '4;6') listen_addr='::';      strat='ForceIPv4v6' ;;
      '6;4') listen_addr='::';      strat='ForceIPv6v4' ;;
    esac
  elif [ "$has_v6" = 'no' ]; then
    listen_addr='0.0.0.0'
  fi

  printf '%s %s\n' "$listen_addr" "$strat"
  return 0
}

# Parse version string from `xray version` output (prints e.g. 26.3.27)
agsbx_core_xray_binary_version() {
  local xray_bin="${1:-${AGSBX_DIR_BIN:-}/xray}"
  local out ver

  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  out=$(agsbx_http_run_clean_env "$xray_bin" version 2>/dev/null) || return 1
  ver=$(printf '%s\n' "$out" | LC_ALL=C awk '/^Xray[ \t]+/ { print $2; exit }')
  ver="${ver#v}"
  if agsbx_semver_valid "$ver"; then
    printf '%s\n' "$ver"
    return 0
  fi
  return 1
}

# Hook 1: render — Write validated candidate config/xray.json to caller-supplied dest path.
# Reads SPEC, PLAN, and secrets_dir (never mutates live config/ directly unless caller points there).
# Args: $1=dest_json, $2=secrets_dir(opt), $3=listen_override(opt), $4=strategy_override(opt), $5=xray_bin(opt for R3-17)
agsbx_core_xray_render() {
  local IFS=$' \t\n'
  local dest_json="${1:-}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local listen_addr="${3:-}"
  local domain_strategy="${4:-}"
  local xray_bin="${5:-}"
  local selected p resolved unsupported=''
  local has_vlpt='no' vlpt_port=''
  local uuid='' priv='' pub='' sid='' sni='' spec_reym='' dekey='' enkey=''
  local ip_pair re_rc=0
  local e_listen e_uuid e_dekey e_sni e_priv e_sid e_strat

  [ -n "$dest_json" ] && [ -n "$secrets_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_json" || [ -L "$dest_json" ] || [ -d "$dest_json" ]; then
    agsbx_log_err "unsafe xray config output path: ${dest_json}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  selected=$(agsbx_kv_get SPEC 'protocols' 2>/dev/null) || selected=''
  for p in $selected; do
    resolved=$(agsbx_proto_resolve_core "$p" "$selected") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    [ "$resolved" = 'xray' ] || continue
    case "$p" in
      vlpt)
        has_vlpt='yes'
        ;;
      *)
        unsupported="${unsupported}${unsupported:+ }${p}"
        ;;
    esac
  done

  if [ -n "$unsupported" ]; then
    agsbx_log_err "xray protocol(s) not implemented in P2/S2.3 (scheduled for P3/S3.1): ${unsupported}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ "$has_vlpt" != 'yes' ]; then
    agsbx_log_err "no enabled xray protocols in SPEC to render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  vlpt_port=$(agsbx_kv_get PLAN 'port.vlpt' 2>/dev/null) || vlpt_port=''
  if ! agsbx_valid_port "$vlpt_port"; then
    agsbx_log_err "missing or invalid planned port for vlpt: ${vlpt_port:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || {
    agsbx_log_err "missing or invalid UUID in ${secrets_dir}/uuid"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # Load single-file reality-xray.kv & verify R3-17 cryptographic pairing before rendering
  agsbx_secrets_load_reality_kv "${secrets_dir}/reality-xray.kv" "$xray_bin" XRAY_RENDER_RE || re_rc=$?
  if [ "$re_rc" -ne 0 ]; then
    if [ "$re_rc" -eq "${AGSBX_EXIT_PLATFORM_ERR:-6}" ]; then
      return "$re_rc"
    fi
    agsbx_log_err "missing, corrupted, or unpaired ${secrets_dir}/reality-xray.kv (R3-17)"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  priv=$(agsbx_kv_get XRAY_RENDER_RE 'private_key' 2>/dev/null) || priv=''
  pub=$(agsbx_kv_get XRAY_RENDER_RE 'public_key' 2>/dev/null) || pub=''
  sid=$(agsbx_kv_get XRAY_RENDER_RE 'short_id' 2>/dev/null) || sid=''
  sni=$(agsbx_kv_get XRAY_RENDER_RE 'sni' 2>/dev/null) || sni=''
  spec_reym=$(agsbx_kv_get SPEC 'common.reym' 2>/dev/null) || spec_reym=''
  if [ -n "$spec_reym" ]; then
    sni="$spec_reym"
  fi

  if ! agsbx_secrets_valid_reality_key "$priv" \
    || ! agsbx_secrets_valid_reality_key "$pub" \
    || ! agsbx_secrets_valid_short_id "$sid" \
    || ! agsbx_valid_domain "$sni"; then
    agsbx_log_err "incomplete or invalid REALITY parameters for vlpt render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if ! agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_RENDER_VE; then
    agsbx_log_err "missing or invalid ${secrets_dir}/vlessenc-xray.kv"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  dekey=$(agsbx_kv_get XRAY_RENDER_VE 'decryption') || return 3
  enkey=$(agsbx_kv_get XRAY_RENDER_VE 'encryption') || return 3
  if ! agsbx_secrets_valid_vlessenc_pair "$dekey" "$enkey"; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -z "$listen_addr" ] || [ -z "$domain_strategy" ]; then
    ip_pair=$(_agsbx_xray_resolve_ip_settings)
    [ -n "$listen_addr" ] || listen_addr="${ip_pair%% *}"
    [ -n "$domain_strategy" ] || domain_strategy="${ip_pair#* }"
  fi

  e_listen=$(_agsbx_xray_json_escape "$listen_addr") || return 1
  e_uuid=$(_agsbx_xray_json_escape "$uuid") || return 1
  e_dekey=$(_agsbx_xray_json_escape "$dekey") || return 1
  e_sni=$(_agsbx_xray_json_escape "$sni") || return 1
  e_priv=$(_agsbx_xray_json_escape "$priv") || return 1
  e_sid=$(_agsbx_xray_json_escape "$sid") || return 1
  e_strat=$(_agsbx_xray_json_escape "$domain_strategy") || return 1

  {
    printf '{\n'
    printf '  "log": {\n'
    printf '    "loglevel": "none"\n'
    printf '  },\n'
    printf '  "inbounds": [\n'
    printf '    {\n'
    printf '      "tag": "reality-vision",\n'
    printf '      "listen": "%s",\n' "$e_listen"
    printf '      "port": %s,\n' "$vlpt_port"
    printf '      "protocol": "vless",\n'
    printf '      "settings": {\n'
    printf '        "clients": [\n'
    printf '          {\n'
    printf '            "id": "%s",\n' "$e_uuid"
    printf '            "email": "agsbx-profile-vl-v2",\n'
    printf '            "flow": "xtls-rprx-vision"\n'
    printf '          }\n'
    printf '        ],\n'
    printf '        "decryption": "%s"\n' "$e_dekey"
    printf '      },\n'
    printf '      "streamSettings": {\n'
    printf '        "network": "tcp",\n'
    printf '        "security": "reality",\n'
    printf '        "realitySettings": {\n'
    printf '          "dest": "%s:443",\n' "$e_sni"
    printf '          "serverNames": [\n'
    printf '            "%s"\n' "$e_sni"
    printf '          ],\n'
    printf '          "privateKey": "%s",\n' "$e_priv"
    printf '          "shortIds": [\n'
    printf '            "%s"\n' "$e_sid"
    printf '          ]\n'
    printf '        }\n'
    printf '      },\n'
    printf '      "sniffing": {\n'
    printf '        "enabled": true,\n'
    printf '        "destOverride": [\n'
    printf '          "http",\n'
    printf '          "tls",\n'
    printf '          "quic"\n'
    printf '        ],\n'
    printf '        "metadataOnly": false\n'
    printf '      }\n'
    printf '    }\n'
    printf '  ],\n'
    printf '  "outbounds": [\n'
    printf '    {\n'
    printf '      "protocol": "freedom",\n'
    printf '      "tag": "direct",\n'
    printf '      "settings": {\n'
    printf '        "domainStrategy": "%s"\n' "$e_strat"
    printf '      }\n'
    printf '    }\n'
    printf '  ],\n'
    printf '  "routing": {\n'
    printf '    "domainStrategy": "IPOnDemand",\n'
    printf '    "rules": []\n'
    printf '  }\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_json" 0600 || return 1

  # Structural self-check via lib/json.sh (rejects malformed JSON or duplicate keys)
  if ! agsbx_json_flatten "$dest_json" >/dev/null; then
    agsbx_fs_safe_remove_file "$dest_json" || true
    agsbx_log_err "rendered Xray JSON failed structural validation"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# Hook 2: validate — Structural JSON check + Xray version gate + official offline `xray run -test -c`
# Args: $1=config_file, $2=xray_bin(opt, defaults to $AGSBX_DIR_BIN/xray)
agsbx_core_xray_validate() {
  local cfg="${1:-}"
  local xray_bin="${2:-${AGSBX_DIR_BIN:-}/xray}"
  local flat='' ver='' needs_pq_ver='no' ver_rc=0 test_err_file

  if [ -z "$cfg" ] || [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -r "$cfg" ]; then
    agsbx_log_err "xray config missing or unsafe for validation: ${cfg:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # 1. Strict JSON check via lib/json.sh (no duplicate keys, valid UTF-8/escapes)
  flat=$(agsbx_json_flatten "$cfg") || {
    agsbx_log_err "xray config failed JSON parser check: ${cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # 2. Verify executable non-symlink xray binary
  if [ -z "$xray_bin" ] || [ ! -x "$xray_bin" ] || [ -L "$xray_bin" ]; then
    agsbx_log_err "xray binary missing or not executable: ${xray_bin:-<empty>}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  # 3. Minimum version gate when any inbound uses post-quantum VLESS Encryption
  if printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    $1 ~ /^\/inbounds\/[0-9]+\/settings\/decryption$/ && $2 == "string" && $3 ~ /^mlkem768x25519plus\./ {
      found = 1; exit
    }
    END { exit (found ? 0 : 1) }
  '; then
    needs_pq_ver='yes'
  fi
  if [ "$needs_pq_ver" = 'yes' ]; then
    ver=$(agsbx_core_xray_binary_version "$xray_bin") || {
      agsbx_log_err "unable to determine Xray version from ${xray_bin}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    }
    agsbx_semver_ge "$ver" "${AGSBX_XRAY_MIN_VERSION:-26.3.27}" || ver_rc=$?
    if [ "$ver_rc" -ne 0 ]; then
      agsbx_log_err "Xray ${ver} is below minimum ${AGSBX_XRAY_MIN_VERSION:-26.3.27} required for VLESS Encryption"
      return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
    fi
  fi

  # 4. Official offline validation under stripped clean environment (unset xray.location.confdir & closed FDs #09)
  test_err_file=$(mktemp "${TMPDIR:-/tmp}/.agsbx-xray-test.XXXXXX") || return 1
  chmod 0600 -- "$test_err_file" || { rm -f -- "$test_err_file"; return 1; }
  if ! agsbx_http_run_clean_env "$xray_bin" run -test -c "$cfg" >/dev/null 2>"$test_err_file"; then
    rm -f -- "$test_err_file"
    agsbx_log_err "official Xray offline validation failed (xray run -test -c); raw output redacted"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  rm -f -- "$test_err_file"
  return 0
}

# Hook 3: health — Read-only Stage 5 verification (active service + live MainPID + owned TCP listener #42/#50)
# Args: $1=plan_ns(opt, default PLAN)
agsbx_core_xray_health() {
  local plan_ns="${1:-PLAN}"
  local insp_rc=0 active_st main_pid starttime vlpt_port listen_rc=0

  agsbx_svc_inspect xray XRAY_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "xray health check failed: cannot inspect service state"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  active_st=$(agsbx_kv_get XRAY_HEALTH_SVC 'active_state' 2>/dev/null) || active_st='unknown'
  main_pid=$(agsbx_kv_get XRAY_HEALTH_SVC 'main_pid' 2>/dev/null) || main_pid='0'
  starttime=$(agsbx_kv_get XRAY_HEALTH_SVC 'starttime' 2>/dev/null) || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "xray health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  vlpt_port=$(agsbx_kv_get "$plan_ns" 'port.vlpt' 2>/dev/null) || vlpt_port=''
  if [ -n "$vlpt_port" ]; then
    agsbx_sys_pid_listens_port "$main_pid" tcp "$vlpt_port" || listen_rc=$?
    if [ "$listen_rc" -ne 0 ]; then
      agsbx_log_err "xray health check failed: PID ${main_pid} not listening on tcp/${vlpt_port} (rc=${listen_rc})"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  return 0
}

# Hook 4: export — Read-only client URI emitter for vlpt (never exposes private_key or decryption)
# Args: $1=host_addr, $2=node_name(opt), $3=secrets_dir(opt), $4=plan_ns(opt, default PLAN)
agsbx_core_xray_export() {
  local host_addr="${1:-}"
  local node_name="${2:-Airgosbx-vlpt}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local plan_ns="${4:-PLAN}"
  local port uuid pub sid sni enkey
  local bracketed_host q_uuid q_enc q_sni q_pbk q_sid q_name

  if ! agsbx_valid_host_or_ip "$host_addr"; then
    agsbx_log_err "invalid export host address: ${host_addr:-<empty>}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  port=$(agsbx_kv_get "$plan_ns" 'port.vlpt' 2>/dev/null) || port=''
  agsbx_valid_port "$port" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  uuid=$(agsbx_secrets_read_uuid "${secrets_dir}/uuid") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_kv_load "${secrets_dir}/reality-xray.kv" XRAY_EXP_RE 'reality_keypair' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  pub=$(agsbx_kv_get XRAY_EXP_RE 'public_key' 2>/dev/null) || pub=''
  sid=$(agsbx_kv_get XRAY_EXP_RE 'short_id' 2>/dev/null) || sid=''
  sni=$(agsbx_kv_get XRAY_EXP_RE 'sni' 2>/dev/null) || sni=''
  agsbx_secrets_load_vlessenc_kv "${secrets_dir}/vlessenc-xray.kv" XRAY_EXP_VE || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  enkey=$(agsbx_kv_get XRAY_EXP_VE 'encryption') || return 3

  if ! agsbx_secrets_valid_reality_key "$pub" \
    || ! agsbx_secrets_valid_short_id "$sid" \
    || ! agsbx_valid_domain "$sni"; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if agsbx_valid_ipv6 "$host_addr"; then
    bracketed_host="[${host_addr}]"
  else
    bracketed_host="$host_addr"
  fi

  q_uuid=$(agsbx_enc_uri_component "$uuid") || return 1
  q_enc=$(agsbx_enc_uri_component "$enkey") || return 1
  q_sni=$(agsbx_enc_uri_component "$sni") || return 1
  q_pbk=$(agsbx_enc_uri_component "$pub") || return 1
  q_sid=$(agsbx_enc_uri_component "$sid") || return 1
  q_name=$(agsbx_enc_uri_component "$node_name") || return 1

  printf 'vless://%s@%s:%s?encryption=%s&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s\n' \
    "$q_uuid" "$bracketed_host" "$port" "$q_enc" "$q_sni" "$q_pbk" "$q_sid" "$q_name"
  return 0
}

# Hook 5: inventory — Authoritative managed paths owned by xray provider
agsbx_core_xray_inventory() {
  cat <<'EOF_XRAY_INV'
bin/xray	file	0700
config/xray.json	file	0600
secrets/reality-xray.kv	file	0600
secrets/vlessenc-xray.kv	file	0600
logs/xray.log	file	0600
run/pids/xray.pid	file	0600
unit:agsbx-xray.service	unit	0644
EOF_XRAY_INV
}

# Self-register all 5 required hooks into L3 core_registry on module load
agsbx_core_register_hooks 'xray' \
  'agsbx_core_xray_render' \
  'agsbx_core_xray_validate' \
  'agsbx_core_xray_health' \
  'agsbx_core_xray_export' \
  'agsbx_core_xray_inventory'
