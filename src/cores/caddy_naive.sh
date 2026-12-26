# Airgosbx dev2 — L4B Caddy / NaiveProxy Core Provider (P4/S4.2)
# Registers all 5 fail-closed hooks (render, validate, health, export, inventory).
# Enforces:
# - #23 Hardened Caddyfile (order forward_proxy first, unix socket admin|0600, storage in certs/caddy,
#   p384 TLS, X-Robots-Tag, unauth CONNECT 405, /robots.txt, private-IP ACL or sidecar upstream,
#   read-only GET/HEAD/OPTIONS reverse_proxy with full auth/proxy header stripping & Location rewrite)
# - Supply-chain amd64 dl / xcaddy+go build gates (arm64 dl -> exit 6, missing go/xcaddy -> exit 6)
# - Shared TLS certificate import from certs/caddy/ into immutable certs/releases/<gen>/ (#20)
# - Zero-downtime Caddy preservation during `rep` when candidate Caddyfile is unchanged
# - #36 NaiveProxy secondary sidecar verification (never silently degrades to direct)

[ -n "${_AGSBX_MOD_CORES_CADDY_LOADED:-}" ] && return 0
_AGSBX_MOD_CORES_CADDY_LOADED=1

AGSBX_CADDY_CERT_WAIT_TRIES="${AGSBX_CADDY_CERT_WAIT_TRIES:-40}"
AGSBX_CADDY_CERT_POLL_SLEEP="${AGSBX_CADDY_CERT_POLL_SLEEP:-0.5}"

# --- 1. Credential & Binary Staging Helpers ---

# Validate NaiveProxy username or password (1..128 chars, no ctrl bytes, ':', '\', or '{$')
agsbx_core_caddy_valid_cred() {
  local val="${1:-}"
  local rc_ctrl=0
  [ -n "$val" ] && [ "${#val}" -le 128 ] || return 1
  agsbx_str_has_ctrl "$val" || rc_ctrl=$?
  [ "$rc_ctrl" -eq 1 ] || return 1
  case "$val" in
    *':'*|*'\\'*|*'{\$'*|*'{$'*) return 1 ;;
  esac
  return 0
}

# Load and strictly validate secrets/naive.kv into out_ns
agsbx_core_caddy_load_creds() {
  local file="${1:-${AGSBX_FILE_SECRET_NAIVE:-}}"
  local out_ns="${2:-CADDY_CRED}"
  local user='' pass='' dom='' site=''

  [ -n "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 3
  agsbx_kv_load "$file" "$out_ns" 'naive_credentials' 1 || return 3
  _agsbx_kv_get_into "$out_ns" 'username' user || return 3
  _agsbx_kv_get_into "$out_ns" 'password' pass || return 3
  _agsbx_kv_get_into "$out_ns" 'domain' dom || return 3
  _agsbx_kv_get_into "$out_ns" 'site' site || return 3

  agsbx_core_caddy_valid_cred "$user" || return 3
  agsbx_core_caddy_valid_cred "$pass" || return 3
  agsbx_valid_domain "$dom" || return 3
  agsbx_valid_domain "$site" || return 3
  [ "$(agsbx_normalize_domain "$dom")" != "$(agsbx_normalize_domain "$site")" ] || return 3
  return 0
}

# Stage secrets/naive.kv (options override existing; existing reused on rep; CSPRNG fallback)
# Args: $1=dest_kv, $2=domain, $3=site, $4=email, $5=existing_kv(opt)
agsbx_core_caddy_prepare_creds() {
  local dest_kv="${1:-}"
  local domain="${2:-}"
  local site="${3:-mirror.us.leaseweb.net}"
  local email="${4:-}"
  local existing_kv="${5:-}"
  local user='' pass='' old_ok='no'

  [ -n "$dest_kv" ] && agsbx_valid_domain "$domain" && agsbx_valid_domain "$site" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  domain=$(agsbx_normalize_domain "$domain") || return 2
  site=$(agsbx_normalize_domain "$site") || return 2
  if [ "$domain" = "$site" ]; then
    agsbx_log_err "naivesite cannot equal naive domain (${domain}); refusing reverse-proxy loop"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  [ -n "$email" ] || email="admin@${domain}"

  if [ -n "$existing_kv" ] && [ -f "$existing_kv" ] && [ ! -L "$existing_kv" ]; then
    if agsbx_core_caddy_load_creds "$existing_kv" CADDY_OLD_CRED 2>/dev/null; then
      old_ok='yes'
    fi
  fi

  if [ "$(agsbx_opt_state 'naiveuser')" = 'value' ]; then
    user=$(agsbx_opt_get 'naiveuser') || return 2
  elif [ "$old_ok" = 'yes' ]; then
    _agsbx_kv_get_into CADDY_OLD_CRED 'username' user || user=''
  fi
  if [ -z "$user" ]; then
    user="n$(agsbx_secrets_rand_hex 6)" || return 1
  fi

  if [ "$(agsbx_opt_state 'naivepass')" = 'value' ]; then
    pass=$(agsbx_opt_get 'naivepass') || return 2
  elif [ "$old_ok" = 'yes' ]; then
    _agsbx_kv_get_into CADDY_OLD_CRED 'password' pass || pass=''
  fi
  if [ -z "$pass" ]; then
    pass=$(agsbx_secrets_rand_hex 12) || return 1
  fi

  if ! agsbx_core_caddy_valid_cred "$user" || ! agsbx_core_caddy_valid_cred "$pass"; then
    agsbx_log_err "invalid NaiveProxy username or password (must not contain ':', '\\', '{\$', or control chars)"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  agsbx_kv_clear CADDY_NEW_CRED || return 1
  agsbx_kv_set CADDY_NEW_CRED 'domain' "$domain" || return 1
  agsbx_kv_set CADDY_NEW_CRED 'email' "$email" || return 1
  agsbx_kv_set CADDY_NEW_CRED 'password' "$pass" || return 1
  agsbx_kv_set CADDY_NEW_CRED 'site' "$site" || return 1
  agsbx_kv_set CADDY_NEW_CRED 'username' "$user" || return 1
  agsbx_kv_write "$dest_kv" CADDY_NEW_CRED 'naive_credentials' 1 0600
}

_agsbx_core_caddy_xcaddy_build_cmd() {
  (
    cd "$1" && env -u GODEBUG xcaddy build \
      --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@naive \
      --output "$2"
  )
}

# Stage Caddy binary (reuses existing when mode=reuse, downloads amd64 via supply_chain for dl,
# or builds with preinstalled go + xcaddy for build — strictly D-3 exit 6 if build tools absent).
# Args: $1=stage_dir, $2=build_mode(reuse|dl|build), $3=existing_bin(opt), $4=arch(opt)
agsbx_core_caddy_stage_binary() {
  local stage_dir="${1:-}"
  local build_mode="${2:-dl}"
  local existing_bin="${3:-${AGSBX_DIR_BIN:-}/caddy}"
  local arch="${4:-}"
  local out_bin="${stage_dir}/caddy"
  local sc_rc=0

  [ -n "$stage_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  # Fail-closed platform/tool gates BEFORE directory creation or network traffic (D-3)
  case "$build_mode" in
    reuse)
      if [ -n "$existing_bin" ] && [ -x "$existing_bin" ] && [ ! -L "$existing_bin" ]; then
        agsbx_fs_ensure_dir "$stage_dir" 0700 "$stage_dir" || return 1
        cp -- "$existing_bin" "$out_bin" && chmod 0700 -- "$out_bin" || return 1
        printf '%s\n' "$out_bin"
        return 0
      fi
      ;;
    dl) ;;
    build)
      if ! command -v go >/dev/null 2>&1 || ! command -v xcaddy >/dev/null 2>&1; then
        agsbx_log_err "naivebuild=build requires preinstalled 'go' and 'xcaddy' (D-3: automatic installation is forbidden)"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
      ;;
    *)
      agsbx_log_err "unsupported naivebuild mode: ${build_mode}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  case "$build_mode" in
    dl|reuse)
      if [ -z "$arch" ]; then
        arch=$(agsbx_sys_detect_arch) || return $?
      else
        arch=$(agsbx_sys_normalize_arch "$arch") || return $?
      fi
      if [ "$arch" != 'amd64' ]; then
        agsbx_log_err "prebuilt caddy-forwardproxy-naive is amd64-only (arch=${arch}; use naivebuild=build)"
        return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
      fi
      agsbx_fs_ensure_dir "$stage_dir" 0700 "$stage_dir" || return 1
      agsbx_ui_step_note '正在下載並校驗預編譯 Caddy (NaiveProxy) 二進位檔案...'
      agsbx_sc_stage_candidate 'caddy_dl' 'latest' "$stage_dir" 'install' '' "$arch" || sc_rc=$?
      if [ "$sc_rc" -ne 0 ]; then
        return "$sc_rc"
      fi
      local cand_bin=''
      if agsbx_kv_load "${stage_dir}/candidate.kv" CADDY_SC_CAND 'sc_candidate' 1 2>/dev/null; then
        _agsbx_kv_get_into CADDY_SC_CAND 'candidate_path' cand_bin || cand_bin=''
      fi
      if [ -z "$cand_bin" ] || [ ! -x "$cand_bin" ] || [ -L "$cand_bin" ]; then
        agsbx_log_err "staged Caddy binary missing after download"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      agsbx_ui_step_ok '預編譯 Caddy (NaiveProxy) 二進位檔案校驗完成'
      printf '%s\n' "$cand_bin"
      return 0
      ;;
    build)
      agsbx_fs_ensure_dir "$stage_dir" 0700 "$stage_dir" || return 1
      local build_tmp='' build_err=''
      build_tmp=$(mktemp -d "${stage_dir}/.xcaddy-build.XXXXXX") || return 1
      chmod 0700 -- "$build_tmp" || { rm -rf -- "$build_tmp"; return 1; }
      build_err="${build_tmp}/build.err"
      if ! agsbx_ui_run_with_wait '正在使用本機 xcaddy 編譯 Caddy (NaiveProxy)（耗時約 1–5 分鐘，請稍候）' 0 "$build_err" \
        _agsbx_core_caddy_xcaddy_build_cmd "$build_tmp" "$out_bin"; then
        rm -rf -- "$build_tmp"
        agsbx_log_err "xcaddy build failed for NaiveProxy Caddy binary"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      rm -rf -- "$build_tmp"
      chmod 0700 -- "$out_bin" || return 1
      if ! agsbx_http_run_clean_env "$out_bin" version >/dev/null 2>&1; then
        rm -f -- "$out_bin"
        agsbx_log_err "built Caddy binary failed smoke check"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
      agsbx_ui_step_ok 'Caddy (NaiveProxy) 本地編譯與冒煙驗證通過'
      printf '%s\n' "$out_bin"
      return 0
      ;;
  esac
}

# --- 2. Hook 1: render (Hardened Caddyfile #23) ---
# Args:
#   $1=dest_caddyfile, $2=secrets_dir(opt), $3=sec_state_dir(opt), $4=caddy_storage_dir(opt),
#   $5=admin_sock(opt)
agsbx_core_caddy_render() {
  local dest_cfg="${1:-}"
  local secrets_dir="${2:-${AGSBX_DIR_SECRETS:-}}"
  local sec_state_dir="${3:-${AGSBX_DIR_SECONDARY:-}}"
  local storage_dir="${4:-${AGSBX_DIR_CERT_CADDY:-}}"
  local admin_sock="${5:-${AGSBX_FILE_CADDY_ADMIN_SOCK:-}}"

  local domain='' site='' email='' user='' pass='' q_user='' q_pass='' site_regex=''
  local sidecar_active='no' sidecar_port='' sidecar_user='' sidecar_pass=''
  local q_su='' q_sp='' br_rc=0

  [ -n "$dest_cfg" ] && [ -n "$secrets_dir" ] && [ -n "$storage_dir" ] && [ -n "$admin_sock" ] \
    || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! agsbx_fs_is_safe_abs_path "$dest_cfg" || [ -L "$dest_cfg" ] || [ -d "$dest_cfg" ]; then
    agsbx_log_err "unsafe Caddyfile output path: ${dest_cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_fs_is_safe_abs_path "$storage_dir" && agsbx_fs_is_safe_abs_path "$admin_sock" \
    || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  agsbx_core_caddy_load_creds "${secrets_dir}/naive.kv" CADDY_RND_CRED || {
    agsbx_log_err "missing or invalid ${secrets_dir}/naive.kv for Caddyfile render"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into CADDY_RND_CRED 'domain' domain || return 3
  _agsbx_kv_get_into CADDY_RND_CRED 'site' site || return 3
  _agsbx_kv_get_into CADDY_RND_CRED 'email' email || email="admin@${domain}"
  _agsbx_kv_get_into CADDY_RND_CRED 'username' user || return 3
  _agsbx_kv_get_into CADDY_RND_CRED 'password' pass || return 3

  q_user=$(agsbx_caddy_quote "$user") || return 3
  q_pass=$(agsbx_caddy_quote "$pass") || return 3
  site_regex="${site//./\\.}"

  # Detect whether NaiveProxy routes via Sing-box HTTP sidecar (#36)
  if [ -n "$sec_state_dir" ] && [ -f "${sec_state_dir}/index.kv" ] && declare -F agsbx_sec_bridge_requirement >/dev/null 2>&1; then
    agsbx_sec_bridge_requirement naive "$sec_state_dir" "$secrets_dir" || br_rc=$?
    if [ "$br_rc" -eq 2 ]; then
      agsbx_log_err "corrupt secondary state while rendering Caddyfile (#36)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    elif [ "$br_rc" -eq 0 ]; then
      agsbx_kv_load "${secrets_dir}/naive-sidecar.kv" CADDY_RND_SC 'naive_sidecar' 1 || return 3
      _agsbx_kv_get_into CADDY_RND_SC 'port' sidecar_port || return 3
      _agsbx_kv_get_into CADDY_RND_SC 'user' sidecar_user || return 3
      _agsbx_kv_get_into CADDY_RND_SC 'pass' sidecar_pass || return 3
      agsbx_valid_port "$sidecar_port" || return 3
      _agsbx_enc_uri_component_into "$sidecar_user" q_su || return 1
      _agsbx_enc_uri_component_into "$sidecar_pass" q_sp || return 1
      sidecar_active='yes'
    fi
  fi

  {
    printf '{\n'
    printf '  order forward_proxy first\n'
    printf '  admin unix/%s|0600\n' "$admin_sock"
    printf '  storage file_system "%s"\n' "$storage_dir"
    printf '  log {\n'
    printf '    exclude http.log.error\n'
    printf '  }\n'
    printf '}\n'
    printf ':443, %s {\n' "$domain"
    printf '  tls %s {\n' "$email"
    printf '    key_type p384\n'
    printf '  }\n'
    printf '  encode\n\n'
    printf '  header {\n'
    printf '    X-Robots-Tag "noindex, nofollow, noarchive"\n'
    printf '    -X-Powered-By\n'
    printf '  }\n\n'
    printf '  @unauth_connect method CONNECT\n'
    printf '  handle @unauth_connect {\n'
    printf '    respond 405\n'
    printf '  }\n\n'
    printf '  handle /robots.txt {\n'
    printf '    respond 200 {\n'
    printf '      body "User-agent: *\nDisallow: /"\n'
    printf '    }\n'
    printf '  }\n\n'
    if [ "$sidecar_active" = 'yes' ]; then
      printf '  @naive_connect method CONNECT\n'
      printf '  forward_proxy @naive_connect {\n'
    else
      printf '  forward_proxy {\n'
    fi
    printf '    basic_auth %s %s\n' "$q_user" "$q_pass"
    printf '    hide_ip\n'
    printf '    hide_via\n'
    printf '    probe_resistance\n'
    if [ "$sidecar_active" = 'yes' ]; then
      printf '\n    upstream http://%s:%s@127.0.0.1:%s\n' "$q_su" "$q_sp" "$sidecar_port"
    else
      cat <<'EOF_CADDY_ACL'

    acl {
      deny 0.0.0.0/8
      deny 10.0.0.0/8
      deny 100.64.0.0/10
      deny 127.0.0.0/8
      deny 169.254.0.0/16
      deny 172.16.0.0/12
      deny 192.168.0.0/16
      deny 224.0.0.0/4
      deny 240.0.0.0/4
      deny ::/128
      deny ::1/128
      deny fc00::/7
      deny fe80::/10
      deny ff00::/8
      deny localhost
      deny *.localhost
      allow all
    }
EOF_CADDY_ACL
    fi
    printf '  }\n\n'
    printf '  @disallowed_site_method {\n'
    printf '    not {\n'
    printf '      method GET HEAD OPTIONS\n'
    printf '    }\n'
    printf '  }\n'
    printf '  handle @disallowed_site_method {\n'
    printf '    respond 405\n'
    printf '  }\n'
    printf '  reverse_proxy https://%s {\n' "$site"
    printf '    header_up Host {upstream_hostport}\n'
    printf '    header_up -Forwarded\n'
    printf '    header_up -Via\n'
    printf '    header_up -X-Forwarded-*\n'
    printf '    header_up -X-Real-IP\n'
    printf '    header_up -X-Client-IP\n'
    printf '    header_up -Proxy-Connection\n'
    printf '    header_up -Proxy-Authorization\n'
    printf '    header_up -Authorization\n'
    printf '    header_up -Cookie\n'
    printf '    header_up -Origin\n'
    printf '    header_up -Referer\n'
    printf '    header_down -Server\n'
    printf '    header_down -X-Powered-By\n'
    printf '    header_down -Set-Cookie\n'
    printf '    header_down Location "^https?://%s([/?#].*)?$" "https://%s$1"\n' "$site_regex" "$domain"
    printf '  }\n'
    printf '}\n'
  } | agsbx_fs_atomic_write_file "$dest_cfg" 0600 || return 1

  return 0
}

# --- 3. Hook 2: validate (#23 invariants + official `caddy validate`) ---
# Args: $1=caddyfile, $2=caddy_bin(opt)
agsbx_core_caddy_validate() {
  local cfg="${1:-}"
  local caddy_bin="${2:-${AGSBX_DIR_BIN:-}/caddy}"
  local test_err='' ok_rc=0

  if [ -z "$cfg" ] || [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -r "$cfg" ]; then
    agsbx_log_err "Caddyfile missing or unsafe for validation: ${cfg:-<empty>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Single-pass #23 structural hardening check (mawk/gawk/BusyBox safe)
  LC_ALL=C awk '
    /order forward_proxy first/        { h_ord = 1 }
    /admin unix\/.*\|0600/             { h_adm = 1 }
    /storage file_system "/            { h_sto = 1 }
    /X-Robots-Tag/                     { h_rob = 1 }
    /respond 405/                      { h_405 = 1 }
    /probe_resistance/                 { h_prb = 1 }
    /hide_ip/                          { h_hip = 1 }
    /hide_via/                         { h_hvi = 1 }
    /method GET HEAD OPTIONS/          { h_met = 1 }
    /header_up -Proxy-Authorization/   { h_pa  = 1 }
    /header_up -Authorization/         { h_au  = 1 }
    /acl \{/                           { h_acl = 1 }
    /upstream http:\/\/.*@127\.0\.0\.1:[0-9]+/ { h_ups = 1 }
    END {
      if (h_ord && h_adm && h_sto && h_rob && h_405 && h_prb && h_hip && h_hvi && h_met && h_pa && h_au && (h_acl || h_ups)) {
        exit 0
      }
      exit 1
    }
  ' "$cfg" || ok_rc=$?
  if [ "$ok_rc" -ne 0 ]; then
    agsbx_log_err "Caddyfile failed #23 hardening invariant verification: ${cfg}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -z "$caddy_bin" ] || [ ! -x "$caddy_bin" ] || [ -L "$caddy_bin" ]; then
    agsbx_log_err "Caddy binary missing or not executable: ${caddy_bin:-<empty>}"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi

  test_err=$(mktemp "${TMPDIR:-/tmp}/.agsbx-caddy-val.XXXXXX") || return 1
  chmod 0600 -- "$test_err" || { rm -f -- "$test_err"; return 1; }
  if ! agsbx_http_run_clean_env "$caddy_bin" validate --config "$cfg" --adapter caddyfile >/dev/null 2>"$test_err"; then
    rm -f -- "$test_err"
    agsbx_log_err "official Caddy offline validation failed (caddy validate); raw stderr redacted"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  rm -f -- "$test_err"
  return 0
}

# --- 4. Shared Certificate Wait/Import & `rep` Zero-Downtime Preservation ---

# Wait with liveness checks for Caddy to issue <domain>.crt/.key under certs/caddy/ and import into
# an immutable generation via agsbx_cert_import_from_caddy (#20).
# Args: $1=domain, $2=certs_dir, $3=out_ns, $4=prev_gen(opt), $5=caddy_storage_dir(opt)
agsbx_core_caddy_wait_and_import_cert() {
  local domain="${1:-}"
  local certs_dir="${2:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${3:-CADDY_CERT}"
  local prev_gen="${4:-}"
  local storage_dir="${5:-${AGSBX_DIR_CERT_CADDY:-}}"
  local max_tries="${AGSBX_CADDY_CERT_WAIT_TRIES:-40}"
  local sleep_sec="${AGSBX_CADDY_CERT_POLL_SLEEP:-0.5}"
  local i=0 st='' pid='' insp_rc=0 imp_rc=0 max_wait_sec=0

  agsbx_valid_domain "$domain" || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  case "$sleep_sec" in
    0.5) max_wait_sec=$(( (max_tries + 1) / 2 )) ;;
    *[!0-9]*|'') max_wait_sec=0 ;;
    *) max_wait_sec=$(( max_tries * sleep_sec )) ;;
  esac

  agsbx_ui_wait_start "正在等待 Caddy 自動申請並匯入 ${domain} TLS 憑證（完成立即退出）" "$max_wait_sec"
  while [ "$i" -lt "$max_tries" ]; do
    imp_rc=0
    agsbx_cert_import_from_caddy "$storage_dir" "$domain" "$certs_dir" "$out_ns" "$prev_gen" 2>/dev/null || imp_rc=$?
    if [ "$imp_rc" -eq 0 ]; then
      agsbx_ui_wait_end ok "Caddy 已簽發並匯入 ${domain} TLS 憑證"
      return 0
    fi
    insp_rc=0
    agsbx_svc_inspect caddy CADDY_CWAIT_SVC || insp_rc=$?
    if [ "$insp_rc" -eq 0 ]; then
      _agsbx_kv_get_into CADDY_CWAIT_SVC 'active_state' st || st='unknown'
      _agsbx_kv_get_into CADDY_CWAIT_SVC 'main_pid' pid || pid='0'
      if [ "$st" != 'active' ] || ! agsbx_proc_valid_pid "$pid"; then
        agsbx_ui_wait_end fail "Caddy 進程異常停止（state=${st}）"
        agsbx_log_err "Caddy stopped while waiting for ACME certificate issuance for ${domain} (state=${st})"
        return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
      fi
    fi
    i=$(( i + 1 ))
    agsbx_ui_wait_tick "$max_wait_sec"
    sleep "$sleep_sec" 2>/dev/null || sleep 1
  done

  agsbx_ui_wait_end fail "等待 Caddy 簽發 ${domain} TLS 憑證逾時"
  agsbx_log_err "timed out waiting for Caddy to issue TLS certificate for ${domain} under ${storage_dir}"
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

# Determine whether existing running managed Caddy can be preserved untouched during `rep` (zero downtime).
# Returns 0 if Caddy can be preserved (and sets PLAN prev.caddy_preserved=yes), 1 otherwise.
# Args: $1=staged_caddyfile, $2=naivebuild_explicit(yes|no)
agsbx_core_caddy_can_preserve() {
  local staged_cfg="${1:-}"
  local force_build="${2:-no}"
  local live_cfg="${AGSBX_DIR_CONFIG:-}/Caddyfile"
  local live_bin="${AGSBX_DIR_BIN:-}/caddy"
  local insp_rc=0 active_st='' managed_st='' main_pid=''

  [ "$force_build" != 'yes' ] || return 1
  [ -f "$staged_cfg" ] && [ -f "$live_cfg" ] && [ ! -L "$live_cfg" ] || return 1
  [ -x "$live_bin" ] && [ ! -L "$live_bin" ] || return 1

  agsbx_svc_inspect caddy CADDY_PRES_SVC || insp_rc=$?
  [ "$insp_rc" -eq 0 ] || return 1
  _agsbx_kv_get_into CADDY_PRES_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into CADDY_PRES_SVC 'managed' managed_st || managed_st='unknown'
  _agsbx_kv_get_into CADDY_PRES_SVC 'main_pid' main_pid || main_pid='0'
  if [ "$active_st" != 'active' ] || [ "$managed_st" != 'yes' ] || ! agsbx_proc_valid_pid "$main_pid"; then
    return 1
  fi

  if cmp -s -- "$staged_cfg" "$live_cfg"; then
    agsbx_kv_set PLAN 'prev.caddy_preserved' 'yes' || true
    return 0
  fi
  return 1
}

# --- 5. Hook 3: health ---
# Verifies active service, live MainPID, tcp/443 + udp/443 listeners, and #36 sidecar if active.
# Args: $1=plan_ns(opt), $2=sec_state_dir(opt), $3=sec_dir(opt)
agsbx_core_caddy_health() {
  local plan_ns="${1:-PLAN}"
  local sec_state_dir="${2:-${AGSBX_DIR_SECONDARY:-}}"
  local sec_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local insp_rc=0 active_st='' main_pid='' starttime='' listen_rc=0 br_rc=0
  local port='443'

  agsbx_svc_inspect caddy CADDY_HEALTH_SVC || insp_rc=$?
  if [ "$insp_rc" -ne 0 ]; then
    agsbx_log_err "caddy health check failed: cannot inspect service state"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  _agsbx_kv_get_into CADDY_HEALTH_SVC 'active_state' active_st || active_st='unknown'
  _agsbx_kv_get_into CADDY_HEALTH_SVC 'main_pid' main_pid || main_pid='0'
  _agsbx_kv_get_into CADDY_HEALTH_SVC 'starttime' starttime || starttime=''

  if [ "$active_st" != 'active' ] || ! agsbx_proc_valid_pid "$main_pid" || [ -z "$starttime" ]; then
    agsbx_log_err "caddy health check failed: active=${active_st}, pid=${main_pid}"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  listen_rc=0
  agsbx_sys_pid_listens_port "$main_pid" tcp "$port" || listen_rc=$?
  if [ "$listen_rc" -ne 0 ]; then
    agsbx_log_err "caddy health check failed: PID ${main_pid} not listening on tcp/${port} (rc=${listen_rc})"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  listen_rc=0
  agsbx_sys_pid_listens_port "$main_pid" udp "$port" || listen_rc=$?
  if [ "$listen_rc" -ne 0 ]; then
    agsbx_log_err "caddy health check failed: PID ${main_pid} not listening on udp/${port} (rc=${listen_rc})"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi

  if [ -n "$sec_state_dir" ] && declare -F agsbx_sec_check_bridge_state >/dev/null 2>&1; then
    br_rc=0
    agsbx_sec_check_bridge_state naive "$sec_state_dir" "$sec_dir" || br_rc=$?
    if [ "$br_rc" -eq 2 ]; then
      agsbx_log_err "caddy health check failed: NaiveProxy secondary Sing-box sidecar missing, corrupt, or down (#36)"
      return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
    fi
  fi
  return 0
}

# --- 6. Hook 4: export ---
# Emits all 4 NaiveProxy URIs (naive+https, naive+quic, http2, http3) for jh.txt
# Args: $1=host_addr(unused; uses naive domain), $2=node_name(opt), $3=secrets_dir(opt)
agsbx_core_caddy_export() {
  local _host_addr="${1:-}"
  local node_name="${2:-Airgosbx-naive}"
  local secrets_dir="${3:-${AGSBX_DIR_SECRETS:-}}"
  local domain='' user='' pass='' q_u='' q_p='' q_h2='' q_h3=''

  agsbx_core_caddy_load_creds "${secrets_dir}/naive.kv" CADDY_EXP_CRED || {
    agsbx_log_err "missing or invalid ${secrets_dir}/naive.kv for NaiveProxy export"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into CADDY_EXP_CRED 'domain' domain || return 3
  _agsbx_kv_get_into CADDY_EXP_CRED 'username' user || return 3
  _agsbx_kv_get_into CADDY_EXP_CRED 'password' pass || return 3

  _agsbx_enc_uri_component_into "$user" q_u || return 1
  _agsbx_enc_uri_component_into "$pass" q_p || return 1
  _agsbx_enc_uri_component_into "${node_name}-h2" q_h2 || return 1
  _agsbx_enc_uri_component_into "${node_name}-h3" q_h3 || return 1

  printf 'naive+https://%s:%s@%s:443?padding=1&security=tls&sni=%s&insecure=0&allowInsecure=0#%s\n' \
    "$q_u" "$q_p" "$domain" "$domain" "$q_h2"
  printf 'naive+quic://%s:%s@%s:443?padding=1&congestion_control=bbr&security=tls&sni=%s&insecure=0&allowInsecure=0#%s\n' \
    "$q_u" "$q_p" "$domain" "$domain" "$q_h3"
  printf 'http2://%s:%s@%s:443?security=tls&sni=%s&insecure=0&allowInsecure=0&padding=1#%s\n' \
    "$q_u" "$q_p" "$domain" "$domain" "$q_h2"
  printf 'http3://%s:%s@%s:443?security=tls&sni=%s&insecure=0&allowInsecure=0&padding=1#%s\n' \
    "$q_u" "$q_p" "$domain" "$domain" "$q_h3"
  return 0
}

# --- 7. Hook 5: inventory ---
agsbx_core_caddy_inventory() {
  cat <<'EOF_CADDY_INV'
bin/caddy	file	0700
config/Caddyfile	file	0600
secrets/naive.kv	file	0600
secrets/naive-sidecar.kv	file	0600
certs/caddy	dir	0700
logs/caddy.log	file	0600
run/caddy-admin.sock	file	0600
run/pids/caddy.pid	file	0600
unit:agsbx-caddy.service	unit	0644
EOF_CADDY_INV
}

# Self-register all 5 required hooks into L3 core_registry on module load
agsbx_core_register_hooks 'caddy' \
  'agsbx_core_caddy_render' \
  'agsbx_core_caddy_validate' \
  'agsbx_core_caddy_health' \
  'agsbx_core_caddy_export' \
  'agsbx_core_caddy_inventory'
