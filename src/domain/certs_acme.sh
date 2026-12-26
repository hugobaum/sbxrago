# Airgosbx dev2 — L4A Decoupled Official acme.sh Manager, Issuance & Renewal (P3/S3.2)
# Contract guarantees (§7.3, contracts/sources.tsv):
# - Routine renewal verifies local certs/acme/client.kv SHA-256 with ZERO network fetch for acme.sh.
# - Bootstrapping / `agsbx upacme` fetches ONLY from acmesh-official/acme.sh under HTTPS allowlist,
#   verifies non-draft/non-prerelease tag, shebang, VER= match, bash -n, dns_cf functions, and
#   pins local SHA-256 into certs/acme/client.kv (preserving old client untouched on failure).
# - Cloudflare DNS-01 credentials are passed ONLY to the isolated acme.sh subshell (#12), never exported globally.
# - Rate-limit cooldown & safety-window floor deduplication prevent runaway CA retries (exit 7 tempfail).

[ -n "${_AGSBX_MOD_DOMAIN_CERTS_ACME_LOADED:-}" ] && return 0
_AGSBX_MOD_DOMAIN_CERTS_ACME_LOADED=1

AGSBX_ACME_ALREADY_CURRENT='no'

# --- 1. Mode / CA Helpers & Local Pinned acme.sh Client Verification (Zero Network) ---

# Return required standalone renewal TCP port for an ACME mode (80 | 443 | none; R3-09)
agsbx_acme_renewal_port() {
  local mode="${1:-}"
  case "$mode" in
    http|ip|acme-http|acme-ip) printf '80\n'; return 0 ;;
    alpn|acme-alpn)            printf '443\n'; return 0 ;;
    dns|acme-dns)              printf 'none\n'; return 0 ;;
    *)                         return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
}

agsbx_acme_ca_dir_url() {
  local ca="${1:-}"
  case "$ca" in
    letsencrypt) printf 'https://acme-v02.api.letsencrypt.org/directory\n'; return 0 ;;
    zerossl)     printf 'https://acme.zerossl.com/v2/DV90\n'; return 0 ;;
    sslcom)      printf 'https://acme.ssl.com/sslcom-dv-ecc\n'; return 0 ;;
    *)           return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
}

agsbx_acme_ca_from_api_url() {
  local url="${1:-}"
  case "$url" in
    https://acme-v02.api.letsencrypt.org/directory) printf 'letsencrypt\n'; return 0 ;;
    https://acme.zerossl.com/v2/DV90)               printf 'zerossl\n'; return 0 ;;
    https://acme.ssl.com/sslcom-dv-ecc)             printf 'sslcom\n'; return 0 ;;
    *) return 1 ;;
  esac
}

# Extract VER="x.y.z" or VER=x.y.z from acme.sh without sourcing it
agsbx_acme_extract_ver() {
  local script_file="${1:-}"
  [ -f "$script_file" ] && [ ! -L "$script_file" ] && [ -r "$script_file" ] || return 1
  LC_ALL=C awk '
    /^VER=/ {
      v = $0
      sub(/^VER=/, "", v)
      gsub(/^["'"'"']|["'"'"']$/, "", v)
      sub(/\r$/, "", v)
      if (v ~ /^[0-9][0-9.]*$/) { print v; exit 0 }
    }
  ' "$script_file"
}

agsbx_acme_verify_script_file() {
  local script_file="${1:-}"
  local expected_ver="${2:-}"
  local mode="${3:-}"
  local first_line ver

  [ -f "$script_file" ] && [ ! -L "$script_file" ] && [ -s "$script_file" ] || return 1
  IFS= read -r first_line < "$script_file" || return 1
  case "$first_line" in
    '#!'*) ;;
    *) return 1 ;;
  esac
  ver=$(agsbx_acme_extract_ver "$script_file") || return 1
  [ -n "$ver" ] || return 1
  if [ -n "$expected_ver" ] && [ "$ver" != "${expected_ver#v}" ]; then
    return 1
  fi
  bash -n -- "$script_file" >/dev/null 2>&1 || return 1
  if [ "$mode" = 'ip' ]; then
    grep -Fq -- '--certificate-profile' "$script_file" 2>/dev/null || return 1
  fi
  return 0
}

agsbx_acme_verify_dns_cf_file() {
  local hook_file="${1:-}"
  local first_line

  [ -f "$hook_file" ] && [ ! -L "$hook_file" ] && [ -s "$hook_file" ] || return 1
  IFS= read -r first_line < "$hook_file" || return 1
  case "$first_line" in
    '#!'*) ;;
    *) return 1 ;;
  esac
  LC_ALL=C awk '
    /^dns_cf_add\(\)[ \t]*\{/ { has_add = 1 }
    /^dns_cf_rm\(\)[ \t]*\{/  { has_rm = 1 }
    END { exit (has_add && has_rm) ? 0 : 1 }
  ' "$hook_file" || return 1
  bash -n -- "$hook_file" >/dev/null 2>&1 || return 1
  return 0
}

# Strictly offline verification of locally pinned acme.sh client against certs/acme/client.kv.
# ZERO network traffic! Populates out_ns with ref, version, acme_path, dns_cf_path, acme_sha256, dns_cf_sha256.
agsbx_acme_verify_local_client() {
  local need_dns_cf="${1:-no}"
  local mode="${2:-}"
  local acme_dir="${3:-${AGSBX_DIR_CERT_ACME:-}}"
  local out_ns="${4:-ACME_CLI}"
  local kv_file client_dir acme_sh dns_cf
  local ref ver exp_sha exp_dns_sha act_sha act_dns_sha
  local re_sha='^[0-9a-f]{64}$'

  [ -n "$acme_dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  kv_file="${acme_dir}/client.kv"
  client_dir="${acme_dir}/client"
  acme_sh="${client_dir}/acme.sh"
  dns_cf="${client_dir}/dnsapi/dns_cf.sh"

  agsbx_kv_clear "$out_ns" || return 1
  if [ ! -f "$kv_file" ] || [ -L "$kv_file" ]; then
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  agsbx_kv_load "$kv_file" "$out_ns" 'acme_client' 1 || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  ref=$(agsbx_kv_get "$out_ns" 'ref' 2>/dev/null) || ref=''
  ver=$(agsbx_kv_get "$out_ns" 'version' 2>/dev/null) || ver=''
  exp_sha=$(agsbx_kv_get "$out_ns" 'acme_sha256' 2>/dev/null) || exp_sha=''
  exp_dns_sha=$(agsbx_kv_get "$out_ns" 'dns_cf_sha256' 2>/dev/null) || exp_dns_sha=''

  if [ -z "$ref" ] || [ -z "$ver" ] || ! [[ "$exp_sha" =~ $re_sha ]]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "corrupted ACME client pin record: ${kv_file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_acme_verify_script_file "$acme_sh" "$ver" "$mode"; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "pinned local acme.sh failed syntax or version verification: ${acme_sh}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  act_sha=$(agsbx_fs_sha256_file "$acme_sh") || { agsbx_kv_clear "$out_ns"; return 3; }
  if [ "$act_sha" != "$exp_sha" ]; then
    agsbx_kv_clear "$out_ns"
    agsbx_log_err "pinned local acme.sh SHA-256 mismatch (expected=${exp_sha}, actual=${act_sha})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$need_dns_cf" = 'yes' ] || [ -n "$exp_dns_sha" ]; then
    if ! [[ "$exp_dns_sha" =~ $re_sha ]] || ! agsbx_acme_verify_dns_cf_file "$dns_cf"; then
      agsbx_kv_clear "$out_ns"
      agsbx_log_err "pinned local dns_cf.sh missing or failed verification: ${dns_cf}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    act_dns_sha=$(agsbx_fs_sha256_file "$dns_cf") || { agsbx_kv_clear "$out_ns"; return 3; }
    if [ "$act_dns_sha" != "$exp_dns_sha" ]; then
      agsbx_kv_clear "$out_ns"
      agsbx_log_err "pinned local dns_cf.sh SHA-256 mismatch (expected=${exp_dns_sha}, actual=${act_dns_sha})"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  agsbx_kv_set "$out_ns" 'acme_path' "$acme_sh" || return 1
  agsbx_kv_set "$out_ns" 'dns_cf_path' "$dns_cf" || return 1
  return 0
}

# --- 2. Official acme.sh Bootstrap & Decoupled `agsbx upacme` Updater ---

# Bootstrap (first-time) or upgrade (`upacme`) official acme.sh from acmesh-official/acme.sh.
# Preserves existing local pinned client completely untouched if remote fetch or checks fail.
# Args: $1=op (bootstrap|upgrade), $2=need_dns_cf (yes|no), $3=mode(opt), $4=acme_dir(opt), $5=out_ns(opt)
agsbx_acme_install_or_update_client() {
  local op="${1:-bootstrap}"
  local need_dns_cf="${2:-no}"
  local mode="${3:-}"
  local acme_dir="${4:-${AGSBX_DIR_CERT_ACME:-}}"
  local out_ns="${5:-ACME_CLI}"
  local repo allow_hosts api_url stage_dir api_json flat line ptr jtype jval
  local tag='' draft='false' prerelease='false' new_ver='' cur_ver='' dir_rc=0
  local acme_url dns_url new_acme new_dns new_sha new_dns_sha='' now_utc base_dir
  local client_dir kv_file rc=0
  local re_tag='^[A-Za-z0-9][A-Za-z0-9._+-]*$'

  AGSBX_ACME_ALREADY_CURRENT='no'
  [ -n "$acme_dir" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  client_dir="${acme_dir}/client"
  kv_file="${acme_dir}/client.kv"

  agsbx_sys_require_tools '@download' 'sha256sum' || return $?
  agsbx_sc_load_source 'acme_sh' ACME_SRC || return $?
  repo=$(agsbx_kv_get ACME_SRC 'repository') || return 3
  allow_hosts=$(agsbx_kv_get ACME_SRC 'allowed_hosts') || return 3

  # Check existing pinned client metadata
  if [ -f "$kv_file" ] && [ ! -L "$kv_file" ]; then
    if agsbx_kv_load "$kv_file" ACME_CUR 'acme_client' 1 2>/dev/null; then
      cur_ver=$(agsbx_kv_get ACME_CUR 'version' 2>/dev/null) || cur_ver=''
      if [ -n "$(agsbx_kv_get ACME_CUR 'dns_cf_sha256' 2>/dev/null || true)" ]; then
        need_dns_cf='yes'
      fi
    fi
  fi
  if [ -f "${client_dir}/dnsapi/dns_cf.sh" ] && [ ! -L "${client_dir}/dnsapi/dns_cf.sh" ]; then
    need_dns_cf='yes'
  fi

  stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-acme-dl.XXXXXX") || return 1
  chmod 0700 -- "$stage_dir" || { rm -rf -- "$stage_dir"; return 1; }

  api_url="https://api.github.com/repos/${repo}/releases/latest"
  api_json="${stage_dir}/release.json"
  agsbx_ui_step_note '正在查詢 acme.sh 官方最新發行版本...'
  agsbx_http_fetch_json "$api_url" "$api_json" "$allow_hosts" 30 || {
    rc=$?
    rm -rf -- "$stage_dir"
    return "$rc"
  }

  flat=$(agsbx_json_flatten "$api_json") || {
    agsbx_log_err "failed parsing acme.sh GitHub Release API JSON"
    rm -rf -- "$stage_dir"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  while IFS= read -r line; do
    ptr="${line%%	*}"
    jval="${line#*	}"
    jtype="${jval%%	*}"
    jval="${jval#*	}"
    case "$ptr" in
      /tag_name)   [ "$jtype" = 'string' ]  && tag=$(agsbx_json_unescape_str "$jval") || true ;;
      /draft)      [ "$jtype" = 'boolean' ] && draft="$jval" ;;
      /prerelease) [ "$jtype" = 'boolean' ] && prerelease="$jval" ;;
    esac
  done <<EOF_ACME_REL
$flat
EOF_ACME_REL

  if [ -z "$tag" ] || ! [[ "$tag" =~ $re_tag ]] || [ "$draft" = 'true' ] || [ "$prerelease" = 'true' ]; then
    agsbx_log_err "rejected acme.sh upstream tag (tag=${tag:-<empty>}, draft=${draft}, prerelease=${prerelease})"
    rm -rf -- "$stage_dir"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  new_ver="${tag#v}"

  # R3-12 direction guard on explicit `upacme`
  if [ "$op" = 'upgrade' ] && [ -n "$cur_ver" ] && agsbx_semver_valid "$cur_ver" && agsbx_semver_valid "$new_ver"; then
    dir_rc=0
    agsbx_sc_check_direction 'upgrade' "$cur_ver" "$new_ver" || dir_rc=$?
    if [ "$dir_rc" -eq 3 ]; then
      # Already at latest tag; verify local files match before returning idempotent no-op
      if agsbx_acme_verify_local_client "$need_dns_cf" "$mode" "$acme_dir" "$out_ns" 2>/dev/null; then
        AGSBX_ACME_ALREADY_CURRENT='yes'
        rm -rf -- "$stage_dir"
        return 0
      fi
    elif [ "$dir_rc" -ne 0 ]; then
      agsbx_log_err "upstream acme.sh (${new_ver}) is not newer than pinned version (${cur_ver}) (R3-12)"
      rm -rf -- "$stage_dir"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  acme_url="https://raw.githubusercontent.com/${repo}/${tag}/acme.sh"
  new_acme="${stage_dir}/acme.sh"
  agsbx_ui_step_note "正在下載 acme.sh 憑證客戶端 (${tag})..."
  agsbx_http_fetch_file "$acme_url" "$new_acme" "$allow_hosts" 60 '' 'yes' || {
    rc=$?
    rm -rf -- "$stage_dir"
    return "$rc"
  }
  if ! agsbx_acme_verify_script_file "$new_acme" "$new_ver" "$mode"; then
    agsbx_log_err "downloaded acme.sh (${tag}) failed shebang, VER=, syntax, or capability check"
    rm -rf -- "$stage_dir"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  new_sha=$(agsbx_fs_sha256_file "$new_acme") || { rm -rf -- "$stage_dir"; return 1; }

  if [ "$need_dns_cf" = 'yes' ]; then
    dns_url="https://raw.githubusercontent.com/${repo}/${tag}/dnsapi/dns_cf.sh"
    new_dns="${stage_dir}/dns_cf.sh"
    agsbx_ui_step_note "正在下載 Cloudflare DNS-01 外掛 dns_cf.sh (${tag})..."
    agsbx_http_fetch_file "$dns_url" "$new_dns" "$allow_hosts" 60 || {
      rc=$?
      rm -rf -- "$stage_dir"
      return "$rc"
    }
    if ! agsbx_acme_verify_dns_cf_file "$new_dns"; then
      agsbx_log_err "downloaded dns_cf.sh (${tag}) failed hook symbol or syntax check"
      rm -rf -- "$stage_dir"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    new_dns_sha=$(agsbx_fs_sha256_file "$new_dns") || { rm -rf -- "$stage_dir"; return 1; }
  fi

  base_dir="$acme_dir"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$acme_dir" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$acme_dir"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$acme_dir" 0700 "$base_dir" || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_fs_ensure_dir "$client_dir" 0700 "$base_dir" || { rm -rf -- "$stage_dir"; return 1; }
  if [ "$need_dns_cf" = 'yes' ]; then
    agsbx_fs_ensure_dir "${client_dir}/dnsapi" 0700 "$base_dir" || { rm -rf -- "$stage_dir"; return 1; }
  fi

  if ! agsbx_fs_atomic_write_file "${client_dir}/acme.sh" 0700 < "$new_acme"; then
    rm -rf -- "$stage_dir"
    return 1
  fi
  if [ "$need_dns_cf" = 'yes' ]; then
    if ! agsbx_fs_atomic_write_file "${client_dir}/dnsapi/dns_cf.sh" 0700 < "$new_dns"; then
      rm -rf -- "$stage_dir"
      return 1
    fi
  fi

  now_utc=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || now_utc='1970-01-01T00:00:00Z'
  agsbx_kv_clear ACME_PIN_OUT || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_kv_set ACME_PIN_OUT 'acme_sha256' "$new_sha" || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_kv_set ACME_PIN_OUT 'dns_cf_sha256' "$new_dns_sha" || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_kv_set ACME_PIN_OUT 'ref' "$tag" || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_kv_set ACME_PIN_OUT 'updated_at' "$now_utc" || { rm -rf -- "$stage_dir"; return 1; }
  agsbx_kv_set ACME_PIN_OUT 'version' "$new_ver" || { rm -rf -- "$stage_dir"; return 1; }

  if ! agsbx_kv_write "$kv_file" ACME_PIN_OUT 'acme_client' 1 0600; then
    rm -rf -- "$stage_dir"
    return 1
  fi
  rm -rf -- "$stage_dir"
  agsbx_ui_step_ok "acme.sh (${tag}) 已完成完整性與語法校驗"

  agsbx_acme_verify_local_client "$need_dns_cf" "$mode" "$acme_dir" "$out_ns"
}

# --- 3. CA Rate-Limit Cooldown & EAB Persistence ---

# Returns: 0=ready, 7=in cooldown (tempfail), 3=corrupt cooldown record
agsbx_acme_ca_retry_ready() {
  local ca="${1:-}"
  local acme_home="${2:-${AGSBX_DIR_CERT_ACME_HOME:-}}"
  local marker until now
  local re_ts='^[0-9]{1,12}$'

  case "$ca" in letsencrypt|zerossl|sslcom) ;; *) return "${AGSBX_EXIT_INPUT_ERR:-2}" ;; esac
  marker="${acme_home}/.retry_after_${ca}"
  if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then
    return 0
  fi
  if [ ! -f "$marker" ] || [ -L "$marker" ]; then
    agsbx_log_err "corrupt CA rate-limit marker: ${marker}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  until=$(LC_ALL=C tr -d ' \t\r\n' < "$marker" 2>/dev/null) || until=''
  now=$(LC_ALL=C date -u '+%s' 2>/dev/null) || now=''
  if ! [[ "$until" =~ $re_ts ]] || ! [[ "$now" =~ $re_ts ]]; then
    agsbx_log_err "invalid timestamp in CA rate-limit marker: ${marker}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$now" -lt "$until" ]; then
    agsbx_log_warn "CA '${ca}' is in rate-limit cooldown until epoch ${until} (exit 7)"
    return "${AGSBX_EXIT_TEMPFAIL:-7}"
  fi
  return 0
}

agsbx_acme_record_rate_limit() {
  local ca="${1:-}"
  local log_file="${2:-}"
  local acme_home="${3:-${AGSBX_DIR_CERT_ACME_HOME:-}}"
  local now retry_iso secs until=''
  local re_ts='^[0-9]{1,12}$'
  local re_sec='^[0-9]{1,9}$'

  case "$ca" in letsencrypt|zerossl|sslcom) ;; *) return 0 ;; esac
  [ -f "$log_file" ] && [ ! -L "$log_file" ] || return 0
  if ! grep -Eiq 'rateLimited|rate[ -]limit|too many (new|certificates|failed|requests)' "$log_file" 2>/dev/null; then
    return 0
  fi

  now=$(LC_ALL=C date -u '+%s' 2>/dev/null) || return 0
  retry_iso=$(LC_ALL=C awk '
    {
      s = $0
      low = tolower(s)
      idx = index(low, "retry after ")
      if (idx > 0) {
        rest = substr(s, idx + 12, 19)
        if (rest ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][ T][0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) {
          gsub(/T/, " ", rest)
          last = rest
        }
      }
    }
    END { if (last != "") print last }
  ' "$log_file")
  if [ -n "$retry_iso" ]; then
    until=$(LC_ALL=C date -u -d "$retry_iso" '+%s' 2>/dev/null) || until=''
  fi
  if ! [[ "$until" =~ $re_ts ]]; then
    secs=$(LC_ALL=C awk '
      {
        s = $0
        sub(/\r$/, "", s)
        low = tolower(s)
        if (low ~ /retry-after:[ \t]*[0-9]+[ \t]*$/) {
          sub(/^.*retry-after:[ \t]*/, "", low)
          gsub(/[ \t]+$/, "", low)
          last = low
        }
      }
      END { if (last != "") print last }
    ' "$log_file")
    if [[ "$secs" =~ $re_sec ]]; then
      until=$(( now + 10#$secs ))
    fi
  fi
  if ! [[ "$until" =~ $re_ts ]] || [ "$until" -le "$now" ]; then
    until=$(( now + 86400 ))
  fi

  agsbx_fs_atomic_write_file "${acme_home}/.retry_after_${ca}" 0600 <<EOF_RL
$until
EOF_RL
}

agsbx_acme_persist_eab() {
  local ca="${1:-}"
  local kid="${2:-}"
  local hmac="${3:-}"
  local acme_home="${4:-${AGSBX_DIR_CERT_ACME_HOME:-}}"
  local ca_dir ca_conf existing='' filtered='' base_dir
  local re_kid='^[A-Za-z0-9_-]{1,512}$'
  local re_hmac='^[A-Za-z0-9_-]+={0,2}$'

  [ -n "$kid" ] && [ -n "$hmac" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  if ! [[ "$kid" =~ $re_kid ]] || [ "${#hmac}" -gt 1024 ] || ! [[ "$hmac" =~ $re_hmac ]]; then
    agsbx_log_err "invalid EAB credentials syntax for CA '${ca}'"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  case "$ca" in
    zerossl) ca_dir="${acme_home}/ca/acme.zerossl.com/v2/DV90" ;;
    sslcom)  ca_dir="${acme_home}/ca/acme.ssl.com/sslcom-dv-ecc" ;;
    *)       return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  base_dir="$acme_home"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$acme_home" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$acme_home"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$ca_dir" 0700 "$base_dir" || return 1
  ca_conf="${ca_dir}/ca.conf"
  [ ! -L "$ca_conf" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  if [ -f "$ca_conf" ]; then
    existing=$(cat -- "$ca_conf" 2>/dev/null) || existing=''
    filtered=$(printf '%s\n' "$existing" | LC_ALL=C awk '
      !/^CA_EAB_KEY_ID=/ && !/^CA_EAB_HMAC_KEY=/ { print }
    ')
  fi

  {
    [ -z "$filtered" ] || printf '%s\n' "$filtered"
    printf "CA_EAB_KEY_ID='%s'\nCA_EAB_HMAC_KEY='%s'\n" "$kid" "$hmac"
  } | agsbx_fs_atomic_write_file "$ca_conf" 0600
}

# --- 4. ACME Local Recovery, Issuance & Routine Renewal (Zero Client Fetch on Renew) ---

# Recover already-issued valid certificate from certs/acme/home/<primary>_ecc without creating a new CA order.
# Returns: 0=recovered into immutable generation, 1=absent/not-recoverable (caller may issue), 3=corrupt conf
agsbx_acme_recover_local() {
  local acme_home="${1:-${AGSBX_DIR_CERT_ACME_HOME:-}}"
  local primary_id="${2:-}"
  local source="${3:-acme-http}"
  local identifiers_space="${4:-}"
  local certs_dir="${5:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${6:-ACME_GEN}"
  local prev_gen="${7:-}"
  local IFS=$' \t\n'
  local id_dir cert_f key_f conf_f id_args=() tok val_rc=0

  [ -n "$primary_id" ] && [ -n "$acme_home" ] || return 1
  id_dir="${acme_home}/${primary_id}_ecc"
  cert_f="${id_dir}/fullchain.cer"
  key_f="${id_dir}/${primary_id}.key"
  conf_f="${id_dir}/${primary_id}.conf"

  if [ ! -f "$cert_f" ] || [ -L "$cert_f" ] || [ ! -f "$key_f" ] || [ -L "$key_f" ]; then
    return 1
  fi
  if [ ! -f "$conf_f" ] || [ -L "$conf_f" ]; then
    agsbx_log_err "ACME certificate files exist under ${id_dir} but renewal config ${conf_f} is missing; refusing duplicate order"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  for tok in $identifiers_space; do
    [ -n "$tok" ] && id_args+=( "$tok" )
  done
  [ "${#id_args[@]}" -gt 0 ] || id_args=( "$primary_id" )

  AGSBX_CERT_REQUIRE_REGULAR='yes' agsbx_cert_validate_bundle "$cert_f" "$key_f" "$source" "${id_args[@]}" || val_rc=$?
  if [ "$val_rc" -ne 0 ]; then
    return 1
  fi

  agsbx_cert_create_generation "$certs_dir" "$cert_f" "$key_f" 'ca' "$source" \
    "$primary_id" "$out_ns" "$prev_gen" "$identifiers_space"
}

# Issue a new ACME certificate (Class A in Stage 2 or Class B in Stage 4) and materialize immutable generation.
# Args: $1=mode (http|alpn|dns|ip), $2=ca_pref (auto|letsencrypt|zerossl|sslcom),
#       $3=identifiers_space, $4=certs_dir, $5=out_ns, $6=prev_gen(opt)
agsbx_acme_issue() {
  local mode="${1:-}"
  local ca_pref="${2:-auto}"
  local identifiers_space="${3:-}"
  local certs_dir="${4:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${5:-ACME_GEN}"
  local prev_gen="${6:-}"
  local IFS=$' \t\n'

  local acme_dir="${certs_dir}/acme"
  local acme_home="${acme_dir}/home"
  local acme_log="${AGSBX_DIR_LOGS:-${certs_dir}}/acme_issue.log"
  local source="acme-${mode}"
  local need_dns='no' primary_id='' tok id_args=()
  local ca_timeout register_timeout=15 ca_list='' ca acme_script=''
  local acmem='' cf_tok='' cf_acc='' cf_zone='' cf_key='' cf_email=''
  local z_kid='' z_hmac='' s_kid='' s_hmac=''
  local ca_conf attempt_log ca_rc=0 had_tempfail='no' base_dir rec_rc=0
  local reg_args=() issue_args=()

  case "$mode" in
    http|alpn|ip) need_dns='no' ;;
    dns)          need_dns='yes' ;;
    *)            return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac

  for tok in $identifiers_space; do
    [ -n "$tok" ] || continue
    [ -n "$primary_id" ] || primary_id="$tok"
    id_args+=( "$tok" )
  done
  if [ -z "$primary_id" ]; then
    agsbx_log_err "ACME issuance requires at least one domain or IP identifier"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  # D-3 tool check upfront (never silently install packages)
  if [ "$need_dns" = 'yes' ]; then
    agsbx_sys_require_tools 'openssl' 'timeout' || return $?
  else
    agsbx_sys_require_tools 'openssl' 'timeout' 'socat' || return $?
  fi

  base_dir="$certs_dir"
  if [ -n "${AGSBX_ROOT:-}" ] && { [ "$certs_dir" = "$AGSBX_ROOT" ] || agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "$certs_dir"; }; then
    base_dir="$AGSBX_ROOT"
  fi
  agsbx_fs_ensure_dir "$acme_dir" 0700 "$base_dir" || return 1
  agsbx_fs_ensure_dir "$acme_home" 0700 "$base_dir" || return 1
  if [ -n "${AGSBX_DIR_LOGS:-}" ]; then
    local log_base="${AGSBX_DIR_LOGS}"
    if [ -n "${AGSBX_ROOT:-}" ] && agsbx_fs_is_strict_subpath "$AGSBX_ROOT" "${AGSBX_DIR_LOGS}"; then
      log_base="$AGSBX_ROOT"
    fi
    agsbx_fs_ensure_dir "${AGSBX_DIR_LOGS}" 0700 "$log_base" || return 1
  fi

  # Recover existing valid ACME certificate first unless forced
  if [ "${AGSBX_ACME_FORCE_ISSUE:-no}" != 'yes' ]; then
    rec_rc=0
    agsbx_acme_recover_local "$acme_home" "$primary_id" "$source" "$identifiers_space" "$certs_dir" "$out_ns" "$prev_gen" || rec_rc=$?
    if [ "$rec_rc" -eq 0 ]; then
      agsbx_ui_step_ok "已複用本機有效 ACME 憑證：${primary_id}（免重複下單）"
      agsbx_log_info "reused verified ACME certificate for ${primary_id} from ${acme_home} (no duplicate CA order)"
      return 0
    elif [ "$rec_rc" -eq 3 ]; then
      return 3
    fi
  fi

  # Verify local pinned acme.sh; bootstrap ONLY when absent or missing dns_cf.sh
  if ! agsbx_acme_verify_local_client "$need_dns" "$mode" "$acme_dir" ACME_USE_CLI 2>/dev/null; then
    agsbx_acme_install_or_update_client 'bootstrap' "$need_dns" "$mode" "$acme_dir" ACME_USE_CLI || return $?
  fi
  acme_script=$(agsbx_kv_get ACME_USE_CLI 'acme_path') || return 3

  # Read timeout & sensitive options from L3 one-shot option store (never inherited by unrelated tools)
  ca_timeout=$(agsbx_kv_get SPEC 'cert.acme_timeout' 2>/dev/null) || ca_timeout=''
  if [ -z "$ca_timeout" ]; then
    if [ "$mode" = 'dns' ]; then ca_timeout=120; else ca_timeout=60; fi
  fi
  acmem=$(agsbx_kv_get SPEC 'cert.email' 2>/dev/null) || acmem=''

  if [ "$need_dns" = 'yes' ]; then
    cf_tok=$(agsbx_opt_get 'CF_Token' 2>/dev/null) || cf_tok=''
    cf_acc=$(agsbx_opt_get 'CF_Account_ID' 2>/dev/null) || cf_acc=''
    cf_zone=$(agsbx_opt_get 'CF_Zone_ID' 2>/dev/null) || cf_zone=''
    cf_key=$(agsbx_opt_get 'CF_Key' 2>/dev/null) || cf_key=''
    cf_email=$(agsbx_opt_get 'CF_Email' 2>/dev/null) || cf_email=''
    if [ -z "$cf_tok" ] && { [ -z "$cf_key" ] || [ -z "$cf_email" ]; }; then
      agsbx_log_err "Cloudflare DNS-01 requires CF_Token or CF_Key + CF_Email"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  z_kid=$(agsbx_opt_get 'zerossl_eab_kid' 2>/dev/null) || z_kid=''
  z_hmac=$(agsbx_opt_get 'zerossl_eab_hmac' 2>/dev/null) || z_hmac=''
  s_kid=$(agsbx_opt_get 'sslcom_eab_kid' 2>/dev/null) || s_kid=''
  s_hmac=$(agsbx_opt_get 'sslcom_eab_hmac' 2>/dev/null) || s_hmac=''

  if [ "$mode" = 'ip' ] || [ "$mode" = 'alpn' ]; then
    if [ "$ca_pref" != 'auto' ] && [ "$ca_pref" != 'letsencrypt' ]; then
      agsbx_log_err "ACME mode '${mode}' only supports letsencrypt CA (got: ${ca_pref})"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    ca_list='letsencrypt'
  else
    case "$ca_pref" in
      auto|'')
        ca_list='letsencrypt'
        if [ -n "$z_kid" ] || [ -n "$acmem" ] || [ -f "${acme_home}/ca/acme.zerossl.com/v2/DV90/ca.conf" ]; then
          ca_list="${ca_list} zerossl"
        fi
        if [ -n "$s_kid" ] || [ -f "${acme_home}/ca/acme.ssl.com/sslcom-dv-ecc/ca.conf" ]; then
          ca_list="${ca_list} sslcom"
        fi
        ;;
      letsencrypt|zerossl|sslcom)
        ca_list="$ca_pref"
        ;;
      *)
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
        ;;
    esac
  fi

  for ca in $ca_list; do
    local rl_rc=0
    agsbx_acme_ca_retry_ready "$ca" "$acme_home" || rl_rc=$?
    if [ "$rl_rc" -eq 7 ]; then
      had_tempfail='yes'
      continue
    elif [ "$rl_rc" -ne 0 ]; then
      return "$rl_rc"
    fi

    if [ "$ca" = 'zerossl' ]; then
      ca_conf="${acme_home}/ca/acme.zerossl.com/v2/DV90/ca.conf"
      if [ -n "$z_kid" ] && [ -n "$z_hmac" ]; then
        agsbx_acme_persist_eab 'zerossl' "$z_kid" "$z_hmac" "$acme_home" || return $?
      fi
      if [ -z "$acmem" ] && ! { grep -Eq "^CA_EAB_KEY_ID='[^']+'$" "$ca_conf" 2>/dev/null \
        && grep -Eq "^CA_EAB_HMAC_KEY='[^']+'$" "$ca_conf" 2>/dev/null; }; then
        agsbx_log_warn "skipping zerossl: missing EAB credentials and acmem email"
        continue
      fi
    elif [ "$ca" = 'sslcom' ]; then
      ca_conf="${acme_home}/ca/acme.ssl.com/sslcom-dv-ecc/ca.conf"
      if [ -n "$s_kid" ] && [ -n "$s_hmac" ]; then
        agsbx_acme_persist_eab 'sslcom' "$s_kid" "$s_hmac" "$acme_home" || return $?
      fi
      if [ -z "$acmem" ] || ! { grep -Eq "^CA_EAB_KEY_ID='[^']+'$" "$ca_conf" 2>/dev/null \
        && grep -Eq "^CA_EAB_HMAC_KEY='[^']+'$" "$ca_conf" 2>/dev/null; }; then
        agsbx_log_warn "skipping sslcom: requires acmem email plus SSL.com EAB credentials"
        continue
      fi
    fi

    # 1. Register account with timeout and closed lock FDs
    reg_args=( 'bash' "$acme_script" '--home' "$acme_home" '--register-account' '--server' "$ca" )
    [ -z "$acmem" ] || reg_args+=( '-m' "$acmem" )
    [ "$ca" != 'sslcom' ] || reg_args+=( '--ecc' )

    attempt_log=$(mktemp "${acme_home}/.attempt.XXXXXX") || return 1
    chmod 0600 -- "$attempt_log" || { rm -f -- "$attempt_log"; return 1; }

    ca_rc=0
    agsbx_ui_run_with_wait "正在向 ${ca} 註冊 ACME 帳戶（完成立即退出）" \
      "$register_timeout" "$attempt_log" "${reg_args[@]}" || ca_rc=$?
    cat -- "$attempt_log" >> "$acme_log" 2>/dev/null || true
    chmod 0600 -- "$acme_log" 2>/dev/null || true
    [ ! -f "${acme_home}/account.conf" ] || chmod 0600 -- "${acme_home}/account.conf" 2>/dev/null || true
    if [ "$ca_rc" -ne 0 ]; then
      agsbx_acme_record_rate_limit "$ca" "$attempt_log" "$acme_home" || true
      rm -f -- "$attempt_log"
      if [ "$ca_rc" -eq 124 ] || [ "$ca_rc" -eq 137 ] || [ "$ca_rc" -eq 143 ]; then
        had_tempfail='yes'
      fi
      agsbx_log_warn "ACME account registration failed for CA=${ca} (rc=${ca_rc}; see ${acme_log})"
      continue
    fi
    rm -f -- "$attempt_log"

    # 2. Issue certificate (inject CF_* strictly inside isolated dns subshell; #12)
    issue_args=( 'bash' "$acme_script" '--home' "$acme_home" '--issue' '--server' "$ca" '--keylength' 'ec-384' )
    case "$mode" in
      ip)   issue_args+=( '--standalone' '--certificate-profile' 'shortlived' '--days' '4' ) ;;
      http) issue_args+=( '--standalone' ) ;;
      alpn) issue_args+=( '--alpn' ) ;;
      dns)  issue_args+=( '--dns' 'dns_cf' ) ;;
    esac
    for tok in "${id_args[@]}"; do
      issue_args+=( '-d' "$tok" )
    done

    attempt_log=$(mktemp "${acme_home}/.attempt.XXXXXX") || return 1
    chmod 0600 -- "$attempt_log" || { rm -f -- "$attempt_log"; return 1; }

    ca_rc=0
    if [ "$need_dns" = 'yes' ]; then
      (
        [ -z "$cf_tok" ]   || export CF_Token="$cf_tok"
        [ -z "$cf_acc" ]   || export CF_Account_ID="$cf_acc"
        [ -z "$cf_zone" ]  || export CF_Zone_ID="$cf_zone"
        [ -z "$cf_key" ]   || export CF_Key="$cf_key"
        [ -z "$cf_email" ] || export CF_Email="$cf_email"
        agsbx_ui_run_with_wait "正在透過 ${ca} (Cloudflare DNS-01) 申請憑證：${primary_id}（完成立即退出）" \
          "$ca_timeout" "$attempt_log" "${issue_args[@]}"
      ) || ca_rc=$?
    else
      agsbx_ui_run_with_wait "正在透過 ${ca} (${mode}) 申請憑證：${primary_id}（完成立即退出）" \
        "$ca_timeout" "$attempt_log" "${issue_args[@]}" || ca_rc=$?
    fi

    cat -- "$attempt_log" >> "$acme_log" 2>/dev/null || true
    chmod 0600 -- "$acme_log" 2>/dev/null || true
    [ ! -f "${acme_home}/account.conf" ] || chmod 0600 -- "${acme_home}/account.conf" 2>/dev/null || true

    if [ "$ca_rc" -eq 0 ] || [ "$ca_rc" -eq 2 ]; then
      rm -f -- "$attempt_log"
      agsbx_acme_recover_local "$acme_home" "$primary_id" "$source" "$identifiers_space" "$certs_dir" "$out_ns" "$prev_gen" || {
        agsbx_log_err "ACME issuance returned rc=${ca_rc} for ${primary_id}, but issued certificate failed 5-layer validation"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      }
      agsbx_ui_step_ok "ACME 憑證申請成功：${primary_id} (CA: ${ca} | 模式: ${mode})"
      return 0
    fi

    agsbx_acme_record_rate_limit "$ca" "$attempt_log" "$acme_home" || true
    if grep -Eiq 'rateLimited|rate[ -]limit|too many (new|certificates|failed|requests)' "$attempt_log" 2>/dev/null \
      || [ "$ca_rc" -eq 124 ] || [ "$ca_rc" -eq 137 ] || [ "$ca_rc" -eq 143 ]; then
      had_tempfail='yes'
    fi
    rm -f -- "$attempt_log"
    agsbx_log_warn "ACME issuance failed for CA=${ca} mode=${mode} (rc=${ca_rc}; see ${acme_log})"
  done

  if [ "$had_tempfail" = 'yes' ]; then
    agsbx_log_err "ACME issuance encountered transient timeout or CA rate limit (exit 7)"
    return "${AGSBX_EXIT_TEMPFAIL:-7}"
  fi
  agsbx_log_err "ACME issuance failed across all eligible CAs for ${primary_id} (see ${acme_log})"
  return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
}

# Routine / active ACME renewal using ONLY locally pinned certs/acme/client.kv (ZERO client download!).
# Validates renewed bundle across L1-L5 against the SAME SNI and materializes an immutable generation.
# Args: $1=source (acme-http|acme-alpn|acme-dns|acme-ip), $2=primary_id, $3=identifiers_space,
#       $4=certs_dir, $5=out_ns, $6=prev_gen(opt), $7=force_flag(yes|no, default no)
agsbx_acme_renew() {
  local source="${1:-}"
  local primary_id="${2:-}"
  local identifiers_space="${3:-}"
  local certs_dir="${4:-${AGSBX_DIR_CERTS:-}}"
  local out_ns="${5:-ACME_REN}"
  local prev_gen="${6:-}"
  local force_req="${7:-no}"

  local mode="${source#acme-}"
  local acme_dir="${certs_dir}/acme"
  local acme_home="${acme_dir}/home"
  local acme_log="${AGSBX_DIR_LOGS:-${certs_dir}}/acme_issue.log"
  local need_dns='no' acme_script conf_f api_url ca='' cert_f
  local floor_secs=604800 threshold lifetime rem fp now_ep attempt_file
  local prev_id prev_fp prev_ts extra floor_attempt='no' attempt_log ren_rc=0
  local renew_args=()
  local re_sha='^[0-9a-f]{64}$'
  local re_ts='^[0-9]{1,12}$'

  case "$source" in
    acme-http|acme-alpn|acme-ip) need_dns='no' ;;
    acme-dns)                    need_dns='yes' ;;
    *)                           return "${AGSBX_EXIT_INPUT_ERR:-2}" ;;
  esac
  [ -n "$primary_id" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  [ -n "$identifiers_space" ] || identifiers_space="$primary_id"

  agsbx_sys_require_tools 'openssl' 'timeout' || return $?
  if [ "$need_dns" = 'no' ]; then
    agsbx_sys_require_tools 'socat' || return $?
  fi

  # HARD CONTRACT (§7.3): Routine renewal NEVER downloads acme.sh from network!
  agsbx_acme_verify_local_client "$need_dns" "$mode" "$acme_dir" ACME_REN_CLI || {
    agsbx_log_err "local pinned acme.sh missing or integrity check failed; run 'agsbx upacme' explicitly"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  acme_script=$(agsbx_kv_get ACME_REN_CLI 'acme_path') || return 3

  conf_f="${acme_home}/${primary_id}_ecc/${primary_id}.conf"
  cert_f="${acme_home}/${primary_id}_ecc/fullchain.cer"
  if [ ! -f "$conf_f" ] || [ -L "$conf_f" ]; then
    agsbx_log_err "missing ACME renewal config: ${conf_f}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  api_url=$(LC_ALL=C awk -F"'" '/^Le_API=/ { print $2; exit }' "$conf_f")
  ca=$(agsbx_acme_ca_from_api_url "$api_url") || {
    agsbx_log_err "unrecognized CA directory in ${conf_f}; preserving existing certificate"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  agsbx_acme_ca_retry_ready "$ca" "$acme_home" || return $?

  renew_args=( 'bash' "$acme_script" '--home' "$acme_home" '--renew' '-d' "$primary_id" '--ecc' )
  [ "$source" != 'acme-ip' ] || floor_secs=86400
  threshold=$(( floor_secs + 21600 ))

  if [ "$force_req" = 'yes' ]; then
    renew_args+=( '--force' )
  elif [ -f "$cert_f" ] && [ ! -L "$cert_f" ] && agsbx_cert_read_dates "$cert_f" ACME_REN_DATES 2>/dev/null; then
    lifetime=$(agsbx_kv_get ACME_REN_DATES 'lifetime_secs' 2>/dev/null) || lifetime=''
    rem=$(agsbx_kv_get ACME_REN_DATES 'remaining_secs' 2>/dev/null) || rem=''
    if [ -n "$lifetime" ] && [ -n "$rem" ] && [ "$lifetime" -gt "$threshold" ] && [ "$rem" -le "$threshold" ]; then
      fp=$(agsbx_cert_fingerprint_sha256 "$cert_f") || return 3
      now_ep=$(LC_ALL=C date -u '+%s' 2>/dev/null) || return 1
      attempt_file="${acme_home}/.renew_floor_attempt"
      if [ -e "$attempt_file" ] || [ -L "$attempt_file" ]; then
        [ -f "$attempt_file" ] && [ ! -L "$attempt_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        prev_id='' prev_fp='' prev_ts='' extra=''
        IFS=' ' read -r prev_id prev_fp prev_ts extra < "$attempt_file" || true
        if [ -z "$prev_id" ] || ! [[ "$prev_fp" =~ $re_sha ]] || ! [[ "$prev_ts" =~ $re_ts ]] || [ -n "$extra" ]; then
          agsbx_log_err "corrupt safety-window attempt marker: ${attempt_file}"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        if [ "$prev_id" = "$primary_id" ] && [ "$now_ep" -lt $(( prev_ts + 21600 )) ]; then
          agsbx_log_info "safety-window renewal for ${primary_id} already attempted within 6h; skipping duplicate order"
          return "${AGSBX_EXIT_TEMPFAIL:-7}"
        fi
      fi
      floor_attempt='yes'
      renew_args+=( '--force' )
    fi
  fi

  if [ "$floor_attempt" = 'yes' ]; then
    agsbx_fs_atomic_write_file "${acme_home}/.renew_floor_attempt" 0600 <<EOF_FLOOR
${primary_id} ${fp} ${now_ep}
EOF_FLOOR
  fi

  attempt_log=$(mktemp "${acme_home}/.renew.XXXXXX") || return 1
  chmod 0600 -- "$attempt_log" || { rm -f -- "$attempt_log"; return 1; }

  ren_rc=0
  agsbx_ui_run_with_wait "正在透過 ${ca} (${mode}) 續簽憑證：${primary_id}（完成立即退出）" \
    600 "$attempt_log" "${renew_args[@]}" || ren_rc=$?
  cat -- "$attempt_log" >> "$acme_log" 2>/dev/null || true
  chmod 0600 -- "$acme_log" 2>/dev/null || true

  if [ "$ren_rc" -ne 0 ] && [ "$ren_rc" -ne 2 ]; then
    agsbx_acme_record_rate_limit "$ca" "$attempt_log" "$acme_home" || true
    if grep -Eiq 'rateLimited|rate[ -]limit|too many (new|certificates|failed|requests)' "$attempt_log" 2>/dev/null \
      || [ "$ren_rc" -eq 124 ] || [ "$ren_rc" -eq 137 ] || [ "$ren_rc" -eq 143 ]; then
      rm -f -- "$attempt_log"
      return "${AGSBX_EXIT_TEMPFAIL:-7}"
    fi
    rm -f -- "$attempt_log"
    agsbx_log_err "ACME renewal failed for ${primary_id} (rc=${ren_rc}; see ${acme_log})"
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  fi
  rm -f -- "$attempt_log"

  agsbx_acme_recover_local "$acme_home" "$primary_id" "$source" "$identifiers_space" "$certs_dir" "$out_ns" "$prev_gen"
}
