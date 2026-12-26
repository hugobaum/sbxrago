# Airgosbx dev2 — L5 App Bundle Dual-Version Update, Core Upgrades/Downgrades & upacme (P2/S2.5 + P3/S3.2)
# Implements:
# - `agsbx update [v2.x.y]`: strictly decoupled $AGSBX_ROOT/app/ dual-version switch & auto-rollback (§7.2).
# - `agsbx upx/downx/ups/downs [ver]`: R3-12 direction guard (before download), pre-cutover config validation
#   with candidate binary, transactional binary/version/service switch & rollback, redacted summary (#24).
# - `agsbx upacme`: decoupled official acme.sh client pinning & update (zero proxy/cert mutation).
# (`upm` Mita package upgrade is enabled in P4/S4.3 with R3-11/R3-12 and Boundary #12 rollback-package gates.)

[ -n "${_AGSBX_MOD_ENGINE_UPGRADE_LOADED:-}" ] && return 0
_AGSBX_MOD_ENGINE_UPGRADE_LOADED=1

AGSBX_UPGRADE_LAUNCHER_COMPAT='1'

# --- 1. Release API Parser (via src/lib/json.sh) & Archive/Bundle Verifiers ---

# Parse GitHub Releases API JSON (single object or array) via lib/json.sh.
# Populates out_ns with: tag, release_id, asset_name, bundle_url, sha_url, api_digest.
# Strictly enforces v2.x.y major SemVer, non-draft, and paired .tar.gz + .tar.gz.sha256 (never v1).
_agsbx_up_parse_releases_json() {
  local json_file="${1:-}"
  local out_ns="${2:-UP_REL}"
  local flat='' picked=''
  local raw_tag raw_rel raw_name raw_burl raw_surl raw_dig
  local tag rel_id asset_name bundle_url sha_url api_digest=''
  local re_sha='^[0-9a-f]{64}$'

  [ -f "$json_file" ] && [ ! -L "$json_file" ] && [ -r "$json_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_kv_clear "$out_ns" || return 1

  flat=$(agsbx_json_flatten "$json_file") || {
    agsbx_log_err "failed parsing Airgosbx GitHub Release API JSON via lib/json.sh"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # Portable AWK pass over flattened JSON pointers (supports both /tag_name and /<r>/tag_name)
  picked=$(printf '%s\n' "$flat" | LC_ALL=C awk -F'\t' '
    BEGIN { n_rel = 0 }
    function add_rel(rk) {
      if (!(rk in rel_seen)) {
        rel_seen[rk] = 1
        n_rel++
        rel_order[n_rel] = rk
      }
    }
    {
      ptr = $1
      jt = $2
      jv = $3
      rk = ""
      rest = ""
      if (ptr ~ /^\/[0-9]+\//) {
        tmp = substr(ptr, 2)
        slash = index(tmp, "/")
        rk = substr(tmp, 1, slash - 1)
        rest = substr(tmp, slash)
      } else {
        rk = "SINGLE"
        rest = ptr
      }
      add_rel(rk)

      if (rest == "/tag_name" && jt == "string") {
        tag[rk] = jv
      } else if (rest == "/draft" && jt == "boolean") {
        draft[rk] = jv
      } else if (rest ~ /^\/assets\/[0-9]+\/(name|browser_download_url|digest)$/) {
        sub(/^\/assets\//, "", rest)
        slash = index(rest, "/")
        ai = substr(rest, 1, slash - 1)
        fld = substr(rest, slash + 1)
        akey = rk SUBSEP ai
        if (!(akey in asset_seen)) {
          asset_seen[akey] = 1
          acnt[rk]++
          aord[rk, acnt[rk]] = ai
        }
        if (fld == "name" && jt == "string") aname[rk, ai] = jv
        else if (fld == "browser_download_url" && jt == "string") aurl[rk, ai] = jv
        else if (fld == "digest" && jt == "string") adig[rk, ai] = jv
      }
    }
    END {
      for (r = 1; r <= n_rel; r++) {
        rk = rel_order[r]
        if (draft[rk] == "true") continue
        if (tag[rk] !~ /^v2\.[0-9]+\.[0-9]+/) continue
        cnt = acnt[rk] + 0
        for (i = 1; i <= cnt; i++) {
          ai = aord[rk, i]
          nm = aname[rk, ai]
          if (nm ~ /^airgosbx-v2\.[0-9]+\.[0-9]+-[0-9][0-9][0-9][0-9][0-9][0-9](\.[1-9][0-9]*)?-[0-9a-f]+\.tar\.gz$/) {
            want_sha = nm ".sha256"
            for (j = 1; j <= cnt; j++) {
              aj = aord[rk, j]
              if (aname[rk, aj] == want_sha && aurl[rk, ai] != "" && aurl[rk, aj] != "") {
                rel_id = nm
                sub(/^airgosbx-/, "", rel_id)
                sub(/\.tar\.gz$/, "", rel_id)
                dig = (adig[rk, ai] != "") ? adig[rk, ai] : "-"
                print tag[rk] "\t" rel_id "\t" nm "\t" aurl[rk, ai] "\t" aurl[rk, aj] "\t" dig
                exit 0
              }
            }
          }
        }
      }
    }
  ')

  if [ -z "$picked" ]; then
    agsbx_log_err "no installable dev2 v2.x.y release bundle with paired .sha256 found; refusing v1 fallback"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  IFS=$'\t' read -r raw_tag raw_rel raw_name raw_burl raw_surl raw_dig <<EOF_UP_PICKED
$picked
EOF_UP_PICKED

  tag=$(agsbx_json_unescape_str "$raw_tag") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  rel_id=$(agsbx_json_unescape_str "$raw_rel") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  asset_name=$(agsbx_json_unescape_str "$raw_name") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  bundle_url=$(agsbx_json_unescape_str "$raw_burl") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  sha_url=$(agsbx_json_unescape_str "$raw_surl") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if [ -n "$raw_dig" ] && [ "$raw_dig" != '-' ]; then
    api_digest=$(agsbx_json_unescape_str "$raw_dig") || api_digest=''
    case "$api_digest" in
      sha256:*|SHA256:*)
        api_digest=$(agsbx_to_lower "${api_digest#*:}")
        [[ "$api_digest" =~ $re_sha ]] || api_digest=''
        ;;
      *) api_digest='' ;;
    esac
  fi

  if ! agsbx_sc_validate_version_rule 'v2_major_semver' "$tag"; then
    agsbx_log_err "resolved release tag violates v2_major_semver: ${tag}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_path_app_release_dir "$rel_id" >/dev/null; then
    agsbx_log_err "resolved asset does not match dev2 release_id contract: ${rel_id}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_set "$out_ns" 'tag' "$tag" || return 1
  agsbx_kv_set "$out_ns" 'release_id' "$rel_id" || return 1
  agsbx_kv_set "$out_ns" 'asset_name' "$asset_name" || return 1
  agsbx_kv_set "$out_ns" 'bundle_url' "$bundle_url" || return 1
  agsbx_kv_set "$out_ns" 'sha_url' "$sha_url" || return 1
  agsbx_kv_set "$out_ns" 'api_digest' "$api_digest" || return 1
  return 0
}

# Pre-extraction archive safety check compatible with GNU tar & Alpine BusyBox tar
_agsbx_up_verify_tar_members() {
  local archive="${1:-}"
  local list_out path_out

  list_out=$(agsbx_http_run_clean_env tar -tvzf "$archive" 2>/dev/null) || {
    agsbx_log_err "cannot inspect release archive members: ${archive}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  printf '%s\n' "$list_out" | LC_ALL=C awk '
    BEGIN { count = 0 }
    {
      if ($0 == "") next
      t = substr($1, 1, 1)
      if (t != "-" && t != "d") exit 1
      if (index($0, " -> ") > 0) exit 1
      count++
    }
    END { if (count == 0) exit 1 }
  ' || {
    agsbx_log_err "release archive rejected: contains symlink, hardlink, or special file"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  path_out=$(agsbx_http_run_clean_env tar -tzf "$archive" 2>/dev/null) || {
    agsbx_log_err "cannot list release archive paths"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  printf '%s\n' "$path_out" | LC_ALL=C awk '
    BEGIN { count = 0 }
    {
      p = $0
      if (p == "") next
      sub(/^\.\//, "", p)
      sub(/\/$/, "", p)
      if (p == "" || p == ".") next
      if (substr(p, 1, 1) == "/") exit 1
      if (p !~ /^[A-Za-z0-9_.\/-]+$/) exit 1
      if (p == ".." || index("/" p "/", "/../") > 0 || index("/" p "/", "/./") > 0 || index(p, "//") > 0) exit 1
      if (p ~ /^(tests|dev2|OldVersion|auditreports|dist|\.git)(\/|$)/ || p == "AGENTS.md" || p == "auditreport.md") exit 1
      if (p in seen) exit 1
      seen[p] = 1
      count++
    }
    END { if (count == 0) exit 1 }
  ' || {
    agsbx_log_err "release archive rejected: unsafe, duplicate, or forbidden path detected"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  return 0
}

# Verify unpacked release bundle integrity (manifest.meta + batch sha256sum -c + launcher_compat + contract)
_agsbx_up_verify_release_dir() {
  local dir="${1:-}"
  local req rel_path f_type f_mode full stat_out='' st_line uid perm exp_mode idx=0
  local lcompat='' cver=''
  local stat_paths=() exp_modes=() rel_paths=()
  local re_rel='^[A-Za-z0-9_./-]+$'
  local re_uid='^[0-9]+$'
  local re_perm='^[0-7]{3,4}$'

  [ -n "$dir" ] && [ -d "$dir" ] && [ ! -L "$dir" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  for req in launcher.sh main.sh modules.list manifest.sha256 manifest.meta; do
    if [ ! -f "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      agsbx_log_err "release bundle missing required file: ${req}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done
  for req in src contracts; do
    if [ ! -d "${dir}/${req}" ] || [ -L "${dir}/${req}" ]; then
      agsbx_log_err "release bundle missing required dir: ${req}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  done

  while IFS=$'\t' read -r rel_path f_type f_mode; do
    [ -n "$rel_path" ] || continue
    case "$rel_path" in
      /*|.|..|./*|../*|*/.|*/..|*/./*|*/../*|*//*)
        agsbx_log_err "unsafe path in manifest.meta: ${rel_path}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
    esac
    [[ "$rel_path" =~ $re_rel ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    [[ "$f_mode" =~ $re_perm ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    full="${dir}/${rel_path}"
    [ ! -L "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    case "$f_type" in
      file) [ -f "$full" ] && [ ! -d "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
      dir)  [ -d "$full" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
      *)    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}" ;;
    esac
    stat_paths+=( "$full" )
    exp_modes+=( "$f_mode" )
    rel_paths+=( "$rel_path" )
  done < "${dir}/manifest.meta"
  [ "${#stat_paths[@]}" -gt 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  _agsbx_fs_probe_stat_style || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  if [ "$_AGSBX_STAT_STYLE" = 'gnu' ]; then
    stat_out=$(stat -c '%u %a' -- "${stat_paths[@]}" 2>/dev/null) || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  else
    stat_out=$(stat -f '%u %Lp' -- "${stat_paths[@]}" 2>/dev/null) || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  while IFS= read -r st_line; do
    [ "$idx" -lt "${#stat_paths[@]}" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    uid="${st_line%% *}"
    perm="${st_line##* }"
    exp_mode="${exp_modes[$idx]}"
    [[ "$uid" =~ $re_uid ]] && [[ "$perm" =~ $re_perm ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    if [ "$uid" != '0' ] || [ $(( 8#$perm & 022 )) -ne 0 ] || [ $(( 8#$perm )) -ne $(( 8#$exp_mode )) ]; then
      agsbx_log_err "ownership/mode mismatch in bundle for ${rel_paths[$idx]} (uid=${uid}, perm=${perm}, expected=${exp_mode})"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    idx=$(( idx + 1 ))
  done <<EOF_UP_STAT
$stat_out
EOF_UP_STAT
  [ "$idx" -eq "${#stat_paths[@]}" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  # Single-process batch manifest check (D-8; GNU & BusyBox sha256sum compatible)
  if ! ( cd -- "$dir" && agsbx_http_run_clean_env sha256sum -c manifest.sha256 >/dev/null 2>&1 ); then
    agsbx_log_err "release bundle failed single-process sha256sum -c manifest.sha256"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Verify launcher compatibility level declared in candidate launcher.sh
  lcompat=$(LC_ALL=C awk -F"'" '/^_L_LAUNCHER_COMPAT=/ { print $2; exit }' "${dir}/launcher.sh")
  if [ "$lcompat" != "${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1}" ]; then
    agsbx_log_err "candidate launcher_compat '${lcompat:-missing}' incompatible with current launcher (${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1})"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Verify contract_version matches 2.0.0 via lib/json.sh
  if [ -f "${dir}/contracts/paths.schema.json" ] && [ ! -L "${dir}/contracts/paths.schema.json" ]; then
    cver=$(agsbx_json_flatten "${dir}/contracts/paths.schema.json" 2>/dev/null | LC_ALL=C awk -F'\t' '
      $1 == "/contract_version" && $2 == "string" { print $3; exit }
    ')
    if [ "$cver" != "${AGSBX_CONTRACT_VERSION:-2.0.0}" ]; then
      agsbx_log_err "candidate contract_version '${cver:-missing}' incompatible with ${AGSBX_CONTRACT_VERSION:-2.0.0}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  else
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  return 0
}

# --- 2. Atomic State Writers, Isolated Selfcheck & Release Retention ---

_agsbx_up_now_utc() {
  local ts
  ts=$(LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || ts='1970-01-01T00:00:00Z'
  printf '%s\n' "$ts"
}

_agsbx_up_write_current_kv() {
  local rel_id="${1:-}"
  local ver_str="${2:-}"
  local prev_id="${3:-}"
  local now_utc

  agsbx_path_app_release_dir "$rel_id" >/dev/null || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  now_utc=$(_agsbx_up_now_utc)

  agsbx_kv_clear UP_CUR_OUT || return 1
  agsbx_kv_set UP_CUR_OUT 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || return 1
  agsbx_kv_set UP_CUR_OUT 'launcher_compat' "${AGSBX_UPGRADE_LAUNCHER_COMPAT:-1}" || return 1
  if [ -n "$prev_id" ] && [ "$prev_id" != "$rel_id" ]; then
    agsbx_kv_set UP_CUR_OUT 'previous_release_id' "$prev_id" || return 1
  fi
  agsbx_kv_set UP_CUR_OUT 'release_id' "$rel_id" || return 1
  agsbx_kv_set UP_CUR_OUT 'updated_at' "$now_utc" || return 1
  agsbx_kv_set UP_CUR_OUT 'version' "$ver_str" || return 1
  agsbx_kv_write "${AGSBX_FILE_APP_CURRENT:?}" UP_CUR_OUT 'app_current' 1 0600
}

_agsbx_up_write_pending_kv() {
  local from_id="${1:-}"
  local to_id="${2:-}"
  local now_utc

  now_utc=$(_agsbx_up_now_utc)
  agsbx_kv_clear UP_PEND_OUT || return 1
  agsbx_kv_set UP_PEND_OUT 'from_release_id' "$from_id" || return 1
  agsbx_kv_set UP_PEND_OUT 'started_at' "$now_utc" || return 1
  agsbx_kv_set UP_PEND_OUT 'to_release_id' "$to_id" || return 1
  agsbx_kv_write "${AGSBX_FILE_APP_PENDING:?}" UP_PEND_OUT 'app_pending_switch' 1 0600
}

# Run isolated lock-free selfcheck on candidate release (`main.sh __selfcheck` with FD 8 & 9 closed).
# Prints verified version display string on stdout; fails closed on exit!=0, bad format, or contract mismatch.
_agsbx_up_run_isolated_selfcheck() {
  local rel_dir="${1:-}"
  local path_val="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
  local home_val="${AGSBX_HOME:-${HOME:-/root}}"
  local tmp_val="${TMPDIR:-/tmp}"
  local out='' rc=0 ver_str='' contract_str=''

  out=$(agsbx_lock_run_unlocked env -i \
    "PATH=${path_val}" \
    "HOME=${home_val}" \
    "TMPDIR=${tmp_val}" \
    'LC_ALL=C' \
    "AGSBX_ROOT=${AGSBX_ROOT:?}" \
    "AGSBX_LOCK_FILE=${AGSBX_LOCK_FILE:?}" \
    bash "${rel_dir}/main.sh" __selfcheck 2>/dev/null) || rc=$?

  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "isolated selfcheck failed for ${rel_dir} (rc=${rc})"
    return 1
  fi

  case "$out" in
    *'SELFCHECK_OK mode=bundle version='*' contract='*) ;;
    *)
      agsbx_log_err "isolated selfcheck output did not match bundle contract"
      return 1
      ;;
  esac

  ver_str=$(printf '%s\n' "$out" | LC_ALL=C awk '
    /^SELFCHECK_OK / {
      sub(/^.*version=/, "")
      sub(/ contract=.*$/, "")
      print
      exit
    }
  ')
  contract_str=$(printf '%s\n' "$out" | LC_ALL=C awk '
    /^SELFCHECK_OK / {
      sub(/^.*contract=/, "")
      sub(/[ \t\r].*$/, "")
      print
      exit
    }
  ')

  if [ "$contract_str" != "${AGSBX_CONTRACT_VERSION:-2.0.0}" ] \
    || ! agsbx_version_display_valid "$ver_str"; then
    agsbx_log_err "isolated selfcheck reported invalid version/contract (version=${ver_str}, contract=${contract_str})"
    return 1
  fi

  printf '%s\n' "$ver_str"
  return 0
}

# Safely remove a single verified release directory strictly inside app/releases/
_agsbx_up_remove_release_dir() {
  local rel_dir="${1:-}"
  local base
  [ -n "$rel_dir" ] || return 1
  agsbx_fs_is_strict_subpath "${AGSBX_DIR_APP_RELEASES:?}" "$rel_dir" || return 1
  base="${rel_dir#"${AGSBX_DIR_APP_RELEASES}"/}"
  case "$base" in
    */*) return 1 ;;
  esac
  agsbx_path_app_release_dir "$base" >/dev/null || return 1
  [ -d "$rel_dir" ] && [ ! -L "$rel_dir" ] || return 1
  rm -rf -- "$rel_dir"
}

# Retain strictly 2 releases (current + previous); preserve any unknown non-release entry
_agsbx_up_prune_old_releases() {
  local keep_cur="${1:-}"
  local keep_prev="${2:-}"
  local rel_root="${AGSBX_DIR_APP_RELEASES:?}"
  local raw_list='' entry base

  [ -d "$rel_root" ] && [ ! -L "$rel_root" ] || return 0
  raw_list=$(LC_ALL=C find "$rel_root" -mindepth 1 -maxdepth 1 2>/dev/null | LC_ALL=C sort) || return 0

  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    base="${entry##*/}"
    if [ "$base" = "$keep_cur" ] || [ "$base" = "$keep_prev" ]; then
      continue
    fi
    if agsbx_path_app_release_dir "$base" >/dev/null && [ -d "$entry" ] && [ ! -L "$entry" ]; then
      _agsbx_up_remove_release_dir "$entry" || {
        agsbx_log_warn "unable to prune old release ${base}; continuing"
      }
    fi
  done <<EOF_UP_PRUNE
$raw_list
EOF_UP_PRUNE
  return 0
}

# Update fixed launcher atomically ONLY when existing launcher is verified dev2 (or absent) and content changed
_agsbx_up_sync_launcher() {
  local src_launcher="${1:-}"
  local dst_launcher="${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}"
  local parent

  [ -f "$src_launcher" ] && [ ! -L "$src_launcher" ] || return 1
  if [ -L "$dst_launcher" ] || [ -d "$dst_launcher" ]; then
    agsbx_log_warn "skipping launcher sync: unsafe target path ${dst_launcher}"
    return 0
  fi
  if [ -f "$dst_launcher" ]; then
    if ! LC_ALL=C awk '/^# Airgosbx dev2 — Fixed Stable Launcher/ { ok=1; exit } END { exit (ok ? 0 : 1) }' "$dst_launcher" 2>/dev/null; then
      agsbx_log_warn "skipping launcher sync: non-dev2 command at ${dst_launcher}"
      return 0
    fi
    if cmp -s -- "$src_launcher" "$dst_launcher"; then
      return 0
    fi
  fi

  parent="${dst_launcher%/*}"
  [ -n "$parent" ] && [ -d "$parent" ] && [ ! -L "$parent" ] || return 0
  agsbx_fs_atomic_write_file "$dst_launcher" 0755 < "$src_launcher"
}

# --- 3. Public CLI Entrypoint: `agsbx update [v2.x.y]` ---

agsbx_engine_update_app() {
  local req_ver="${1:-latest}"
  local we_acquired_lock='no' lock_rc=0 tx_rc=0 inst_rc=0 rc=0
  local repo='' allow_hosts='' bundle_url='' sha_url='' api_digest=''
  local cur_rel_id='' cur_ver='' cur_prev_id='' cur_rel_dir=''
  local new_rel_id='' new_rel_dir='' new_ver='' prov_ver=''
  local stage_dir='' api_url='' api_json='' archive='' sha_file='' sidecar_sha=''
  local stage_rel_dir='' newly_installed='no' sc_rc=0
  local re_repo='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'

  if [ "$#" -gt 1 ]; then
    agsbx_log_err "usage: agsbx update [v2.x.y]"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  [ -n "$req_ver" ] || req_ver='latest'

  if [ "$req_ver" != 'latest' ]; then
    local req_maj=''
    if ! agsbx_semver_valid "$req_ver"; then
      agsbx_log_err "invalid target version for update: ${req_ver}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    req_maj=$(agsbx_semver_major "$req_ver") || return "${AGSBX_EXIT_INPUT_ERR:-2}"
    if [ "$req_maj" != '2' ]; then
      agsbx_log_err "agsbx update strictly requires a v2.x.y release (got: ${req_ver}; refusing v1)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  # Pre-lock gates (D-3; zero side effects)
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' '@download' '@extract_tar' || return $?

  agsbx_sc_load_source 'airgosbx_dev2' UP_SRC || return $?
  repo=$(agsbx_kv_get UP_SRC 'repository') || return 3
  allow_hosts=$(agsbx_kv_get UP_SRC 'allowed_hosts') || return 3
  if [ -n "${AGSBX_UPDATE_REPO:-}" ]; then
    if ! [[ "${AGSBX_UPDATE_REPO}" =~ $re_repo ]]; then
      agsbx_log_err "invalid AGSBX_UPDATE_REPO format: ${AGSBX_UPDATE_REPO}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    repo="$AGSBX_UPDATE_REPO"
  fi

  # Acquire exclusive lock (returns 7 immediately if another command is active; Boundary #7)
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    if [ "$lock_rc" -ne 0 ]; then
      return "$lock_rc"
    fi
    we_acquired_lock='yes'
  fi

  # Pre-switch gate 1: Unfinished deployment transactions MUST be resolved by the current release first (§7.2)
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "cannot update while unfinished deployment transaction(s) exist under ${AGSBX_DIR_TX}; run 'agsbx tx recover' first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 1b: Refuse overwriting an unresolved app/pending-switch.kv when invoked outside launcher
  if [ -e "${AGSBX_FILE_APP_PENDING}" ] || [ -L "${AGSBX_FILE_APP_PENDING}" ]; then
    agsbx_log_err "unresolved ${AGSBX_FILE_APP_PENDING} detected; invoke via fixed launcher (${AGSBX_LAUNCHER_PATH}) to trigger automatic rollback first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 2: Committed meta/install.json (if deployed) must not be corrupted
  agsbx_install_json_read UP_INST_CHK >/dev/null 2>&1 || inst_rc=$?
  if [ "$inst_rc" -eq 2 ]; then
    agsbx_log_err "corrupted ${AGSBX_FILE_INSTALL_JSON}; resolve before updating management app"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-switch gate 3: Verify installed app/current.kv and current release directory integrity
  if [ ! -f "${AGSBX_FILE_APP_CURRENT}" ] || [ -L "${AGSBX_FILE_APP_CURRENT}" ]; then
    agsbx_log_err "app/current.kv missing or unsafe; install Airgosbx management program via dev2/install.sh first"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if ! agsbx_kv_load "${AGSBX_FILE_APP_CURRENT}" UP_CUR_IN 'app_current' 1; then
    agsbx_log_err "corrupted ${AGSBX_FILE_APP_CURRENT}; reinstall via dev2/install.sh"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  cur_rel_id=$(agsbx_kv_get UP_CUR_IN 'release_id' 2>/dev/null) || cur_rel_id=''
  cur_ver=$(agsbx_kv_get UP_CUR_IN 'version' 2>/dev/null) || cur_ver="${AGSBX_VERSION:-v2.0.0 (261219)}"
  cur_prev_id=$(agsbx_kv_get UP_CUR_IN 'previous_release_id' 2>/dev/null) || cur_prev_id=''

  cur_rel_dir=$(agsbx_path_app_release_dir "$cur_rel_id") || {
    agsbx_log_err "invalid active release_id in app/current.kv: ${cur_rel_id}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  if ! _agsbx_up_verify_release_dir "$cur_rel_dir"; then
    agsbx_log_err "active release ${cur_rel_id} failed integrity check; refusing in-place update (reinstall via dev2/install.sh)"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Create isolated 0700 staging directory for candidate download & verification
  stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-update.XXXXXX") || {
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }
  chmod 0700 -- "$stage_dir" || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }

  # Step 1: Resolve candidate bundle URL, paired .sha256 URL, and release_id
  if [ -n "${AGSBX_BUNDLE_URL:-}" ]; then
    bundle_url="$AGSBX_BUNDLE_URL"
    sha_url="${AGSBX_SHA256_URL:-${bundle_url}.sha256}"
    agsbx_http_check_url_allowed "$bundle_url" "$allow_hosts" || {
      rc=$?
      agsbx_log_err "AGSBX_BUNDLE_URL rejected by HTTPS host allowlist"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    agsbx_http_check_url_allowed "$sha_url" "$allow_hosts" || {
      rc=$?
      agsbx_log_err "AGSBX_SHA256_URL rejected by HTTPS host allowlist"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    if [ -n "${AGSBX_RELEASE_ID:-}" ]; then
      new_rel_id="$AGSBX_RELEASE_ID"
    else
      new_rel_id="${bundle_url##*/}"
      new_rel_id="${new_rel_id#airgosbx-}"
      new_rel_id="${new_rel_id%.tar.gz}"
    fi
    if ! agsbx_path_app_release_dir "$new_rel_id" >/dev/null; then
      agsbx_log_err "cannot derive valid dev2 release_id from bundle URL (got: ${new_rel_id})"
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  else
    api_url=$(agsbx_sc_build_release_api_url 'airgosbx_dev2' "$repo" "$req_ver") || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    api_json="${stage_dir}/releases-api.json"
    agsbx_ui_step "正在查詢 AirGoSBX dev2 最新發行版本..."
    agsbx_http_fetch_json "$api_url" "$api_json" "$allow_hosts" 30 || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    _agsbx_up_parse_releases_json "$api_json" UP_REL || {
      rc=$?
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
    new_rel_id=$(agsbx_kv_get UP_REL 'release_id') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    bundle_url=$(agsbx_kv_get UP_REL 'bundle_url') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    sha_url=$(agsbx_kv_get UP_REL 'sha_url') || { rm -rf -- "$stage_dir"; [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release; return 3; }
    api_digest=$(agsbx_kv_get UP_REL 'api_digest' 2>/dev/null) || api_digest=''
  fi

  # Already on target release: idempotent no-op
  if [ "$new_rel_id" = "$cur_rel_id" ]; then
    agsbx_log_ok_dual \
      "AirGoSBX 管理程式已是最新版本（${cur_rel_id}），無須更新" \
      "Airgosbx management program is already up to date (${cur_rel_id})"
    rm -rf -- "$stage_dir"
    agsbx_summary_print_redacted 'update' || true
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 0
  fi

  # Step 2: Download archive + paired external .sha256 under HTTPS allowlist & stripped env (#12)
  archive="${stage_dir}/airgosbx-${new_rel_id}.tar.gz"
  sha_file="${stage_dir}/airgosbx-${new_rel_id}.tar.gz.sha256"
  agsbx_ui_step_note "正在下載管理程式發行套件：${new_rel_id}..."
  agsbx_http_fetch_file "$bundle_url" "$archive" "$allow_hosts" 180 '' 'yes' || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_http_fetch_file "$sha_url" "$sha_file" "$allow_hosts" 30 || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_ui_step_note "正在校驗 SHA-256、檔案清單與候選套件自檢..."

  sidecar_sha=$(agsbx_sc_parse_sidecar_sha256 "$sha_file" 'sha256_file' "airgosbx-${new_rel_id}.tar.gz") || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_sc_verify_checksum "$archive" 'external_sha256_file+optional_api_digest' 1 "$api_digest" "$sidecar_sha" >/dev/null || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Step 3: Verify tar members, unpack isolated, and verify candidate manifest.meta + sha256sum -c
  _agsbx_up_verify_tar_members "$archive" || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  local unpack_dir="${stage_dir}/unpack"
  mkdir -p -- "$unpack_dir" && chmod 0700 -- "$unpack_dir" || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }
  if ! ( umask 022 && agsbx_http_run_clean_env tar -xzf "$archive" -C "$unpack_dir" ); then
    agsbx_log_err "failed extracting verified candidate release archive"
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  _agsbx_up_verify_release_dir "$unpack_dir" || {
    rc=$?
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Read provisional version string from verified candidate constants.sh (no sourcing)
  prov_ver=$(LC_ALL=C awk -F"'" '/^AGSBX_VERSION=/ { print $2; exit }' "${unpack_dir}/src/core/constants.sh")
  if ! agsbx_version_display_valid "$prov_ver"; then
    prov_ver="$cur_ver"
  fi

  # Step 4: Stage candidate release cleanly into app/releases/<new_rel_id> without touching cur_rel_dir
  new_rel_dir=$(agsbx_path_app_release_dir "$new_rel_id") || {
    rm -rf -- "$stage_dir"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 3
  }
  if [ -d "$new_rel_dir" ] && [ ! -L "$new_rel_dir" ] && _agsbx_up_verify_release_dir "$new_rel_dir" 2>/dev/null; then
    newly_installed='no'
  else
    stage_rel_dir=$(mktemp -d "${AGSBX_DIR_APP_RELEASES}/.stage-${new_rel_id}.XXXXXX") || {
      rm -rf -- "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    }
    if ! chmod 0755 -- "$stage_rel_dir" \
      || ! cp -pR -- "${unpack_dir}/." "${stage_rel_dir}/" \
      || ! chmod 0755 -- "${stage_rel_dir}/launcher.sh" "${stage_rel_dir}/main.sh" \
      || ! _agsbx_up_verify_release_dir "$stage_rel_dir"; then
      rm -rf -- "$stage_rel_dir" "$stage_dir"
      agsbx_log_err "failed staging candidate release into ${AGSBX_DIR_APP_RELEASES}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    fi
    if [ -e "$new_rel_dir" ] || [ -L "$new_rel_dir" ]; then
      if [ -L "$new_rel_dir" ]; then
        rm -rf -- "$stage_rel_dir" "$stage_dir"
        agsbx_log_err "refusing unsafe symlink at ${new_rel_dir}"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return 3
      fi
      _agsbx_up_remove_release_dir "$new_rel_dir" || {
        rm -rf -- "$stage_rel_dir" "$stage_dir"
        [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
        return 1
      }
    fi
    if ! mv -- "$stage_rel_dir" "$new_rel_dir"; then
      rm -rf -- "$stage_rel_dir" "$stage_dir"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return 1
    fi
    newly_installed='yes'
  fi

  rm -rf -- "$stage_dir"
  stage_dir=''

  # Step 5: Write pending-switch.kv -> Atomically switch app/current.kv -> Isolated lock-free __selfcheck (§7.2)
  if ! _agsbx_up_write_pending_kv "$cur_rel_id" "$new_rel_id"; then
    agsbx_log_err "failed writing ${AGSBX_FILE_APP_PENDING}; aborting before switch"
    [ "$newly_installed" = 'yes' ] && { _agsbx_up_remove_release_dir "$new_rel_dir" || true; }
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  if ! _agsbx_up_write_current_kv "$new_rel_id" "$prov_ver" "$cur_rel_id"; then
    agsbx_log_err "failed switching ${AGSBX_FILE_APP_CURRENT}; removing pending-switch marker"
    agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || true
    [ "$newly_installed" = 'yes' ] && { _agsbx_up_remove_release_dir "$new_rel_dir" || true; }
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return 1
  fi

  # Run isolated child process `main.sh __selfcheck` with FD 8 & 9 closed (zero deadlock!)
  agsbx_ui_step_note "正在切換至新版本 ${new_rel_id} 並執行隔離啟動自檢..."
  new_ver=$(_agsbx_up_run_isolated_selfcheck "$new_rel_dir") || sc_rc=$?
  if [ "$sc_rc" -ne 0 ]; then
    agsbx_log_warn "candidate release ${new_rel_id} failed isolated __selfcheck; rolling back app/current.kv to ${cur_rel_id}"
    if ! _agsbx_up_verify_release_dir "$cur_rel_dir" \
      || ! _agsbx_up_write_current_kv "$cur_rel_id" "$cur_ver" "$cur_prev_id"; then
      agsbx_log_err "CRITICAL: failed rolling back app/current.kv to ${cur_rel_id}; preserving ${AGSBX_FILE_APP_PENDING}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
    fi
    agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || {
      agsbx_log_err "rolled back app/current.kv to ${cur_rel_id}, but failed removing ${AGSBX_FILE_APP_PENDING}"
      [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_TX_ROLLBACK_PARTIAL:-5}"
    }
    if [ "$newly_installed" = 'yes' ] && [ "$new_rel_id" != "$cur_prev_id" ]; then
      _agsbx_up_remove_release_dir "$new_rel_dir" || true
    fi
    agsbx_log_ok "rolled back Airgosbx management program to ${cur_rel_id}; proxy deployment untouched"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_TX_ROLLED_BACK:-4}"
  fi

  # Finalize verified switch: ensure exact selfchecked version, sync dev2 launcher, clear pending-switch, prune >2
  if [ "$new_ver" != "$prov_ver" ]; then
    _agsbx_up_write_current_kv "$new_rel_id" "$new_ver" "$cur_rel_id" || {
      agsbx_log_warn "unable to refresh display version in app/current.kv; keeping switched release ${new_rel_id}"
    }
  fi

  _agsbx_up_sync_launcher "${new_rel_dir}/launcher.sh" || {
    agsbx_log_warn "switched to ${new_rel_id}, but syncing launcher ${AGSBX_LAUNCHER_PATH} reported an error"
  }

  agsbx_fs_safe_remove_file "${AGSBX_FILE_APP_PENDING}" || {
    agsbx_log_err "switched to ${new_rel_id}, but failed removing ${AGSBX_FILE_APP_PENDING}"
    [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_RUNTIME_ERR:-1}"
  }

  _agsbx_up_prune_old_releases "$new_rel_id" "$cur_rel_id"

  agsbx_log_ok_dual \
    "AirGoSBX 管理程式更新完成：${cur_rel_id} -> ${new_rel_id} (${new_ver})" \
    "Airgosbx management program updated: ${cur_rel_id} -> ${new_rel_id} (${new_ver})"
  agsbx_log_info_dual \
    "已保留上一版本 ${cur_rel_id} 供異常回滾；現有代理部署與憑據未受影響" \
    "previous release ${cur_rel_id} retained for rollback; proxy deployment & secrets untouched"
  agsbx_summary_print_redacted 'update' || true

  [ "$we_acquired_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

# --- 4. Core Binary Upgrade / Downgrade Engine (`upx`, `downx`, `ups`, `downs`; P3/S3.2) ---

# Transactional core binary upgrade/downgrade with R3-12 direction precheck, offline config
# validation against candidate binary BEFORE cutover, health verification, automatic rollback (exit 4),
# and strictly redacted operational output (#24).
agsbx_engine_upgrade_core() {
  local cmd="${1:-}"
  local req_ver="${2:-}"
  local core='' bin_name='' cfg_name='' op_dir='' ver_key=''
  local we_lock='no' lock_rc=0 tx_rc=0 rc=0 sc_rc=0 dir_rc=0
  local live_bin live_cfg installed_ver='' cand_ver='' cand_bin=''
  local sc_dir='' protos='' cores='' core_validate='' core_health=''
  local prev_active='not-found' snap_ok=1 cut_ok=1
  local retries max_retries retry_interval health_ok='no' health_rc=0
  local re_pos='^[1-9][0-9]*$'

  case "$cmd" in
    upx)
      core='xray'; bin_name='xray'; cfg_name='xray.json'; ver_key='xray_version'
      op_dir='upgrade'; [ -n "$req_ver" ] || req_ver='latest'
      ;;
    downx)
      core='xray'; bin_name='xray'; cfg_name='xray.json'; ver_key='xray_version'
      op_dir='downgrade'
      if [ -z "$req_ver" ] || [ "$req_ver" = 'latest' ]; then
        agsbx_log_err "downx requires an explicit SemVer target version"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      ;;
    ups)
      core='singbox'; bin_name='sing-box'; cfg_name='sing-box.json'; ver_key='singbox_version'
      op_dir='upgrade'; [ -n "$req_ver" ] || req_ver='latest'
      ;;
    downs)
      core='singbox'; bin_name='sing-box'; cfg_name='sing-box.json'; ver_key='singbox_version'
      op_dir='downgrade'
      if [ -z "$req_ver" ] || [ "$req_ver" = 'latest' ]; then
        agsbx_log_err "downs requires an explicit SemVer target version"
        return "${AGSBX_EXIT_INPUT_ERR:-2}"
      fi
      ;;
    upm)
      agsbx_engine_upgrade_mita "$req_ver"
      return $?
      ;;
    *)
      agsbx_log_err "unknown core upgrade command: ${cmd}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if [ "$req_ver" != 'latest' ] && ! agsbx_semver_valid "$req_ver"; then
    agsbx_log_err "invalid SemVer version '${req_ver}' for ${cmd}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  # D-3 platform & tool checks before acquiring lock
  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' || return $?

  core_validate=$(agsbx_core_get_hook "$core" 'validate') || {
    agsbx_log_err "missing validate hook for core '${core}'"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }
  core_health=$(agsbx_core_get_hook "$core" 'health') || {
    agsbx_log_err "missing health hook for core '${core}'"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  }

  # Exclusive operation lock (returns 7 immediately on contention)
  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    [ "$lock_rc" -eq 0 ] || return "$lock_rc"
    we_lock='yes'
  fi

  # Pre-cutover gate 1: Zero unresolved deployment transactions
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "unfinished transaction(s) under ${AGSBX_DIR_TX}; run 'agsbx tx recover' before ${cmd}"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-cutover gate 2: Committed deployment & installed target core binary + config must exist
  if ! agsbx_install_json_read UPCORE_INST >/dev/null 2>&1 \
    || ! agsbx_kv_load "${AGSBX_FILE_STATE_DEPLOY}" UPCORE_DEP 'deployment' 1 \
    || ! agsbx_kv_load "${AGSBX_FILE_STATE_PORTS}" UPCORE_PORTS 'ports' 1; then
    agsbx_log_err "no committed proxy deployment found; cannot run ${cmd}"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  protos=$(agsbx_kv_get UPCORE_DEP 'protocols' 2>/dev/null) || protos=''
  cores=$(agsbx_kv_get UPCORE_DEP 'cores' 2>/dev/null) || cores=''
  case " ${cores} " in
    *" ${core} "*) ;;
    *)
      agsbx_log_err "core '${core}' is not active in current deployment (cores=[${cores}])"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac

  live_bin="${AGSBX_DIR_BIN:?}/${bin_name}"
  live_cfg="${AGSBX_DIR_CONFIG:?}/${cfg_name}"
  if [ ! -x "$live_bin" ] || [ -L "$live_bin" ] || [ -d "$live_bin" ]; then
    agsbx_log_err "managed binary missing or unsafe: ${live_bin}"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ ! -f "$live_cfg" ] || [ -L "$live_cfg" ]; then
    agsbx_log_err "managed config missing or unsafe: ${live_cfg}"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ "$core" = 'xray' ]; then
    installed_ver=$(agsbx_core_xray_binary_version "$live_bin" 2>/dev/null) || installed_ver=''
  else
    installed_ver=$(agsbx_core_singbox_binary_version "$live_bin" 2>/dev/null) || installed_ver=''
  fi
  if [ -z "$installed_ver" ] || ! agsbx_semver_valid "$installed_ver"; then
    agsbx_log_err "unable to determine installed ${core} SemVer from ${live_bin}"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # R3-12 pre-network direction guard when explicit version is requested
  if [ "$req_ver" != 'latest' ]; then
    dir_rc=0
    agsbx_sc_check_direction "$op_dir" "$installed_ver" "$req_ver" || dir_rc=$?
    if [ "$dir_rc" -eq 3 ]; then
      if [ "$op_dir" = 'upgrade' ]; then
        agsbx_log_ok_dual \
          "${core} 已為目標版本 v${installed_ver}（未做變更）" \
          "${core} is already at target version ${installed_ver} (no changes made)"
        agsbx_summary_print_redacted "$cmd" || true
        [ "$we_lock" = 'yes' ] && agsbx_lock_release
        return 0
      fi
      agsbx_log_err "${cmd} cannot downgrade to the currently installed version (${installed_ver}) (R3-12)"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    elif [ "$dir_rc" -ne 0 ]; then
      agsbx_log_err "invalid ${op_dir} direction for ${core}: installed=${installed_ver}, target=${req_ver} (R3-12)"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  # Stage verified upstream candidate in isolated 0700 directory (R3-12 latest direction checked BEFORE download!)
  agsbx_ui_step "正在準備 ${core} ${op_dir} (目前 v${installed_ver} -> 目標 ${req_ver})..."
  sc_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-upcore.XXXXXX") || {
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return 1
  }
  chmod 0700 -- "$sc_dir" || { rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }

  sc_rc=0
  agsbx_sc_stage_candidate "$core" "$req_ver" "$sc_dir" "$op_dir" "$installed_ver" || sc_rc=$?
  if [ "$sc_rc" -ne 0 ]; then
    rm -rf -- "$sc_dir"
    if [ "$op_dir" = 'upgrade' ] && [ "${AGSBX_SC_ALREADY_CURRENT:-no}" = 'yes' ]; then
      agsbx_log_ok_dual \
        "${core} 已是最新版本 v${installed_ver}，無須升級" \
        "${core} is already at the latest version (${installed_ver}); no changes made"
      agsbx_summary_print_redacted "$cmd" || true
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return 0
    fi
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$sc_rc"
  fi

  cand_bin=$(agsbx_kv_get SC_CAND 'candidate_path' 2>/dev/null) || cand_bin=''
  if [ ! -x "$cand_bin" ] || [ -L "$cand_bin" ]; then
    agsbx_log_err "staged candidate binary missing or non-executable: ${cand_bin:-<empty>}"
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Verify actual binary-reported version satisfies R3-12 direction (guards against mislabeled archives)
  if [ "$core" = 'xray' ]; then
    cand_ver=$(agsbx_core_xray_binary_version "$cand_bin" 2>/dev/null) || cand_ver=''
  else
    cand_ver=$(agsbx_core_singbox_binary_version "$cand_bin" 2>/dev/null) || cand_ver=''
  fi
  if [ -z "$cand_ver" ] || ! agsbx_semver_valid "$cand_ver"; then
    agsbx_log_err "staged ${core} candidate binary failed version execution check"
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  dir_rc=0
  agsbx_sc_check_direction "$op_dir" "$installed_ver" "$cand_ver" || dir_rc=$?
  if [ "$dir_rc" -ne 0 ]; then
    agsbx_log_err "candidate ${core} binary reported version ${cand_ver} violates ${op_dir} direction from ${installed_ver} (R3-12)"
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  # Hydrate SPEC + PLAN from persisted state and validate live config with NEW candidate binary BEFORE stopping service!
  agsbx_ui_step_ok "已下載並通過校驗：${core} v${cand_ver}"
  agsbx_ui_step_note "正在以候選核心 ${core} v${cand_ver} 離線校驗既有設定檔相容性..."
  _agsbx_cert_hydrate_spec_and_plan UPCORE_DEP UPCORE_PORTS || {
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  rc=0
  if [ "$core" = 'xray' ]; then
    "$core_validate" "$live_cfg" "$cand_bin" || rc=$?
  else
    "$core_validate" "$live_cfg" "$cand_bin" "${AGSBX_DIR_SECRETS}" || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    agsbx_log_err "candidate ${core} ${cand_ver} rejected existing config ${live_cfg} (rc=${rc}); live service untouched"
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi
  agsbx_ui_step_ok '既有設定檔相容性校驗通過，開始原子切換'

  # Execute Stage 0-6 transactional binary + version + service switch
  agsbx_tx_begin "$cmd" || {
    rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_tx_advance_stage 'STAGE_1_PREFLIGHT' && agsbx_tx_advance_stage 'STAGE_2_PREPARE' || {
    rc=$?
    agsbx_tx_abort 'upcore_stage2_failed' "$rc" || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  # Stage updated meta/version.kv preserving existing keys
  agsbx_kv_clear UPCORE_VER || true
  if [ -f "${AGSBX_FILE_VERSION_KV}" ] && [ ! -L "${AGSBX_FILE_VERSION_KV}" ]; then
    agsbx_kv_load "${AGSBX_FILE_VERSION_KV}" UPCORE_VER 'versions' 1 2>/dev/null || true
  fi
  agsbx_kv_set UPCORE_VER 'agsbx_version' "${AGSBX_VERSION:-v2.0.0 (261221)}" || true
  agsbx_kv_set UPCORE_VER 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || true
  agsbx_kv_set UPCORE_VER "$ver_key" "$cand_ver" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/version.kv" UPCORE_VER 'versions' 1 0600 || {
    agsbx_tx_abort 'upcore_stage_ver_failed' 1 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-1}"
  }

  # Stage 3: Snapshot live binary, version.kv, and service state
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || {
    rc=$?
    agsbx_tx_abort 'upcore_stage3_failed' "$rc" || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_tx_snapshot_file "${core}_bin" "$live_bin" || snap_ok=0
  agsbx_tx_snapshot_file 'meta_ver' "${AGSBX_FILE_VERSION_KV}" || snap_ok=0
  agsbx_tx_snapshot_service "svc_${core}" "$core" || snap_ok=0
  if [ "$snap_ok" -ne 1 ]; then
    agsbx_tx_abort 'upcore_snapshot_incomplete' 1 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-1}"
  fi

  if agsbx_kv_load "${AGSBX_TX_SNAPSHOT_DIR}/svc/svc_${core}.kv" UPCORE_SNAP_SVC 'svc_snapshot' 1 2>/dev/null; then
    prev_active=$(agsbx_kv_get UPCORE_SNAP_SVC 'active_state' 2>/dev/null) || prev_active='not-found'
  fi

  # Stage 4: Atomic binary + version cutover & conditional service restart
  agsbx_ui_step_note "正在切換 ${core} 核心檔案並平滑重啟服務..."
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || {
    rc=$?
    agsbx_tx_abort 'upcore_stage4_failed' "$rc" || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_tx_apply_file "${core}_bin" "$cand_bin" "$live_bin" 0700 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || agsbx_tx_apply_file 'meta_ver' "${AGSBX_TX_STAGING_DIR}/version.kv" "${AGSBX_FILE_VERSION_KV}" 0600 || cut_ok=0
  if [ "$cut_ok" -eq 1 ] && [ "$prev_active" = 'active' ]; then
    agsbx_tx_apply_service_action "svc_${core}" "$core" 'restart' || cut_ok=0
  fi
  if [ "$cut_ok" -ne 1 ]; then
    rc=4
    agsbx_tx_abort 'upcore_cutover_failed' 4 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  # Stage 5: Post-cutover health verification (only if service was active prior to upgrade)
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || {
    rc=$?
    agsbx_tx_abort 'upcore_stage5_failed' "$rc" || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  if [ "$prev_active" = 'active' ]; then
    max_retries="${AGSBX_HEALTH_RETRY_MAX:-5}"
    retry_interval="${AGSBX_HEALTH_RETRY_INTERVAL:-1}"
    [[ "$max_retries" =~ $re_pos ]] || max_retries=5
    [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
    local _uc_wait_max=0
    _uc_wait_max=$(( max_retries * retry_interval ))
    agsbx_ui_wait_start "正在驗證新版 ${core} v${cand_ver} 進程與監聽埠（通過後立即退出）" "$_uc_wait_max"
    retries=0
    while [ "$retries" -lt "$max_retries" ]; do
      retries=$(( retries + 1 ))
      health_rc=0
      "$core_health" PLAN "$protos" || health_rc=$?
      if [ "$health_rc" -eq 0 ]; then
        health_ok='yes'
        break
      fi
      if [ "$retries" -lt "$max_retries" ]; then
        agsbx_ui_wait_tick "$_uc_wait_max"
        sleep "$retry_interval" 2>/dev/null || true
      fi
    done
    if [ "$health_ok" = 'yes' ]; then
      agsbx_ui_wait_end ok "${core} v${cand_ver} 啟動與健康檢查通過"
    else
      agsbx_ui_wait_end fail "${core} v${cand_ver} 健康檢查未通過，準備回滾至 v${installed_ver}"
      agsbx_log_err "${core} health check failed after ${cmd} (${installed_ver} -> ${cand_ver}); rolling back"
      rc=4
      agsbx_tx_abort 'upcore_health_failed' 4 || rc=$?
      rm -rf -- "$sc_dir"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    fi
  fi

  # Stage 6: Sole Commit Point & redacted summary (#24 — NEVER print plaintext links)
  agsbx_tx_commit || {
    rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  rm -rf -- "$sc_dir"

  agsbx_tx_finalize || {
    rc=$?
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_log_ok_dual \
    "${core} 版本變更完成（${cmd}）：v${installed_ver} -> v${cand_ver}" \
    "${cmd} succeeded: ${core} ${installed_ver} -> ${cand_ver}"
  agsbx_summary_print_redacted "$cmd" || true
  [ "$we_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

# --- 4.5 Transactional Mita System Package Upgrade (`agsbx upm [ver]`; P4/S4.3, Boundary #12, R3-11/R3-12) ---

agsbx_engine_upgrade_mita() {
  local req_ver="${1:-latest}"
  local we_lock='no' lock_rc=0 tx_rc=0 rc=0 dir_rc=0 sc_rc=0 rpc_rc=0
  local fmt='' arch='' installed_ver='' rpc_st='' rb_pkg='' cand_pkg='' cand_ver=''
  local sc_dir='' rb_stage_dir='' live_cfg="${AGSBX_DIR_CONFIG:-}/mita.json"
  local snap_ok=1 cut_ok=1 health_ok='no' health_rc=0 retries=0 max_retries retry_interval
  local re_pos='^[1-9][0-9]*$'

  [ -n "$req_ver" ] || req_ver='latest'
  if [ "$req_ver" != 'latest' ] && ! agsbx_semver_valid "$req_ver"; then
    agsbx_log_err "invalid SemVer version '${req_ver}' for upm"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' || return $?
  agsbx_core_mita_require_platform || return $?

  fmt=$(agsbx_core_mita_detect_pkg_fmt) || return $?
  arch=$(agsbx_sys_detect_arch) || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    [ "$lock_rc" -eq 0 ] || return "$lock_rc"
    we_lock='yes'
  fi

  # Pre-cutover gate 1: Zero unresolved deployment transactions
  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "unfinished transaction(s) under ${AGSBX_DIR_TX}; run 'agsbx tx recover' before upm"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pre-cutover gate 2: Committed deployment & Airgosbx-managed Mita installation
  if ! agsbx_install_json_read UPM_INST >/dev/null 2>&1 \
    || ! agsbx_core_mita_is_managed; then
    agsbx_log_err "no Airgosbx-managed Mita deployment found; cannot run upm"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  installed_ver=$(agsbx_core_mita_installed_version "$fmt" 2>/dev/null) || installed_ver=''
  if [ -z "$installed_ver" ] || ! agsbx_semver_valid "$installed_ver"; then
    agsbx_log_err "unable to determine installed Mita SemVer"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # R3-11: Query RPC status BEFORE touching live package; UNKNOWN MUST abort (never treated as IDLE!)
  rpc_st=$(agsbx_core_mita_rpc_status) || rpc_rc=$?
  if [ "$rpc_rc" -eq 2 ]; then
    agsbx_log_err "Mita RPC status is UNKNOWN; refusing upm before cutover (R3-11)"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # R3-12 pre-network direction guard when explicit version is supplied
  if [ "$req_ver" != 'latest' ]; then
    dir_rc=0
    agsbx_sc_check_direction 'upgrade' "$installed_ver" "$req_ver" || dir_rc=$?
    if [ "$dir_rc" -eq 3 ]; then
      agsbx_log_ok_dual \
        "Mita 已為目標版本 v${installed_ver}（未做變更）" \
        "Mita is already at target version ${installed_ver} (no changes made)"
      agsbx_summary_print_redacted 'upm' || true
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return 0
    elif [ "$dir_rc" -ne 0 ]; then
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  # Boundary #12: Ensure verified rollback package for currently installed version exists BEFORE cutover
  rb_pkg=$(agsbx_core_mita_find_verified_cached_pkg "$installed_ver" "$fmt" 2>/dev/null) || rb_pkg=''
  if [ -z "$rb_pkg" ]; then
    agsbx_ui_step_note "正在下載並快取目前版本 Mita v${installed_ver} (${fmt}) 作為安全回滾套件..."
    agsbx_sys_require_tools '@download' || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "${AGSBX_EXIT_PLATFORM_ERR:-6}"; }
    rb_stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-upm-rb.XXXXXX") || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }
    chmod 0700 -- "$rb_stage_dir" || { rm -rf -- "$rb_stage_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }
    sc_rc=0
    agsbx_sc_stage_candidate 'mita' "$installed_ver" "$rb_stage_dir" 'install' '' "$arch" "$fmt" || sc_rc=$?
    local rb_staged_path=''
    if [ "$sc_rc" -eq 0 ] && agsbx_kv_load "${rb_stage_dir}/candidate.kv" UPM_RB_CAND 'sc_candidate' 1 2>/dev/null; then
      _agsbx_kv_get_into UPM_RB_CAND 'candidate_path' rb_staged_path || rb_staged_path=''
    fi
    if [ "$sc_rc" -ne 0 ] || [ -z "$rb_staged_path" ] || [ ! -f "$rb_staged_path" ] || [ -L "$rb_staged_path" ]; then
      rm -rf -- "$rb_stage_dir"
      agsbx_log_err "cannot obtain verified rollback package for installed Mita ${installed_ver}; refusing upm (Boundary #12)"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    rb_pkg=$(agsbx_core_mita_cache_pkg "$rb_staged_path" "$installed_ver" "$fmt") || {
      rm -rf -- "$rb_stage_dir"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return 1
    }
    rm -rf -- "$rb_stage_dir"
    agsbx_ui_step_ok "回滾套件 Mita v${installed_ver} 已驗證並快取"
  fi

  # Stage candidate Mita package via L2 supply_chain (enforces R3-12 + 2-digest cross-check)
  agsbx_ui_step "正在準備 Mita 升級 (目前 v${installed_ver} -> 目標 ${req_ver})..."
  agsbx_sys_require_tools '@download' || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "${AGSBX_EXIT_PLATFORM_ERR:-6}"; }
  sc_dir=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-upm-cand.XXXXXX") || { [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }
  chmod 0700 -- "$sc_dir" || { rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return 1; }

  sc_rc=0
  agsbx_sc_stage_candidate 'mita' "$req_ver" "$sc_dir" 'upgrade' "$installed_ver" "$arch" "$fmt" || sc_rc=$?
  if [ "$sc_rc" -eq 2 ] && [ "${AGSBX_SC_ALREADY_CURRENT:-no}" = 'yes' ]; then
    rm -rf -- "$sc_dir"
    agsbx_log_ok_dual \
      "Mita 已是最新版本 v${installed_ver}，無須升級" \
      "Mita is already at latest version ${installed_ver} (no changes made)"
    agsbx_summary_print_redacted 'upm' || true
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return 0
  elif [ "$sc_rc" -ne 0 ]; then
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$sc_rc"
  fi

  agsbx_kv_load "${sc_dir}/candidate.kv" UPM_SC_CAND 'sc_candidate' 1 || {
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }
  _agsbx_kv_get_into UPM_SC_CAND 'version' cand_ver || cand_ver=''
  _agsbx_kv_get_into UPM_SC_CAND 'candidate_path' cand_pkg || cand_pkg=''
  if [ -z "$cand_pkg" ] || [ ! -f "$cand_pkg" ] || [ -L "$cand_pkg" ] || ! agsbx_semver_valid "$cand_ver"; then
    rm -rf -- "$sc_dir"
    agsbx_log_err "staged Mita candidate package or version invalid"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  if [ -f "$live_cfg" ] && [ ! -L "$live_cfg" ]; then
    agsbx_core_mita_validate "$live_cfg" "$cand_ver" || {
      rc=$?
      rm -rf -- "$sc_dir"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    }
  fi

  # Begin Stage 0-6 transaction (`upm`)
  agsbx_tx_begin 'upm' || {
    rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_tx_advance_stage 'STAGE_1_PREFLIGHT' || { rc=$?; agsbx_tx_abort 'upm_s1' "$rc" || rc=$?; rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  agsbx_tx_advance_stage 'STAGE_2_PREPARE' || { rc=$?; agsbx_tx_abort 'upm_s2' "$rc" || rc=$?; rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }

  # Prepare updated meta/version.kv & state/mita.kv in staging
  if [ -f "${AGSBX_FILE_VERSION_KV}" ] && [ ! -L "${AGSBX_FILE_VERSION_KV}" ]; then
    agsbx_kv_load "${AGSBX_FILE_VERSION_KV}" UPM_VER 'versions' 1 2>/dev/null || agsbx_kv_clear UPM_VER
  else
    agsbx_kv_clear UPM_VER
  fi
  agsbx_kv_set UPM_VER 'agsbx_version' "${AGSBX_VERSION:-v2.0.0 (261221)}" || true
  agsbx_kv_set UPM_VER 'contract_version' "${AGSBX_CONTRACT_VERSION:-2.0.0}" || true
  agsbx_kv_set UPM_VER 'mita_version' "$cand_ver" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/version.kv" UPM_VER 'versions' 1 0600 || {
    agsbx_tx_abort 'upm_stage_ver' 1 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-1}"
  }

  agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" UPM_MST 'mita_state' 1 || {
    agsbx_tx_abort 'upm_load_mita_state' 3 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-3}"
  }
  agsbx_kv_set UPM_MST 'installed_ver' "$cand_ver" || true
  agsbx_kv_set UPM_MST 'pkg_cache_file' "mita_${cand_ver}.${fmt}" || true
  agsbx_kv_write "${AGSBX_TX_STAGING_DIR}/mita.kv" UPM_MST 'mita_state' 1 0600 || {
    agsbx_tx_abort 'upm_stage_mita_state' 1 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-1}"
  }

  # Stage 3: Snapshot version.kv, state/mita.kv, and Mita package+config+RPC state
  agsbx_tx_advance_stage 'STAGE_3_SNAPSHOT' || { rc=$?; agsbx_tx_abort 'upm_s3' "$rc" || rc=$?; rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  agsbx_tx_snapshot_file 'meta_ver' "${AGSBX_FILE_VERSION_KV}" || snap_ok=0
  agsbx_tx_snapshot_file 'state_mita' "${AGSBX_FILE_STATE_MITA}" || snap_ok=0
  agsbx_tx_snapshot_custom 'mita_pkg' 'mita_pkg' "$rb_pkg" || snap_ok=0
  if [ "$snap_ok" -ne 1 ]; then
    agsbx_tx_abort 'upm_snap_incomplete' 1 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${rc:-1}"
  fi

  # Stage 4: Upgrade package and update metadata
  agsbx_tx_advance_stage 'STAGE_4_CUTOVER' || { rc=$?; agsbx_tx_abort 'upm_s4' "$rc" || rc=$?; rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  agsbx_tx_apply_custom 'mita_pkg' 'mita_pkg' 'upgrade_pkg' "$cand_pkg" "$fmt" "$live_cfg" || cut_ok=0
  [ "$cut_ok" -ne 1 ] || agsbx_tx_apply_file 'meta_ver' "${AGSBX_TX_STAGING_DIR}/version.kv" "${AGSBX_FILE_VERSION_KV}" 0600 || cut_ok=0
  [ "$cut_ok" -ne 1 ] || agsbx_tx_apply_file 'state_mita' "${AGSBX_TX_STAGING_DIR}/mita.kv" "${AGSBX_FILE_STATE_MITA}" 0600 || cut_ok=0
  if [ "$cut_ok" -ne 1 ]; then
    rc=4
    agsbx_tx_abort 'upm_cutover_failed' 4 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  # Stage 5: Verify target installed version AND live health (if previously RUNNING)
  agsbx_tx_advance_stage 'STAGE_5_VERIFY' || { rc=$?; agsbx_tx_abort 'upm_s5' "$rc" || rc=$?; rm -rf -- "$sc_dir"; [ "$we_lock" = 'yes' ] && agsbx_lock_release; return "$rc"; }
  local post_ver=''
  post_ver=$(agsbx_core_mita_installed_version "$fmt" 2>/dev/null) || post_ver=''
  if [ "$post_ver" != "$cand_ver" ]; then
    agsbx_log_err "upm verification failed: installed Mita version '${post_ver:-unknown}' != expected '${cand_ver}'; rolling back"
    rc=4
    agsbx_tx_abort 'upm_ver_mismatch' 4 || rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  if [ "$rpc_rc" -eq 0 ]; then
    max_retries="${AGSBX_HEALTH_RETRY_MAX:-5}"
    retry_interval="${AGSBX_HEALTH_RETRY_INTERVAL:-1}"
    [[ "$max_retries" =~ $re_pos ]] || max_retries=5
    [[ "$retry_interval" =~ $re_pos ]] || retry_interval=1
    local _um_wait_max=0
    _um_wait_max=$(( max_retries * retry_interval ))
    agsbx_ui_wait_start "正在驗證新版 Mita v${cand_ver} 監聽埠與 RPC 狀態（通過後立即退出）" "$_um_wait_max"
    retries=0
    while [ "$retries" -lt "$max_retries" ]; do
      retries=$(( retries + 1 ))
      health_rc=0
      agsbx_core_mita_health "$live_cfg" || health_rc=$?
      if [ "$health_rc" -eq 0 ]; then
        health_ok='yes'
        break
      fi
      if [ "$retries" -lt "$max_retries" ]; then
        agsbx_ui_wait_tick "$_um_wait_max"
        sleep "$retry_interval" 2>/dev/null || true
      fi
    done
    if [ "$health_ok" = 'yes' ]; then
      agsbx_ui_wait_end ok "Mita v${cand_ver} 啟動與健康檢查通過"
    else
      agsbx_ui_wait_end fail "Mita v${cand_ver} 健康檢查未通過，準備自動回滾至 v${installed_ver}"
      agsbx_log_err "Mita health check failed after upm (${installed_ver} -> ${cand_ver}); rolling back to ${installed_ver}"
      rc=4
      agsbx_tx_abort 'upm_health_failed' 4 || rc=$?
      rm -rf -- "$sc_dir"
      [ "$we_lock" = 'yes' ] && agsbx_lock_release
      return "$rc"
    fi
  fi

  # Stage 6: Commit, cache new verified package for future rollbacks, and finalize!
  agsbx_tx_commit || {
    rc=$?
    rm -rf -- "$sc_dir"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }
  agsbx_core_mita_cache_pkg "$cand_pkg" "$cand_ver" "$fmt" >/dev/null || true
  rm -rf -- "$sc_dir"

  agsbx_tx_finalize || {
    rc=$?
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  }

  agsbx_log_ok_dual \
    "Mita 系統套件升級完成：v${installed_ver} -> v${cand_ver}" \
    "upm succeeded: Mita ${installed_ver} -> ${cand_ver}"
  agsbx_summary_print_redacted 'upm' || true
  [ "$we_lock" = 'yes' ] && agsbx_lock_release
  return 0
}

# --- 5. Decoupled Official acme.sh Client Updater (`agsbx upacme`; P3/S3.2) ---

agsbx_engine_upacme() {
  local we_lock='no' lock_rc=0 tx_rc=0 rc=0 ref ver sha_short

  if [ "$#" -gt 0 ]; then
    agsbx_log_err "usage: agsbx upacme (takes no arguments)"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi

  agsbx_sys_require_linux || return $?
  agsbx_sys_require_root || return $?
  agsbx_sys_require_tools '@core' '@download' || return $?

  if ! agsbx_lock_is_held exclusive; then
    agsbx_lock_acquire exclusive || lock_rc=$?
    [ "$lock_rc" -eq 0 ] || return "$lock_rc"
    we_lock='yes'
  fi

  agsbx_tx_scan_leftovers >/dev/null || tx_rc=$?
  if [ "$tx_rc" -ne 0 ]; then
    agsbx_log_err "unfinished transaction(s) under ${AGSBX_DIR_TX}; run 'agsbx tx recover' before upacme"
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_ui_step '正在檢查並更新受管 acme.sh 憑證客戶端...'
  agsbx_acme_install_or_update_client 'upgrade' 'no' '' "${AGSBX_DIR_CERT_ACME}" UPACME_OUT || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$we_lock" = 'yes' ] && agsbx_lock_release
    return "$rc"
  fi

  ref=$(agsbx_kv_get UPACME_OUT 'ref' 2>/dev/null) || ref='unknown'
  ver=$(agsbx_kv_get UPACME_OUT 'version' 2>/dev/null) || ver='unknown'
  sha_short=$(agsbx_kv_get UPACME_OUT 'acme_sha256' 2>/dev/null) || sha_short=''
  sha_short="${sha_short:0:12}"

  if [ "${AGSBX_ACME_ALREADY_CURRENT:-no}" = 'yes' ]; then
    agsbx_log_ok_dual \
      "本機受管 acme.sh 已是最新版本（${ref} | sha256=${sha_short}...）" \
      "pinned official acme.sh is already up to date (${ref}, sha256=${sha_short}...)"
  else
    agsbx_log_ok_dual \
      "受管 acme.sh 已更新至 ${ref}（版本 ${ver} | sha256=${sha_short}...）" \
      "updated pinned official acme.sh to ${ref} (version=${ver}, sha256=${sha_short}...)"
  fi
  agsbx_summary_print_redacted 'upacme' || true
  [ "$we_lock" = 'yes' ] && agsbx_lock_release
  return 0
}
