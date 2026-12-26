# Airgosbx dev2 — L2 Supply Chain Resolver, Verifier & Isolated Candidate Stager
# Reads contracts/sources.tsv, checks R3-12 upgrade/downgrade direction BEFORE downloading,
# parses GitHub Release API via src/lib/json.sh, enforces HTTPS host allowlist + single/dual
# SHA-256 verification, inspects archive safety, and stages candidates in an isolated directory.
# HARD BOUNDARY (§2.1 / §7.3): NEVER writes live bin/, app/, configs, or restarts services!

[ -n "${_AGSBX_MOD_SYS_SUPPLY_CHAIN_LOADED:-}" ] && return 0
_AGSBX_MOD_SYS_SUPPLY_CHAIN_LOADED=1

AGSBX_SC_ALREADY_CURRENT='no'

agsbx_sc_sources_file() {
  local file="${AGSBX_CONTRACTS_DIR:-}/sources.tsv"
  if [ -z "${AGSBX_CONTRACTS_DIR:-}" ] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -r "$file" ]; then
    agsbx_log_err "upstream sources contract missing or unsafe: ${file:-<unset>}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  printf '%s\n' "$file"
  return 0
}

# Load one component row from contracts/sources.tsv into KV namespace (default: SC_SRC)
# Returns: 0=found, 2=unknown component, 3=contract missing/corrupt
agsbx_sc_load_source() {
  local target="${1:-}"
  local ns="${2:-SC_SRC}"
  local file line found=0 header_seen=0
  local c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 extra

  [ -n "$target" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
  file=$(agsbx_sc_sources_file) || return $?

  agsbx_kv_clear "$ns" || return 1

  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    IFS=$'\t' read -r c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 extra <<EOF_TSV_ROW
$line
EOF_TSV_ROW
    if [ -z "$c11" ] || [ -n "$extra" ]; then
      agsbx_kv_clear "$ns"
      agsbx_log_err "corrupt row in sources.tsv (expected strictly 11 tab-separated columns)"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
    if [ "$header_seen" -eq 0 ]; then
      header_seen=1
      if [ "$c1" != 'component' ]; then
        agsbx_kv_clear "$ns"
        agsbx_log_err "unexpected header in sources.tsv: ${c1}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      continue
    fi
    if [ "$c1" = "$target" ]; then
      agsbx_kv_set "$ns" 'component' "$c1" || return 1
      agsbx_kv_set "$ns" 'provider_id' "$c2" || return 1
      agsbx_kv_set "$ns" 'repository' "$c3" || return 1
      agsbx_kv_set "$ns" 'allowed_hosts' "$c4" || return 1
      agsbx_kv_set "$ns" 'version_rule' "$c5" || return 1
      agsbx_kv_set "$ns" 'asset_selector' "$c6" || return 1
      agsbx_kv_set "$ns" 'checksum_source' "$c7" || return 1
      agsbx_kv_set "$ns" 'checksum_count' "$c8" || return 1
      agsbx_kv_set "$ns" 'trust_basis' "$c9" || return 1
      agsbx_kv_set "$ns" 'update_policy' "$c10" || return 1
      found=1
      break
    fi
  done < "$file"

  if [ "$found" -eq 1 ]; then
    return 0
  fi
  agsbx_log_err "unknown upstream component in sources.tsv: ${target}"
  return "${AGSBX_EXIT_INPUT_ERR:-2}"
}

# Validate resolved tag against contract version_rule
agsbx_sc_validate_version_rule() {
  local rule="${1:-}"
  local tag="${2:-}"
  local re_safe_tag='^[A-Za-z0-9][A-Za-z0-9._+-]*$'
  local maj rc=0

  [ -n "$tag" ] && [[ "$tag" =~ $re_safe_tag ]] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  case "$rule" in
    v_semver_or_latest|v_semver_preserve_prerelease)
      agsbx_semver_valid "$tag" || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      return 0
      ;;
    v2_major_semver)
      maj=$(agsbx_semver_major "$tag") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      if [ "$maj" = '2' ]; then
        return 0
      fi
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    latest_release_min_2025.4.0)
      agsbx_semver_ge "$tag" '2025.4.0' || rc=$?
      if [ "$rc" -eq 0 ]; then
        return 0
      fi
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
    latest_release|latest_non_draft_non_prerelease_tag)
      return 0
      ;;
    *)
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac
}

# Pure asset filename selector per contracts/sources.tsv
agsbx_sc_select_asset_name() {
  local comp="${1:-}"
  local tag="${2:-}"
  local arch="${3:-}"
  local pkg_fmt="${4:-}"
  local ver="${tag#v}"
  local rpm_arch

  case "$comp" in
    xray)
      case "$arch" in
        amd64) printf 'Xray-linux-64.zip\n'; return 0 ;;
        arm64) printf 'Xray-linux-arm64-v8a.zip\n'; return 0 ;;
        *)     return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
      esac
      ;;
    singbox)
      [ -n "$ver" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
      case "$arch" in
        amd64|arm64) printf 'sing-box-%s-linux-%s.tar.gz\n' "$ver" "$arch"; return 0 ;;
        *)           return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
      esac
      ;;
    caddy_dl)
      case "$arch" in
        amd64) printf 'caddy-forwardproxy-naive.tar.xz\n'; return 0 ;;
        arm64)
          agsbx_log_err "prebuilt caddy-forwardproxy-naive is amd64-only (arm64 requires naivebuild=build)"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
          ;;
        *) return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
      esac
      ;;
    mita)
      [ -n "$ver" ] || return "${AGSBX_EXIT_INPUT_ERR:-2}"
      case "$pkg_fmt" in
        deb)
          case "$arch" in
            amd64|arm64) printf 'mita_%s_%s.deb\n' "$ver" "$arch"; return 0 ;;
            *)           return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
          esac
          ;;
        rpm)
          case "$arch" in
            amd64) rpm_arch='x86_64' ;;
            arm64) rpm_arch='aarch64' ;;
            *)     return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
          esac
          printf 'mita-%s-1.%s.rpm\n' "$ver" "$rpm_arch"
          return 0
          ;;
        *)
          agsbx_log_err "Mita package delivery requires deb or rpm host (got: ${pkg_fmt:-none})"
          return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
          ;;
      esac
      ;;
    cloudflared)
      case "$arch" in
        amd64|arm64) printf 'cloudflared-linux-%s\n' "$arch"; return 0 ;;
        *)           return "${AGSBX_EXIT_PLATFORM_ERR:-6}" ;;
      esac
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Build GitHub Release API URL for component + requested version ('latest' or explicit tag)
agsbx_sc_build_release_api_url() {
  local comp="${1:-}"
  local repo="${2:-}"
  local req_ver="${3:-latest}"
  local norm tag
  local re_repo='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'

  [[ "$repo" =~ $re_repo ]] || return "${AGSBX_EXIT_INPUT_ERR:-2}"

  if [ -z "$req_ver" ] || [ "$req_ver" = 'latest' ]; then
    if [ "$comp" = 'airgosbx_dev2' ]; then
      printf 'https://api.github.com/repos/%s/releases?per_page=20\n' "$repo"
    else
      printf 'https://api.github.com/repos/%s/releases/latest\n' "$repo"
    fi
    return 0
  fi

  norm=$(agsbx_semver_normalize "$req_ver") || {
    agsbx_log_err "invalid requested version for ${comp}: ${req_ver}"
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  }

  if [ "$comp" = 'airgosbx_dev2' ]; then
    local maj
    maj=$(agsbx_semver_major "$norm") || return "${AGSBX_EXIT_INPUT_ERR:-2}"
    if [ "$maj" != '2' ]; then
      agsbx_log_err "dev2 update strictly requires a v2.x.y release (got: ${req_ver})"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
    tag="v${norm}"
  elif [ "$comp" = 'cloudflared' ]; then
    # cloudflared uses bare YYYY.M.P tags without leading 'v'
    tag="$norm"
  else
    tag="v${norm}"
  fi

  printf 'https://api.github.com/repos/%s/releases/tags/%s\n' "$repo" "$tag"
  return 0
}

# R3-12 upgrade/downgrade direction guard BEFORE downloading any archive.
# Returns: 0=valid direction (proceed), 1=wrong direction, 3=already same version, 2=invalid args
agsbx_sc_check_direction() {
  local op="${1:-install}"
  local installed_ver="${2:-}"
  local target_ver="${3:-}"
  local rc=0

  case "$op" in
    install|any)
      return 0
      ;;
    upgrade|downgrade)
      if [ -z "$installed_ver" ] || [ -z "$target_ver" ]; then
        return 2
      fi
      agsbx_semver_check_direction "$op" "$installed_ver" "$target_ver" || rc=$?
      return "$rc"
      ;;
    *)
      return 2
      ;;
  esac
}

# Parse a GitHub Release single-object JSON via src/lib/json.sh (zero regex JSON scraping).
# Populates KV namespace (default: SC_REL) with tag, version, draft, prerelease,
# asset_name, asset_url, api_digest, sidecar_name, sidecar_url.
agsbx_sc_parse_github_release() {
  local json_file="${1:-}"
  local comp="${2:-}"
  local arch="${3:-}"
  local pkg_fmt="${4:-}"
  local out_ns="${5:-SC_REL}"
  local flat tag_name='' draft_val='false' pre_val='false'
  local want_asset='' line ptr jtype jval idx match_idx='' sidecar_idx=''
  local asset_url='' api_digest='' sidecar_name='' sidecar_url=''
  local re_sha='^[0-9a-f]{64}$'
  local unesc low_d

  [ -f "$json_file" ] && [ ! -L "$json_file" ] && [ -r "$json_file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  agsbx_kv_clear "$out_ns" || return 1

  flat=$(agsbx_json_flatten "$json_file") || {
    agsbx_log_err "failed parsing GitHub Release API JSON via lib/json.sh"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  # Pass 1: Extract top-level release metadata
  while IFS= read -r line; do
    ptr="${line%%	*}"
    jval="${line#*	}"
    jtype="${jval%%	*}"
    jval="${jval#*	}"
    case "$ptr" in
      /tag_name)
        [ "$jtype" = 'string' ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        tag_name=$(agsbx_json_unescape_str "$jval") || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        ;;
      /draft)
        [ "$jtype" = 'boolean' ] && draft_val="$jval"
        ;;
      /prerelease)
        [ "$jtype" = 'boolean' ] && pre_val="$jval"
        ;;
    esac
  done <<EOF_SC_META
$flat
EOF_SC_META

  if [ -z "$tag_name" ]; then
    agsbx_log_err "GitHub Release JSON missing tag_name"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi
  if [ "$draft_val" = 'true' ]; then
    agsbx_log_err "refusing draft GitHub release: ${tag_name}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  want_asset=$(agsbx_sc_select_asset_name "$comp" "$tag_name" "$arch" "$pkg_fmt") || return $?

  # Pass 2: Locate exact asset index and matching sidecar asset index
  while IFS= read -r line; do
    ptr="${line%%	*}"
    jval="${line#*	}"
    jtype="${jval%%	*}"
    jval="${jval#*	}"
    case "$ptr" in
      /assets/*/name)
        [ "$jtype" = 'string' ] || continue
        idx="${ptr#/assets/}"
        idx="${idx%/name}"
        case "$idx" in
          */*) continue ;;
        esac
        unesc=$(agsbx_json_unescape_str "$jval") || continue
        if [ "$unesc" = "$want_asset" ]; then
          match_idx="$idx"
        elif [ "$unesc" = "${want_asset}.dgst" ] \
          || [ "$unesc" = "${want_asset}.sha256" ] \
          || [ "$unesc" = "${want_asset}.sha256.txt" ]; then
          sidecar_idx="$idx"
          sidecar_name="$unesc"
        elif [ -z "$sidecar_idx" ] && { [ "$unesc" = 'sha256sum.txt' ] || [ "$unesc" = 'SHA256SUMS' ] || [ "$unesc" = 'sha256.txt' ]; }; then
          sidecar_idx="$idx"
          sidecar_name="$unesc"
        fi
        ;;
    esac
  done <<EOF_SC_ASSETS
$flat
EOF_SC_ASSETS

  if [ -z "$match_idx" ]; then
    agsbx_log_err "release ${tag_name} does not contain expected asset: ${want_asset}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # Pass 3: Read URL and optional GitHub API digest for matched asset & sidecar
  while IFS= read -r line; do
    ptr="${line%%	*}"
    jval="${line#*	}"
    jtype="${jval%%	*}"
    jval="${jval#*	}"
    if [ "$ptr" = "/assets/${match_idx}/browser_download_url" ] && [ "$jtype" = 'string' ]; then
      asset_url=$(agsbx_json_unescape_str "$jval") || asset_url=''
    elif [ "$ptr" = "/assets/${match_idx}/digest" ] && [ "$jtype" = 'string' ]; then
      unesc=$(agsbx_json_unescape_str "$jval") || unesc=''
      case "$unesc" in
        sha256:*|SHA256:*)
          low_d=$(agsbx_to_lower "${unesc#*:}")
          if [[ "$low_d" =~ $re_sha ]]; then
            api_digest="$low_d"
          fi
          ;;
      esac
    elif [ -n "$sidecar_idx" ] && [ "$ptr" = "/assets/${sidecar_idx}/browser_download_url" ] && [ "$jtype" = 'string' ]; then
      sidecar_url=$(agsbx_json_unescape_str "$jval") || sidecar_url=''
    fi
  done <<EOF_SC_URLS
$flat
EOF_SC_URLS

  if [ -z "$asset_url" ]; then
    agsbx_log_err "release ${tag_name} asset ${want_asset} missing browser_download_url"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_kv_set "$out_ns" 'tag' "$tag_name" || return 1
  agsbx_kv_set "$out_ns" 'version' "${tag_name#v}" || return 1
  agsbx_kv_set "$out_ns" 'draft' "$draft_val" || return 1
  agsbx_kv_set "$out_ns" 'prerelease' "$pre_val" || return 1
  agsbx_kv_set "$out_ns" 'asset_name' "$want_asset" || return 1
  agsbx_kv_set "$out_ns" 'asset_url' "$asset_url" || return 1
  agsbx_kv_set "$out_ns" 'api_digest' "$api_digest" || return 1
  agsbx_kv_set "$out_ns" 'sidecar_name' "$sidecar_name" || return 1
  agsbx_kv_set "$out_ns" 'sidecar_url' "$sidecar_url" || return 1
  return 0
}

# Parse sidecar SHA-256 digest from .dgst or sha256 checksum file.
# Args: $1=sidecar_file, $2=dgst|sha256_file, $3=expected_asset_name(optional)
agsbx_sc_parse_sidecar_sha256() {
  local file="${1:-}"
  local fmt="${2:-sha256_file}"
  local asset_name="${3:-}"
  local out
  local re_sha='^[0-9a-f]{64}$'

  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  case "$fmt" in
    dgst)
      out=$(LC_ALL=C awk '
        {
          sub(/\r$/, "", $0)
          low = tolower($0)
          if (low ~ /^sha2-256[ \t]*=/ || low ~ /^sha256[ \t]*=/) {
            val = low
            sub(/^[^=]*=/, "", val)
            gsub(/[ \t]+/, "", val)
            if (length(val) == 64 && val ~ /^[0-9a-f]+$/) {
              print val
              exit 0
            }
          }
        }
      ' "$file")
      ;;
    sha256_file)
      out=$(AGSBX_SC_ASSET="$asset_name" LC_ALL=C awk '
        BEGIN {
          want = ENVIRON["AGSBX_SC_ASSET"]
          n_valid = 0
          matched = ""
          bare_only = ""
        }
        {
          sub(/\r$/, "", $0)
          if ($0 ~ /^[ \t]*$/ || $0 ~ /^[ \t]*#/) next
          h = tolower($1)
          if (length(h) != 64 || h !~ /^[0-9a-f]+$/) next
          n_valid++
          if (NF == 1) {
            if (bare_only == "") bare_only = h
            else bare_only = "AMBIGUOUS"
            next
          }
          fname = $2
          sub(/^\*/, "", fname)
          sub(/^.*\//, "", fname)
          if (want == "" || fname == want) {
            if (matched == "") matched = h
            else if (matched != h) matched = "AMBIGUOUS"
          }
        }
        END {
          if (matched != "" && matched != "AMBIGUOUS") {
            print matched
          } else if (n_valid == 1 && bare_only != "" && bare_only != "AMBIGUOUS") {
            print bare_only
          }
        }
      ' "$file")
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac

  if [[ "$out" =~ $re_sha ]]; then
    printf '%s\n' "$out"
    return 0
  fi
  agsbx_log_err "unable to parse valid SHA-256 from sidecar (${fmt}): ${file}"
  return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
}

# Verify downloaded file SHA-256 strictly according to contracts/sources.tsv checksum_source & checksum_count.
# Prints verified lowercase SHA-256 on stdout; fails closed with exit 3 on missing or mismatched hash.
agsbx_sc_verify_checksum() {
  local file="${1:-}"
  local checksum_source="${2:-}"
  local checksum_count="${3:-1}"
  local api_digest="${4:-}"
  local sidecar_sha="${5:-}"
  local actual
  local re_sha='^[0-9a-f]{64}$'

  actual=$(agsbx_fs_sha256_file "$file") || {
    agsbx_log_err "failed computing SHA-256 for candidate file: ${file}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  }

  if [ -n "$api_digest" ]; then
    api_digest=$(agsbx_to_lower "$api_digest")
    if ! [[ "$api_digest" =~ $re_sha ]]; then
      agsbx_log_err "malformed API SHA-256 digest"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi
  if [ -n "$sidecar_sha" ]; then
    sidecar_sha=$(agsbx_to_lower "$sidecar_sha")
    if ! [[ "$sidecar_sha" =~ $re_sha ]]; then
      agsbx_log_err "malformed sidecar SHA-256 digest"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
    fi
  fi

  case "$checksum_source" in
    github_release_api_asset_digest)
      if [ -z "$api_digest" ]; then
        agsbx_log_err "fail-closed: GitHub Release API asset.digest is missing"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ "$actual" != "$api_digest" ]; then
        agsbx_log_err "SHA-256 mismatch against API digest (expected=${api_digest}, actual=${actual})"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    sidecar_dgst_sha256+optional_api_digest|external_sha256_file+optional_api_digest)
      if [ -z "$sidecar_sha" ]; then
        agsbx_log_err "fail-closed: required sidecar SHA-256 checksum is missing"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ "$actual" != "$sidecar_sha" ]; then
        agsbx_log_err "SHA-256 mismatch against sidecar checksum (expected=${sidecar_sha}, actual=${actual})"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ -n "$api_digest" ] && [ "$actual" != "$api_digest" ]; then
        agsbx_log_err "SHA-256 cross-check mismatch against API digest (api=${api_digest}, sidecar=${sidecar_sha})"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    sidecar_sha256_txt+api_digest_crosscheck)
      if [ "$checksum_count" = '2' ] && { [ -z "$sidecar_sha" ] || [ -z "$api_digest" ]; }; then
        agsbx_log_err "fail-closed: dual checksum cross-check requires both sidecar and API SHA-256"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      if [ "$actual" != "$sidecar_sha" ] || [ "$actual" != "$api_digest" ]; then
        agsbx_log_err "dual SHA-256 cross-check failed (actual=${actual}, sidecar=${sidecar_sha}, api=${api_digest})"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    *)
      agsbx_log_err "unsupported checksum_source policy: ${checksum_source}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac

  printf '%s\n' "$actual"
  return 0
}

# Portable POSIX ELF header check (0x7f 'E' 'L' 'F' -> base64 'f0VMRg==', zero od/hexdump flag drift)
agsbx_sc_is_elf_file() {
  local file="${1:-}"
  local hdr_b64
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || return 1
  hdr_b64=$(dd if="$file" bs=4 count=1 2>/dev/null | agsbx_enc_b64_raw) || return 1
  if [ "$hdr_b64" = 'f0VMRg==' ]; then
    return 0
  fi
  return 1
}

# Pre-extraction safety inspection for tar.gz, tar.xz, and zip archives (GNU & BusyBox safe).
# Rejects symlinks/hardlinks/special nodes, traversal (..), absolute paths, duplicates, bad chars.
agsbx_sc_verify_archive_members() {
  local archive="${1:-}"
  local kind="${2:-}"
  local verb_out path_out tmp_tar='' rc=0

  [ -f "$archive" ] && [ ! -L "$archive" ] && [ -r "$archive" ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"

  case "$kind" in
    tar_gz|tar_xz)
      if [ "$kind" = 'tar_gz' ]; then
        verb_out=$(agsbx_http_run_clean_env tar -tzvf "$archive" 2>/dev/null) || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        path_out=$(agsbx_http_run_clean_env tar -tzf "$archive" 2>/dev/null) || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      else
        tmp_tar=$(mktemp "${archive}.decompressed.XXXXXX") || return 1
        chmod 0600 -- "$tmp_tar" || { rm -f -- "$tmp_tar"; return 1; }
        if ! agsbx_http_run_clean_env xz -dc -- "$archive" > "$tmp_tar" 2>/dev/null; then
          rm -f -- "$tmp_tar"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        fi
        verb_out=$(agsbx_http_run_clean_env tar -tvf "$tmp_tar" 2>/dev/null) || rc=$?
        if [ "$rc" -eq 0 ]; then
          path_out=$(agsbx_http_run_clean_env tar -tf "$tmp_tar" 2>/dev/null) || rc=$?
        fi
        rm -f -- "$tmp_tar"
        [ "$rc" -eq 0 ] || return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi

      printf '%s\n' "$verb_out" | LC_ALL=C awk '
        BEGIN { count = 0 }
        NF == 0 { next }
        {
          t = substr($1, 1, 1)
          if (t != "-" && t != "d") exit 1
          if (index($0, " -> ") > 0) exit 1
          count++
        }
        END { if (count == 0) exit 1 }
      ' || {
        agsbx_log_err "rejected archive with disallowed member type or link: ${archive}"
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
          if (p !~ /^[A-Za-z0-9_.\/+-]+$/) exit 1
          if (p == ".." || index("/" p "/", "/../") > 0 || index("/" p "/", "/./") > 0 || index(p, "//") > 0) exit 1
          if (p in seen) exit 1
          seen[p] = 1
          count++
        }
        END { if (count == 0) exit 1 }
      ' || {
        agsbx_log_err "rejected archive with unsafe or duplicate member path: ${archive}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      }
      return 0
      ;;
    zip)
      # If Info-ZIP (-Z -l) is available, reject zip symlinks pre-extraction as well
      local zip_info_out=''
      if zip_info_out=$(agsbx_http_run_clean_env unzip -Z -l -- "$archive" 2>/dev/null); then
        printf '%s\n' "$zip_info_out" | LC_ALL=C awk '
          /^[ldcbps-][rwxstST-][rwxstST-][rwxstST-]/ {
            t = substr($1, 1, 1)
            if (t != "-" && t != "d") exit 1
          }
        ' || {
          agsbx_log_err "rejected zip archive containing symlink or special node: ${archive}"
          return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
        }
      fi

      # Portable member-path audit compatible with both Info-ZIP and BusyBox unzip
      verb_out=$(agsbx_http_run_clean_env unzip -l -- "$archive" 2>/dev/null) || {
        agsbx_log_err "failed listing zip archive: ${archive}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      }
      printf '%s\n' "$verb_out" | LC_ALL=C awk '
        BEGIN { in_list = 0; count = 0 }
        /^[ \t]*----+/ {
          if (in_list == 0) { in_list = 1; next }
          else { in_list = 2; next }
        }
        in_list == 1 {
          if (NF < 4) next
          # Extract 4th-column onward preserving path; reject control/space anomalies
          line = $0
          sub(/^[ \t]*[0-9]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", line)
          p = line
          sub(/\/$/, "", p)
          if (p == "" || p == ".") next
          if (substr(p, 1, 1) == "/") exit 1
          if (p !~ /^[A-Za-z0-9_.\/+-]+$/) exit 1
          if (p == ".." || index("/" p "/", "/../") > 0 || index("/" p "/", "/./") > 0 || index(p, "//") > 0) exit 1
          if (p in seen) exit 1
          seen[p] = 1
          count++
        }
        END { if (in_list < 2 || count == 0) exit 1 }
      ' || {
        agsbx_log_err "rejected zip archive with unsafe, duplicate, or empty member list: ${archive}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      }
      return 0
      ;;
    *)
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
}

# Stage a verified upstream candidate into caller-owned isolated staging directory.
# NEVER modifies live bin/, app/, configs, or services.
# Args: $1=component, $2=requested_ver('latest'|semver), $3=stage_dir(abs,0700),
#       $4=op(install|upgrade|downgrade, default install), $5=installed_ver(opt),
#       $6=arch(opt), $7=pkg_format(opt)
# Populates KV namespace SC_CAND and writes <stage_dir>/candidate.kv.
agsbx_sc_stage_candidate() {
  local comp="${1:-}"
  local req_ver="${2:-latest}"
  local stage_dir="${3:-}"
  local op="${4:-install}"
  local installed_ver="${5:-}"
  local arch="${6:-}"
  local pkg_fmt="${7:-}"

  local repo allow_hosts ver_rule cs_src cs_cnt trust_basis
  local api_url api_json tag resolved_ver asset_name asset_url api_digest sidecar_url
  local asset_file sidecar_file sidecar_sha='' verified_sha unpack_dir cand_dir cand_path
  local dir_rc=0 sidecar_fmt='' expected_inner=''
  local tmp_tar=''
  local tool_specs=()

  AGSBX_SC_ALREADY_CURRENT='no'
  agsbx_kv_clear SC_CAND || return 1

  if [ -z "$comp" ] || [ -z "$stage_dir" ]; then
    return "${AGSBX_EXIT_INPUT_ERR:-2}"
  fi
  if ! agsbx_fs_is_safe_abs_path "$stage_dir" || [ ! -d "$stage_dir" ] || [ -L "$stage_dir" ]; then
    agsbx_log_err "invalid or unsafe staging directory: ${stage_dir}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  agsbx_sc_load_source "$comp" SC_SRC || return $?
  repo=$(agsbx_kv_get SC_SRC 'repository') || return 3
  allow_hosts=$(agsbx_kv_get SC_SRC 'allowed_hosts') || return 3
  ver_rule=$(agsbx_kv_get SC_SRC 'version_rule') || return 3
  cs_src=$(agsbx_kv_get SC_SRC 'checksum_source') || return 3
  cs_cnt=$(agsbx_kv_get SC_SRC 'checksum_count') || return 3
  trust_basis=$(agsbx_kv_get SC_SRC 'trust_basis') || return 3

  if [ -z "$arch" ]; then
    arch=$(agsbx_sys_detect_arch) || return $?
  else
    arch=$(agsbx_sys_normalize_arch "$arch") || return $?
  fi
  if [ "$comp" = 'caddy_dl' ] && [ "$arch" != 'amd64' ]; then
    agsbx_log_err "prebuilt caddy-forwardproxy-naive is amd64-only (arch=${arch}; use naivebuild=build)"
    return "${AGSBX_EXIT_PLATFORM_ERR:-6}"
  fi
  if [ "$comp" = 'mita' ] && [ -z "$pkg_fmt" ]; then
    pkg_fmt=$(agsbx_sys_pkg_format '' 2>/dev/null) || pkg_fmt='none'
  fi

  # D-3 tool check BEFORE any network traffic
  case "$comp" in
    xray)        tool_specs=( '@download' '@extract_zip' 'sha256sum' ); sidecar_fmt='dgst' ;;
    singbox)     tool_specs=( '@download' '@extract_tar' 'sha256sum' ) ;;
    caddy_dl)    tool_specs=( '@download' '@extract_xz' 'sha256sum' ) ;;
    mita)        tool_specs=( '@download' 'sha256sum' ); sidecar_fmt='sha256_file' ;;
    cloudflared) tool_specs=( '@download' 'sha256sum' ) ;;
    *)
      agsbx_log_err "agsbx_sc_stage_candidate does not handle component directly: ${comp}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
      ;;
  esac
  agsbx_sys_require_tools "${tool_specs[@]}" || return $?

  api_url=$(agsbx_sc_build_release_api_url "$comp" "$repo" "$req_ver") || return $?
  api_json="${stage_dir}/release-api.json"
  agsbx_ui_step_note "正在查詢 ${comp} 發行版本 (${req_ver})..."
  agsbx_http_fetch_json "$api_url" "$api_json" "$allow_hosts" 30 || return $?

  agsbx_sc_parse_github_release "$api_json" "$comp" "$arch" "$pkg_fmt" SC_REL || return $?
  tag=$(agsbx_kv_get SC_REL 'tag') || return 3
  resolved_ver=$(agsbx_kv_get SC_REL 'version') || return 3
  asset_name=$(agsbx_kv_get SC_REL 'asset_name') || return 3
  asset_url=$(agsbx_kv_get SC_REL 'asset_url') || return 3
  api_digest=$(agsbx_kv_get SC_REL 'api_digest' 2>/dev/null) || api_digest=''
  sidecar_url=$(agsbx_kv_get SC_REL 'sidecar_url' 2>/dev/null) || sidecar_url=''

  if ! agsbx_sc_validate_version_rule "$ver_rule" "$tag"; then
    agsbx_log_err "release tag '${tag}' violates version rule '${ver_rule}' for ${comp}"
    return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
  fi

  # R3-12: Verify upgrade/downgrade direction BEFORE downloading binary/archive
  if [ "$op" = 'upgrade' ] || [ "$op" = 'downgrade' ]; then
    dir_rc=0
    agsbx_sc_check_direction "$op" "$installed_ver" "$resolved_ver" || dir_rc=$?
    if [ "$dir_rc" -eq 3 ]; then
      AGSBX_SC_ALREADY_CURRENT='yes'
      agsbx_log_info "${comp} is already at target version ${tag}"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    elif [ "$dir_rc" -ne 0 ]; then
      agsbx_log_err "invalid ${op} direction for ${comp}: installed=${installed_ver}, target=${tag} (R3-12)"
      return "${AGSBX_EXIT_INPUT_ERR:-2}"
    fi
  fi

  # Download main asset under strict allowlist
  case "$asset_name" in
    ''|*/*|*..*)
      agsbx_log_err "unsafe resolved asset filename: ${asset_name:-<empty>}"
      return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      ;;
  esac
  asset_file="${stage_dir}/${asset_name}"
  agsbx_ui_step_note "正在下載 ${comp} ${tag} (${asset_name})..."
  agsbx_http_fetch_file "$asset_url" "$asset_file" "$allow_hosts" 180 '' 'yes' || return $?

  # Download required sidecar checksum when policy uses one
  case "$cs_src" in
    sidecar_*|external_sha256_file*)
      if [ -z "$sidecar_url" ]; then
        agsbx_log_err "fail-closed: missing required sidecar checksum URL for ${comp} ${tag}"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      sidecar_file="${stage_dir}/checksum.sidecar"
      agsbx_http_fetch_file "$sidecar_url" "$sidecar_file" "$allow_hosts" 30 || return $?
      sidecar_sha=$(agsbx_sc_parse_sidecar_sha256 "$sidecar_file" "$sidecar_fmt" "$asset_name") || return $?
      ;;
  esac

  verified_sha=$(agsbx_sc_verify_checksum "$asset_file" "$cs_src" "$cs_cnt" "$api_digest" "$sidecar_sha") || return $?
  agsbx_ui_step_ok "${comp} ${tag} 下載並通過校驗 (SHA-256: ${verified_sha:0:12})"

  cand_dir="${stage_dir}/candidate"
  agsbx_fs_ensure_dir "$cand_dir" 0700 "$stage_dir" || return 1

  case "$comp" in
    xray)
      agsbx_sc_verify_archive_members "$asset_file" zip || return $?
      unpack_dir="${stage_dir}/unpack"
      agsbx_fs_ensure_dir "$unpack_dir" 0700 "$stage_dir" || return 1
      if ! agsbx_http_run_clean_env unzip -o -q -- "$asset_file" xray -d "$unpack_dir" >/dev/null 2>&1; then
        agsbx_log_err "failed extracting xray binary from verified zip"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      cand_path="${cand_dir}/xray"
      if [ ! -f "${unpack_dir}/xray" ] || [ -L "${unpack_dir}/xray" ]; then
        agsbx_log_err "extracted xray binary missing or symlinked"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      mv -f -- "${unpack_dir}/xray" "$cand_path" || return 1
      chmod 0700 -- "$cand_path" || return 1
      if ! agsbx_sc_is_elf_file "$cand_path"; then
        rm -f -- "$cand_path"
        agsbx_log_err "extracted xray candidate failed ELF header verification"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    singbox)
      agsbx_sc_verify_archive_members "$asset_file" tar_gz || return $?
      unpack_dir="${stage_dir}/unpack"
      agsbx_fs_ensure_dir "$unpack_dir" 0700 "$stage_dir" || return 1
      expected_inner="sing-box-${resolved_ver}-linux-${arch}/sing-box"
      if ! agsbx_http_run_clean_env tar -xzf "$asset_file" -C "$unpack_dir" "$expected_inner" >/dev/null 2>&1; then
        agsbx_log_err "failed extracting sing-box binary from verified tar.gz"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      cand_path="${cand_dir}/sing-box"
      if [ ! -f "${unpack_dir}/${expected_inner}" ] || [ -L "${unpack_dir}/${expected_inner}" ]; then
        agsbx_log_err "extracted sing-box binary missing or symlinked"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      mv -f -- "${unpack_dir}/${expected_inner}" "$cand_path" || return 1
      chmod 0700 -- "$cand_path" || return 1
      if ! agsbx_sc_is_elf_file "$cand_path"; then
        rm -f -- "$cand_path"
        agsbx_log_err "extracted sing-box candidate failed ELF header verification"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    caddy_dl)
      agsbx_sc_verify_archive_members "$asset_file" tar_xz || return $?
      unpack_dir="${stage_dir}/unpack"
      agsbx_fs_ensure_dir "$unpack_dir" 0700 "$stage_dir" || return 1
      tmp_tar="${stage_dir}/caddy.decompressed.tar"
      if ! agsbx_http_run_clean_env xz -dc -- "$asset_file" > "$tmp_tar" 2>/dev/null \
        || ! agsbx_http_run_clean_env tar -xf "$tmp_tar" -C "$unpack_dir" >/dev/null 2>&1; then
        rm -f -- "$tmp_tar"
        agsbx_log_err "failed extracting caddy-forwardproxy-naive archive"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      rm -f -- "$tmp_tar"
      expected_inner=$(LC_ALL=C find "$unpack_dir" -type f -name 'caddy' ! -type l | LC_ALL=C sort | LC_ALL=C awk 'NR == 1 { print; exit }')
      if [ -z "$expected_inner" ] || [ ! -f "$expected_inner" ] || [ -L "$expected_inner" ]; then
        agsbx_log_err "caddy binary not found in verified archive"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      cand_path="${cand_dir}/caddy"
      mv -f -- "$expected_inner" "$cand_path" || return 1
      chmod 0700 -- "$cand_path" || return 1
      if ! agsbx_sc_is_elf_file "$cand_path"; then
        rm -f -- "$cand_path"
        agsbx_log_err "extracted caddy candidate failed ELF header verification"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    cloudflared)
      cand_path="${cand_dir}/cloudflared"
      mv -f -- "$asset_file" "$cand_path" || return 1
      chmod 0700 -- "$cand_path" || return 1
      if ! agsbx_sc_is_elf_file "$cand_path"; then
        rm -f -- "$cand_path"
        agsbx_log_err "cloudflared candidate failed ELF header verification"
        return "${AGSBX_EXIT_PREFLIGHT_ERR:-3}"
      fi
      ;;
    mita)
      cand_path="${cand_dir}/${asset_name}"
      mv -f -- "$asset_file" "$cand_path" || return 1
      chmod 0600 -- "$cand_path" || return 1
      ;;
  esac

  agsbx_kv_set SC_CAND 'arch' "$arch" || return 1
  agsbx_kv_set SC_CAND 'asset_name' "$asset_name" || return 1
  agsbx_kv_set SC_CAND 'candidate_path' "$cand_path" || return 1
  agsbx_kv_set SC_CAND 'component' "$comp" || return 1
  agsbx_kv_set SC_CAND 'sha256' "$verified_sha" || return 1
  agsbx_kv_set SC_CAND 'tag' "$tag" || return 1
  agsbx_kv_set SC_CAND 'trust_basis' "$trust_basis" || return 1
  agsbx_kv_set SC_CAND 'version' "$resolved_ver" || return 1
  agsbx_kv_write "${stage_dir}/candidate.kv" SC_CAND 'sc_candidate' 1 0600 || return 1

  return 0
}
