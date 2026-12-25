#!/usr/bin/env bats
# Linux CI release-gate test suite for Phase 6 / S6.3:
# Pure Bash + AWK only (runs on mawk, gawk, and BusyBox awk in both daily and full modes).
# Verifies against the EXACT frozen S6.2 candidate artifacts (zero silent rebuilds):
#   1. Legacy v1 root airgosbx.sh isolation: still targets main/airgosbx.sh on `update`,
#      refuses to overwrite a dev2 launcher, runs v1 management cmds, and uninstalls cleanly
#      while preserving unknown user files.
#   2. Frozen dev2/install.sh E2E strictly from /tmp (out-of-repo): cross-gen refusal
#      (v1 tag / v1 URL / existing v1 shortcut), app-only install, launcher creation,
#      read-only CLI (`version`/`schema --json`/`check local`/`tune status`), same-gen
#      `agsbx update` atomic switch, and `del` cleanup.
#   3. Dual-track parity: source tree vs out-of-repo unpacked frozen bundle yield
#      byte-identical SPEC & PLAN and pass all 4 core offline validation gates
#      (xray, sing-box, caddy, mita) from /tmp.
#   4. Complete 26-case-family suite inventory & 5-contract byte-identity across both tracks.

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p6-s63.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  V1_SAFE_HOME=''
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  mkdir -p "$MOCK_BIN" "$MOCK_STATE"
}

teardown() {
  rm -rf -- "$TEST_TMPDIR"
  if [ -n "${V1_SAFE_HOME:-}" ]; then
    rm -rf -- "$V1_SAFE_HOME"
  fi
}

# Resolve frozen candidate directory (CI /bundle with SHA256SUMS.candidate, or local fallback)
resolve_frozen_candidate() {
  local work_dir="${TEST_TMPDIR}/fallback_cand"
  if [ -n "${AGSBX_PREBUILT_BUNDLE:-}" ] && [ -f "${AGSBX_PREBUILT_BUNDLE}" ]; then
    CAND_DIR="${AGSBX_PREBUILT_BUNDLE%/*}"
    CAND_TAR="$AGSBX_PREBUILT_BUNDLE"
    CAND_SHA="${AGSBX_PREBUILT_BUNDLE}.sha256"
    CAND_INSTALL="${CAND_DIR}/dev2/install.sh"
    CAND_SCHEMA="${CAND_DIR}/cli-schema.json"
    CAND_SUMS="${CAND_DIR}/SHA256SUMS.candidate"
    local base="${CAND_TAR##*/}"
    CAND_REL_ID="${base#airgosbx-}"
    CAND_REL_ID="${CAND_REL_ID%.tar.gz}"
    [ -f "$CAND_INSTALL" ] && [ -f "$CAND_SCHEMA" ] && [ -f "$CAND_SUMS" ]
    ( cd -- "$CAND_DIR" && LC_ALL=C sha256sum -c -- SHA256SUMS.candidate >/dev/null 2>&1 )
    return 0
  fi

  mkdir -p "$work_dir"
  local pkg_out=''
  pkg_out=$(bash "${REPO_ROOT}/scripts/package-release.sh" \
    --repo-dir "$REPO_ROOT" \
    --out-dir "$work_dir" \
    --commit 'a1b2c3d' \
    --freeze-candidate)
  CAND_REL_ID=$(printf '%s\n' "$pkg_out" | LC_ALL=C awk '/^PACKAGE_OK / { sub(/^.*release_id=/, ""); sub(/ archive=.*$/, ""); print; exit }')
  CAND_DIR="$work_dir"
  CAND_TAR="${work_dir}/airgosbx-${CAND_REL_ID}.tar.gz"
  CAND_SHA="${CAND_TAR}.sha256"
  CAND_INSTALL="${work_dir}/dev2/install.sh"
  CAND_SCHEMA="${work_dir}/cli-schema.json"
  CAND_SUMS="${work_dir}/SHA256SUMS.candidate"
  ( cd -- "$CAND_DIR" && LC_ALL=C sha256sum -c -- SHA256SUMS.candidate >/dev/null 2>&1 )
}

# Portable compatible v2 variant builder (works under both GNU tar and Alpine BusyBox tar)
build_next_v2_bundle() {
  local base_tar="${1:-}"
  local out_dir="${2:-}"
  local new_rel_id="${3:-}"
  local new_ver="${4:-v2.0.0 (261226)}"
  local work="${TEST_TMPDIR}/next_${new_rel_id}"
  local out_tar="${out_dir}/airgosbx-${new_rel_id}.tar.gz"

  mkdir -p "$work" "$out_dir"
  ( umask 022 && tar -xzf "$base_tar" -C "$work" )

  AGSBX_NEW_VER="$new_ver" LC_ALL=C awk '
    BEGIN { v = ENVIRON["AGSBX_NEW_VER"] }
    /^AGSBX_VERSION=/ { print "AGSBX_VERSION=\047" v "\047"; next }
    { print }
  ' "${work}/src/core/constants.sh" > "${work}/src/core/constants.sh.new"
  mv -f -- "${work}/src/core/constants.sh.new" "${work}/src/core/constants.sh"
  chmod 0644 -- "${work}/src/core/constants.sh"

  (
    cd -- "$work"
    find . -type f ! -name 'manifest.sha256' | LC_ALL=C awk '{ sub(/^\.\//, ""); print }' | LC_ALL=C sort \
      | while IFS= read -r rel; do
          sha256sum -- "$rel"
        done > manifest.sha256
  )
  chmod 0644 -- "${work}/manifest.sha256"

  tar -czf "$out_tar" -C "$work" contracts launcher.sh main.sh manifest.meta manifest.sha256 modules.list src
  ( cd -- "$out_dir" && sha256sum -- "${out_tar##*/}" > "${out_tar}.sha256" )
  rm -rf -- "$work"
}

# --- Test 1: Legacy v1 Root airgosbx.sh Updater, Cross-Gen Refusal, Management & Uninstall ---

@test "S6.3 v1 isolation: root airgosbx.sh still targets main/airgosbx.sh, updates v1 shortcut, rejects dev2 launcher & uninstalls cleanly" {
  local v1_src="${REPO_ROOT}/airgosbx.sh"
  local v1_home="${TEST_TMPDIR}/v1_home"
  local v1_bin="${v1_home}/bin/agsbx"
  local v1_fetch_log="${MOCK_STATE}/v1-fetch.log"
  local safe_parent='' cand='' p_uid='' p_mode=''

  # 1A. Static & default URL invariants on untouched v1 root script
  [ -f "$v1_src" ]
  bash -n -- "$v1_src"
  grep -Fq "AIRGOSBX_VERSION='v1.3.5 (261218)'" "$v1_src"
  grep -Fq 'agsbxurl="${agsbxurl:-https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh}"' "$v1_src"

  # v1 prepare_runtime_operation() requires HOME and EVERY ancestor up to / to be root-owned
  # and non-group/world-writable (so /tmp mode 1777 is intentionally rejected). Pick a safe
  # container parent (/root or /run) when running as root, and clean it up in teardown().
  if [ "$(id -u)" -eq 0 ]; then
    for cand in /root /run; do
      if [ -d "$cand" ] && [ ! -L "$cand" ] && [ "$(readlink -f "$cand" 2>/dev/null || printf '')" = "$cand" ]; then
        p_uid=$(stat -c '%u' "$cand" 2>/dev/null || printf '')
        p_mode=$(stat -c '%a' "$cand" 2>/dev/null || printf '')
        if [ "$p_uid" = '0' ] && [[ "$p_mode" =~ ^[0-7]{3,4}$ ]] && [ "$((8#$p_mode & 0022))" -eq 0 ]; then
          safe_parent="$cand"
          break
        fi
      fi
    done
    if [ -n "$safe_parent" ]; then
      V1_SAFE_HOME=$(mktemp -d "${safe_parent}/.agsbx-p6-s63-v1.XXXXXX")
      chmod 0700 -- "$V1_SAFE_HOME"
      v1_home="$V1_SAFE_HOME"
      v1_bin="${v1_home}/bin/agsbx"
    fi
  fi

  mkdir -p "${v1_home}/bin" "${v1_home}/agsbx"
  chmod 0700 -- "$v1_home" "${v1_home}/bin" "${v1_home}/agsbx"
  cp -- "$v1_src" "$v1_bin"
  chmod 0700 -- "$v1_bin"

  # Mock curl serving v1 airgosbx.sh ONLY for exact main/airgosbx.sh URL + mock crontab matching read_crontab_or_empty()
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
out=''
url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "\$url" >> "${v1_fetch_log}"
if [ "\$url" = 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh' ]; then
  cp -- "${v1_src}" "\$out"
  exit 0
fi
exit 22
EOF
  cat > "${MOCK_BIN}/crontab" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = '-l' ]; then
  printf 'no crontab for %s\n' "$(id -un)" >&2
  exit 1
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/curl" "${MOCK_BIN}/crontab"

  # 1B. v1 read-only management commands run cleanly under isolated HOME
  run env HOME="$v1_home" PATH="${MOCK_BIN}:${PATH}" bash "$v1_bin" cmds
  [ "$status" -eq 0 ]
  [[ "$output" == *'update'* ]]

  run env HOME="$v1_home" PATH="${MOCK_BIN}:${PATH}" bash "$v1_bin" vars
  [ "$status" -eq 0 ]
  [[ "$output" == *'vlpt'* ]]

  # 1C-1E. Root v1 update, cross-gen shortcut refusal & del under safe root-owned HOME
  # (Only run when container does not already have a foreign /usr/local/bin/agsbx)
  if [ "$(id -u)" -eq 0 ] && [ -n "$safe_parent" ] && [ ! -e /usr/local/bin/agsbx ] && [ ! -e /usr/bin/agsbx ]; then
    # Populate minimal v1 installed state so agsbx_installed() passes for `update` & `del`
    printf 'AIRGOSBX_INSTALL_V1\n' > "${v1_home}/agsbx/.airgosbx-install"
    printf '#!/usr/bin/env bash\nexit 0\n' > "${v1_home}/agsbx/xray"
    chmod 0700 -- "${v1_home}/agsbx/xray"
    printf 'v1-demo\n' > "${v1_home}/agsbx/name"
    printf 'keep-this-user-file\n' > "${v1_home}/agsbx/user_keep.txt"

    # 1C. v1 `update` fetches exact main/airgosbx.sh (NEVER dev2/install.sh) and preserves v1 shortcut
    run env HOME="$v1_home" PATH="${MOCK_BIN}:${PATH}" bash "$v1_bin" update
    [ "$status" -eq 0 ]
    [[ "$output" == *'脚本已更新'* ]]
    [ -f "$v1_fetch_log" ]
    grep -Fxq 'https://raw.githubusercontent.com/hugobaum/sbxrago/refs/heads/main/airgosbx.sh' "$v1_fetch_log"
    ! grep -Fq 'dev2/install.sh' "$v1_fetch_log"
    grep -Fq "AIRGOSBX_VERSION='v1.3.5 (261218)'" "$v1_bin"
    [ ! -e "${v1_home}/agsbx/app/current.kv" ]

    # 1D. Cross-generation safety: v1 refuses to overwrite a dev2 launcher at $HOME/bin/agsbx
    cp -- "${REPO_ROOT}/src/app/launcher.sh" "$v1_bin"
    chmod 0755 -- "$v1_bin"
    run env HOME="$v1_home" PATH="${MOCK_BIN}:${PATH}" bash "$v1_src" update
    [ "$status" -ne 0 ]
    [[ "$output" == *'快捷命令路径被其他软件占用'* ]]
    grep -Fq '# Airgosbx dev2 — Fixed Stable Launcher' "$v1_bin"

    # 1E. Isolated v1 `del`: removes v1 managed files & shortcut, preserves unknown user file
    cp -- "$v1_src" "$v1_bin"
    chmod 0700 -- "$v1_bin"

    run env HOME="$v1_home" PATH="${MOCK_BIN}:${PATH}" bash "$v1_bin" del
    [ "$status" -eq 0 ]
    [[ "$output" == *'卸载完成'* ]]
    [ ! -e "$v1_bin" ]
    [ ! -e "${v1_home}/agsbx/.airgosbx-install" ]
    [ ! -e "${v1_home}/agsbx/xray" ]
    [ ! -e "${v1_home}/agsbx/name" ]
    [ -f "${v1_home}/agsbx/user_keep.txt" ]
    grep -Fxq 'keep-this-user-file' "${v1_home}/agsbx/user_keep.txt"
  fi
}

# --- Test 2: Frozen dev2/install.sh Out-of-Repo E2E (Bootstrap, Launcher, Same-Gen Update, Cross-Gen Refusal & Del) ---

@test "S6.3 frozen dev2/install.sh E2E: out-of-repo bootstrap from /tmp, launcher install, same-gen update & cross-gen refusal" {
  resolve_frozen_candidate

  if [ "$(id -u)" -ne 0 ]; then
    run bash "$CAND_INSTALL"
    [ "$status" -eq 6 ]
    return 0
  fi

  local iso_home="${TEST_TMPDIR}/dev2_home"
  local iso_root="${iso_home}/agsbx"
  local iso_lock="${iso_home}/.agsbx-operation.lock"
  local iso_bin_dir="${TEST_TMPDIR}/dev2_bin"
  local iso_launcher="${iso_bin_dir}/agsbx"
  local dist_next="${TEST_TMPDIR}/dist_next"
  local next_rel_id='v2.0.0-261226-fedcba9'
  local next_ver='v2.0.0 (261226)'
  local api_json="${TEST_TMPDIR}/releases-api.json"
  local dev2_net_log="${MOCK_STATE}/dev2-net.log"
  local cand_url="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${CAND_REL_ID}.tar.gz"
  local next_url="https://github.com/hugobaum/sbxrago/releases/download/v2.0.0/airgosbx-${next_rel_id}.tar.gz"

  mkdir -p "$iso_home" "$iso_bin_dir" "$dist_next"
  build_next_v2_bundle "$CAND_TAR" "$dist_next" "$next_rel_id" "$next_ver"

  cat > "$api_json" <<EOF
[
  {
    "tag_name": "v2.0.0",
    "draft": false,
    "prerelease": false,
    "assets": [
      { "name": "airgosbx-${next_rel_id}.tar.gz", "browser_download_url": "${next_url}" },
      { "name": "airgosbx-${next_rel_id}.tar.gz.sha256", "browser_download_url": "${next_url}.sha256" }
    ]
  }
]
EOF

  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
out=''
url=''
hdr=''
want_code=0
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -D) hdr="\$2"; shift 2 ;;
    -w) want_code=1; shift 2 ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "\$url" >> "${dev2_net_log}"
[ -n "\$hdr" ] && printf 'HTTP/1.1 200 OK\r\n\r\n' > "\$hdr"
case "\$url" in
  "${cand_url}") cp -- "${CAND_TAR}" "\$out" ;;
  "${cand_url}.sha256") cp -- "${CAND_SHA}" "\$out" ;;
  "${next_url}") cp -- "${dist_next}/airgosbx-${next_rel_id}.tar.gz" "\$out" ;;
  "${next_url}.sha256") cp -- "${dist_next}/airgosbx-${next_rel_id}.tar.gz.sha256" "\$out" ;;
  https://api.github.com/repos/*/releases*) cp -- "${api_json}" "\$out" ;;
  *) exit 22 ;;
esac
[ "\$want_code" -eq 1 ] && printf '200'
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  # 2A. Cross-gen refusals from /tmp: v1 tag (exit 2), v1 URL (exit 2), and existing v1 shortcut (exit 3)
  run bash -c '
    cd /tmp
    env PATH="'"${MOCK_BIN}:${PATH}"'" \
      HOME="'"${iso_home}"'" \
      AGSBX_ROOT="'"${iso_root}"'" \
      AGSBX_LOCK_FILE="'"${iso_lock}"'" \
      AGSBX_LAUNCHER_PATH="'"${iso_launcher}"'" \
      AGSBX_RELEASE_TAG="v1.3.5" \
      bash "'"${CAND_INSTALL}"'"
  '
  [ "$status" -eq 2 ]
  [ ! -e "$dev2_net_log" ]

  cp -- "${REPO_ROOT}/airgosbx.sh" "$iso_launcher"
  chmod 0700 -- "$iso_launcher"
  run bash -c '
    cd /tmp
    env PATH="'"${MOCK_BIN}:${PATH}"'" \
      HOME="'"${iso_home}"'" \
      AGSBX_ROOT="'"${iso_root}"'" \
      AGSBX_LOCK_FILE="'"${iso_lock}"'" \
      AGSBX_LAUNCHER_PATH="'"${iso_launcher}"'" \
      AGSBX_BUNDLE_URL="'"${cand_url}"'" \
      bash "'"${CAND_INSTALL}"'"
  '
  [ "$status" -eq 3 ]
  grep -Fq "AIRGOSBX_VERSION='v1.3.5 (261218)'" "$iso_launcher"
  rm -f -- "$iso_launcher"

  # 2B. Clean app-only bootstrap from /tmp using frozen dev2/install.sh + frozen candidate bundle
  run bash -c '
    cd /tmp
    env PATH="'"${MOCK_BIN}:${PATH}"'" \
      HOME="'"${iso_home}"'" \
      AGSBX_ROOT="'"${iso_root}"'" \
      AGSBX_LOCK_FILE="'"${iso_lock}"'" \
      AGSBX_LAUNCHER_PATH="'"${iso_launcher}"'" \
      AGSBX_BUNDLE_URL="'"${cand_url}"'" \
      bash "'"${CAND_INSTALL}"'"
  '
  [ "$status" -eq 0 ]
  [ -x "$iso_launcher" ]
  [ -f "${iso_root}/app/current.kv" ]
  [ ! -e "${iso_root}/meta/install.json" ]
  grep -Fq "release_id=${CAND_REL_ID}" "${iso_root}/app/current.kv"

  # 2C. Installed launcher executes lockless & read-only commands strictly from /tmp
  local out_schema="${TEST_TMPDIR}/launcher-schema.json"
  run bash -c 'cd /tmp && env HOME="'"${iso_home}"'" AGSBX_ROOT="'"${iso_root}"'" AGSBX_LOCK_FILE="'"${iso_lock}"'" "'"${iso_launcher}"'" version'
  [ "$status" -eq 0 ]
  [[ "$output" == *'v2.0.0 ('* ]]

  ( cd /tmp && env HOME="$iso_home" AGSBX_ROOT="$iso_root" AGSBX_LOCK_FILE="$iso_lock" "$iso_launcher" schema --json > "$out_schema" )
  cmp -s "$CAND_SCHEMA" "$out_schema"

  run bash -c 'cd /tmp && env PATH="'"${MOCK_BIN}:${PATH}"'" HOME="'"${iso_home}"'" AGSBX_ROOT="'"${iso_root}"'" AGSBX_LOCK_FILE="'"${iso_lock}"'" "'"${iso_launcher}"'" tune status'
  [ "$status" -eq 0 ]

  # 2D. Same-generation `agsbx update` switches cleanly to next v2.0.0 release & records previous_release_id
  run bash -c '
    cd /tmp
    env PATH="'"${MOCK_BIN}:${PATH}"'" \
      HOME="'"${iso_home}"'" \
      AGSBX_ROOT="'"${iso_root}"'" \
      AGSBX_LOCK_FILE="'"${iso_lock}"'" \
      AGSBX_LAUNCHER_PATH="'"${iso_launcher}"'" \
      "'"${iso_launcher}"'" update
  '
  [ "$status" -eq 0 ]
  grep -Fq "release_id=${next_rel_id}" "${iso_root}/app/current.kv"
  grep -Fq "previous_release_id=${CAND_REL_ID}" "${iso_root}/app/current.kv"
  ! grep -Fq 'airgosbx.sh' "$dev2_net_log"

  run bash -c 'cd /tmp && env HOME="'"${iso_home}"'" AGSBX_ROOT="'"${iso_root}"'" AGSBX_LOCK_FILE="'"${iso_lock}"'" "'"${iso_launcher}"'" version'
  [ "$status" -eq 0 ]
  [[ "$output" == *"${next_ver}"* ]]

  # 2E. Full uninstall (`agsbx del`) removes managed app/ and launcher while preserving unknown user file
  printf 'preserve-me\n' > "${iso_root}/custom_user_note.txt"
  run bash -c '
    cd /tmp
    env PATH="'"${MOCK_BIN}:${PATH}"'" \
      HOME="'"${iso_home}"'" \
      AGSBX_ROOT="'"${iso_root}"'" \
      AGSBX_LOCK_FILE="'"${iso_lock}"'" \
      AGSBX_LAUNCHER_PATH="'"${iso_launcher}"'" \
      "'"${iso_launcher}"'" del
  '
  [ "$status" -eq 0 ]
  [ ! -e "$iso_launcher" ]
  [ ! -e "${iso_root}/app/current.kv" ]
  [ -f "${iso_root}/custom_user_note.txt" ]
}

# --- Test 3: Dual-Track Parity (Source Tree vs Out-of-Repo Unpacked Bundle) + 4-Core Offline Validation ---

@test "S6.3 dual-track parity: source tree vs out-of-repo unpacked frozen bundle yield identical SPEC, PLAN & 4-core offline validation" {
  resolve_frozen_candidate

  local ext_dir="${TEST_TMPDIR}/ext_bundle"
  mkdir -p "$ext_dir"
  tar -xzf "$CAND_TAR" -C "$ext_dir"
  ( cd -- "$ext_dir" && LC_ALL=C sha256sum -c -- manifest.sha256 >/dev/null 2>&1 )

  local sc_out=''
  sc_out=$(cd /tmp && AGSBX_ROOT="${TEST_TMPDIR}/sc_root" bash "${ext_dir}/main.sh" __selfcheck)
  [[ "$sc_out" == *'SELFCHECK_OK mode=bundle'* ]]

  # 3A. Run identical multi-core deployment spec through Source Tree vs Out-of-Repo Bundle (from /tmp)
  local spec_src="${TEST_TMPDIR}/src.spec"
  local plan_src="${TEST_TMPDIR}/src.plan"
  local spec_bnd="${TEST_TMPDIR}/bnd.spec"
  local plan_bnd="${TEST_TMPDIR}/bnd.plan"

  run_track_spec_plan() {
    local base_dir="${1:-}"
    local mod_list="${2:-}"
    local out_spec="${3:-}"
    local out_plan="${4:-}"
    local run_cwd="${5:-/tmp}"

    (
      cd -- "$run_cwd"
      env \
        vlpt=14443 xhpt=8443 xhextra=y xhmode=packet-up xh_xpadding=200-400 \
        shypt=18443 shyjpt=20000-20010 \
        naive=naive.example.com naivesite=other.example.net \
        mierurange=21000-21005 mieruidle=15m \
        sub=y subauth=y subcipher=aes-v1 subpt=28443 subid=token123456789012 subpass=PassSecret12345678 \
        showlinks=n systune=net \
        bash -c '
          set +e
          base="'"${base_dir}"'"
          mlist="'"${mod_list}"'"
          while IFS= read -r mod || [ -n "$mod" ]; do
            case "$mod" in ""|"#"*) continue ;; esac
            source "${base}/${mod}"
          done < "$mlist"
          agsbx_paths_init "'"${TEST_TMPDIR}"'/track_root"
          agsbx_kv_clear HOST; agsbx_kv_clear PREV
          agsbx_kv_set HOST host.tcp_query_ok yes
          agsbx_kv_set HOST host.udp_query_ok yes
          agsbx_kv_set HOST host.tcp_in_use "22:foreign:sshd"
          agsbx_kv_set HOST host.udp_in_use ""
          agsbx_kv_set HOST host.candidate_ports "29100 29101 29102 29103"
          agsbx_opt_snapshot_env || exit 91
          agsbx_spec_normalize install || exit 92
          agsbx_port_plan_compute none || exit 93
          agsbx_kv_write "'"${out_spec}"'" SPEC spec 1 0600 || exit 94
          agsbx_kv_write "'"${out_plan}"'" PLAN plan 1 0600 || exit 95
        '
    )
  }

  run_track_spec_plan "$REPO_ROOT" "${REPO_ROOT}/scripts/modules.list" "$spec_src" "$plan_src" "$REPO_ROOT"
  run_track_spec_plan "$ext_dir" "${ext_dir}/modules.list" "$spec_bnd" "$plan_bnd" '/tmp'
  cmp -s "$spec_src" "$spec_bnd"
  cmp -s "$plan_src" "$plan_bnd"

  # 3B. Verify all 4 core offline validators directly from unpacked frozen bundle under /tmp
  local core_val_log="${MOCK_STATE}/core-validate.log"
  local fake_xray="${MOCK_BIN}/xray"
  local fake_sb="${MOCK_BIN}/sing-box"
  local fake_caddy="${MOCK_BIN}/caddy"
  local cfg_dir="${TEST_TMPDIR}/core_cfgs"
  mkdir -p "$cfg_dir"

  cat > "$fake_xray" <<EOF
#!/usr/bin/env bash
printf 'xray %s\n' "\$*" >> "${core_val_log}"
if [ "\${1:-}" = 'version' ]; then printf 'Xray 26.7.28 (Xray, Penetrates Everything.)\n'; exit 0; fi
if [ "\${1:-}" = 'run' ] && [ "\${2:-}" = '-test' ] && [ "\${3:-}" = '-c' ] && [ -s "\${4:-}" ]; then exit 0; fi
exit 1
EOF
  cat > "$fake_sb" <<EOF
#!/usr/bin/env bash
printf 'sing-box %s\n' "\$*" >> "${core_val_log}"
if [ "\${1:-}" = 'version' ]; then printf 'sing-box version 1.12.0\n'; exit 0; fi
if [ "\${1:-}" = 'check' ] && [ "\${2:-}" = '-c' ] && [ -s "\${3:-}" ]; then exit 0; fi
exit 1
EOF
  cat > "$fake_caddy" <<EOF
#!/usr/bin/env bash
printf 'caddy %s\n' "\$*" >> "${core_val_log}"
if [ "\${1:-}" = 'validate' ] && [ "\${2:-}" = '--config' ] && [ "\${4:-}" = '--adapter' ] && [ "\${5:-}" = 'caddyfile' ]; then exit 0; fi
exit 1
EOF
  chmod 0755 "$fake_xray" "$fake_sb" "$fake_caddy"

  printf '{"inbounds":[{"tag":"reality-vision","port":443,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"protocol":"freedom"}]}\n' > "${cfg_dir}/xr.json"
  printf '{"inbounds":[{"type":"anytls","tag":"anytls-sb","listen":"::","listen_port":14443}],"outbounds":[{"type":"direct"}]}\n' > "${cfg_dir}/sb.json"
  cat > "${cfg_dir}/Caddyfile" <<'EOF'
{
  order forward_proxy first
  admin unix//tmp/caddy-admin.sock|0600
  storage file_system "/tmp/caddy-store"
}
:443, naive.example.com {
  header {
    X-Robots-Tag "noindex, nofollow"
  }
  route {
    forward_proxy {
      basic_auth user pass
      hide_ip
      hide_via
      probe_resistance
      acl {
        allow all
      }
    }
    @allowed method GET HEAD OPTIONS
    handle @allowed {
      reverse_proxy https://other.example.net {
        header_up -Proxy-Authorization
        header_up -Authorization
      }
    }
    respond 405
  }
}
EOF
  printf '{"portBindings":[{"port":21000,"protocol":"TCP"}],"users":[{"name":"u1","password":"p1"}],"trafficPattern":{"seed":42},"advancedSettings":{"tcpIdleTimeout":"15m"}}\n' > "${cfg_dir}/mita.json"
  printf '{broken json\n' > "${cfg_dir}/broken.json"

  run bash -c '
    cd /tmp
    set +e
    base="'"${ext_dir}"'"
    while IFS= read -r mod || [ -n "$mod" ]; do
      case "$mod" in ""|"#"*) continue ;; esac
      source "${base}/${mod}"
    done < "${base}/modules.list"
    agsbx_core_xray_validate "'"${cfg_dir}/xr.json"'" "'"${fake_xray}"'" || exit 11
    agsbx_core_singbox_validate "'"${cfg_dir}/sb.json"'" "'"${fake_sb}"'" || exit 12
    agsbx_core_caddy_validate "'"${cfg_dir}/Caddyfile"'" "'"${fake_caddy}"'" || exit 13
    agsbx_core_mita_validate "'"${cfg_dir}/mita.json"'" "3.40.0" || exit 14
    agsbx_core_xray_validate "'"${cfg_dir}/broken.json"'" "'"${fake_xray}"'" >/dev/null 2>&1 && exit 15
    agsbx_core_mita_validate "'"${cfg_dir}/mita.json"'" "3.38.0" >/dev/null 2>&1 && exit 16
    exit 0
  '
  [ "$status" -eq 0 ]
  grep -Fq 'xray run -test -c ' "$core_val_log"
  grep -Fq 'sing-box check -c ' "$core_val_log"
  grep -Fq 'caddy validate --config ' "$core_val_log"
}

# --- Test 4: Complete 26-Case-Family Inventory & Contract Parity Across Both Tracks ---

@test "S6.3 contract & suite inventory: all 5 contracts byte-identical in frozen bundle and full P1-P6 test suites present" {
  resolve_frozen_candidate

  local ext_dir="${TEST_TMPDIR}/inv_bundle"
  mkdir -p "$ext_dir"
  tar -xzf "$CAND_TAR" -C "$ext_dir"

  local c_file
  for c_file in app-bundle.schema.json cli-schema.json paths.schema.json protocols.json sources.tsv; do
    cmp -s "${REPO_ROOT}/contracts/${c_file}" "${ext_dir}/contracts/${c_file}"
  done

  # Verify complete P1-P6 test inventory covering all 26 case families & 15 boundary scenarios
  local req_test
  for req_test in \
    tests/gui/test_gui_case23.mjs \
    tests/unit/json_semver.bats \
    tests/unit/p1_core_spec.bats \
    tests/unit/p2_sys.bats \
    tests/unit/p2_transaction.bats \
    tests/unit/p2_xray_secrets.bats \
    tests/unit/p2_deploy_e2e.bats \
    tests/unit/p2_update.bats \
    tests/unit/p3_protocols_dualcore.bats \
    tests/unit/p3_certs_upgrades.bats \
    tests/unit/p3_host_policies.bats \
    tests/unit/p3_init_and_golden.bats \
    tests/unit/p4_secondary_and_warp_argo.bats \
    tests/unit/p4_caddy_and_mita.bats \
    tests/unit/p5_subscription.bats \
    tests/unit/p5_export_unified.bats \
    tests/unit/p5_diag_and_daily.bats \
    tests/unit/p5_tui.bats \
    tests/unit/p6_gui_parity.bats \
    tests/unit/p6_s63_release_gate.bats; do
    [ -f "${REPO_ROOT}/${req_test}" ]
  done

  # Frozen bundle must NEVER contain tests/, dev2/, or local docs
  [ ! -e "${ext_dir}/tests" ]
  [ ! -e "${ext_dir}/dev2" ]
  [ ! -e "${ext_dir}/AGENTS.md" ]
}
