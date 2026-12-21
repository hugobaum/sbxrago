#!/usr/bin/env bats
# Linux CI unit, boundary & E2E tests for Phase 4 (S4.2 + S4.3):
# - src/cores/caddy_naive.sh + src/domain/certs.sh: amd64/build gates (exit 6), #23 hardened Caddyfile
#   (direct ACL & secondary sidecar), shared Caddy cert import & rotation, zero-downtime `rep` preservation
# - src/cores/mita_mieru.sh + src/engine/upgrade.sh + src/engine/uninstall.sh:
#   platform gate (exit 6), unmanaged residue refusal (exit 3), port-range deploy + R3-04 disk-state
#   listener check, R3-10 hot reload diff gate, `upm` (R3-11 RPC UNKNOWN, R3-12 direction, Boundary #12
#   verified rollback package gate, health rollback exit 4), VPS-01/VPS-02 managed uninstall & retry

load_all_modules() {
  local mod
  while IFS= read -r mod || [ -n "$mod" ]; do
    case "$mod" in
      ''|'#'*) continue ;;
    esac
    # shellcheck disable=SC1090
    source "${REPO_ROOT}/${mod}"
  done < "${REPO_ROOT}/scripts/modules.list"
  AGSBX_CONTRACTS_DIR="${REPO_ROOT}/contracts"
  AGSBX_LOCK_FILE="${TEST_TMPDIR}/op.lock"
  AGSBX_SYSTEMD_UNIT_DIR="${TEST_TMPDIR}/systemd"
  AGSBX_SERVICE_BACKEND='systemd'
  AGSBX_SERVER_HOST='203.0.113.50'
  AGSBX_HEALTH_RETRY_MAX=1
  AGSBX_HEALTH_RETRY_INTERVAL=1
  AGSBX_CADDY_CERT_WAIT_TRIES=6
  AGSBX_CADDY_CERT_POLL_SLEEP=0.05
  AGSBX_MITA_WAIT_TRIES=5
  AGSBX_MITA_POLL_SLEEP=0.05
  AGSBX_MITA_ETC_DIR="${TEST_TMPDIR}/etc_mita"
  AGSBX_MITA_VAR_LIB_DIR="${TEST_TMPDIR}/var_lib_mita"
  AGSBX_MITA_VAR_RUN_DIR="${TEST_TMPDIR}/var_run_mita"
  AGSBX_MITA_LEGACY_SOCK="${TEST_TMPDIR}/var_run_mita.sock"
  AGSBX_MITA_PKG_FMT='deb'
  AGSBX_TRUST_CAFILE="${CA_DIR}/ca.crt"
  mkdir -p "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_MITA_ETC_DIR" "$AGSBX_MITA_VAR_LIB_DIR" "$AGSBX_MITA_VAR_RUN_DIR"
  agsbx_paths_init "${TEST_TMPDIR}/root"
  mkdir -p "${AGSBX_DIR_TX}"
}

setup() {
  REPO_ROOT=$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd -P)
  TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/.agsbx-p4-cm.XXXXXX")
  chmod 0700 -- "$TEST_TMPDIR"
  MOCK_STATE="${TEST_TMPDIR}/mock_state"
  MOCK_BIN="${TEST_TMPDIR}/mock_bin"
  CA_DIR="${TEST_TMPDIR}/ca"
  mkdir -p "$MOCK_STATE" "$MOCK_BIN" "$CA_DIR"
}

teardown() {
  if [ -f "${MOCK_STATE}/caddy_helper.pid" ]; then
    local cpid
    cpid=$(cat "${MOCK_STATE}/caddy_helper.pid" 2>/dev/null) || cpid=''
    if [ -n "$cpid" ]; then
      kill "$cpid" 2>/dev/null || true
      wait "$cpid" 2>/dev/null || true
    fi
  fi
  rm -rf -- "$TEST_TMPDIR"
}

resolve_distinct_caddy_pid() {
  if [ -n "${PPID:-}" ] && [ "${PPID}" != "$$" ] && [ -r "/proc/${PPID}/stat" ]; then
    printf '%s\n' "$PPID"
    return 0
  fi
  sleep 300 </dev/null >/dev/null 2>&1 3>&- 8>&- 9>&- &
  local hpid=$!
  printf '%s\n' "$hpid" > "${MOCK_STATE}/caddy_helper.pid"
  printf '%s\n' "$hpid"
}

make_mock_singbox() {
  local dest="${1:-}"
  local ver="${2:-1.14.0}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
case "\${1:-}" in
  version) printf 'sing-box version %s\n' "${ver}"; exit 0 ;;
  generate)
    [ "\${2:-}" = 'rand' ] && [ "\${3:-}" = '32' ] && [ "\${4:-}" = '--base64' ] && { openssl rand -base64 32; exit 0; }
    exit 1 ;;
  check) [ "\${2:-}" = '-c' ] && [ -f "\${3:-}" ] && exit 0; exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0700 "$dest"
}

make_mock_caddy() {
  local dest="${1:-}"
  mkdir -p "${dest%/*}"
  cat > "$dest" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  version) printf 'v2.9.1 h1:mock-naive\n'; exit 0 ;;
  validate)
    cfg=''
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --config) cfg="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -f "$cfg" ] && exit 0
    exit 1 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0700 "$dest"
}

make_test_ca() {
  openssl ecparam -genkey -name prime256v1 -out "${CA_DIR}/ca.key" 2>/dev/null
  chmod 0600 -- "${CA_DIR}/ca.key"
  cat > "${CA_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Airgosbx P4 CI Test Root CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -new -x509 -days 365 -key "${CA_DIR}/ca.key" -out "${CA_DIR}/ca.crt" \
    -config "${CA_DIR}/ca.cnf" 2>/dev/null
}

generate_caddy_tls_pair() {
  local domain="${1:-}"
  local storage_dir="${2:-}"
  local cdir="${storage_dir}/certificates/acme-v02.api.letsencrypt.org-directory/${domain}"
  mkdir -p "$cdir"
  openssl ecparam -genkey -name prime256v1 -out "${cdir}/${domain}.key" 2>/dev/null
  chmod 0600 -- "${cdir}/${domain}.key"
  openssl req -new -key "${cdir}/${domain}.key" -subj "/CN=${domain}" -out "${cdir}/${domain}.csr" 2>/dev/null
  cat > "${cdir}/${domain}.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${domain}
EOF
  openssl x509 -req -in "${cdir}/${domain}.csr" -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "${cdir}/${domain}.crt" -days 30 -extfile "${cdir}/${domain}.ext" >/dev/null 2>&1
  chmod 0600 -- "${cdir}/${domain}.key" "${cdir}/${domain}.crt"
  rm -f -- "${cdir}/${domain}.csr" "${cdir}/${domain}.ext"
}

# Install stateful host mocks for Caddy, Sing-box, Mita (dpkg/dpkg-query/getent/userdel/groupdel/ufw/systemctl/ss/crontab)
install_cm_host_mocks() {
  local live_pid="${1:-$$}"
  local unit_dir="${2:-${TEST_TMPDIR}/systemd}"
  local root_dir="${3:-${TEST_TMPDIR}/root}"
  local etc_mita="${4:-${TEST_TMPDIR}/etc_mita}"
  local var_run_mita="${5:-${TEST_TMPDIR}/var_run_mita}"
  local caddy_pid="${6:-$live_pid}"

  # Reusable mock `mita` executable template (copied into MOCK_BIN/mita ONLY on dpkg -i!)
  cat > "${MOCK_STATE}/mita.template" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
etc_mita="${etc_mita}"
case "\${1:-}" in
  version)
    cat "\${state_dir}/mita.ver" 2>/dev/null || printf '3.40.0\n'
    exit 0 ;;
  status)
    if [ -f "\${state_dir}/mita.rpc_force" ]; then
      mode=\$(cat "\${state_dir}/mita.rpc_force")
      if [ "\$mode" = 'UNKNOWN_FAIL' ]; then
        printf 'rpc dial failed\n' >&2
        exit 1
      fi
      printf '%s\n' "\$mode"
      exit 0
    fi
    if [ "\$(cat "\${state_dir}/act.mita.service" 2>/dev/null || true)" != 'active' ]; then
      printf 'rpc error: daemon stopped\n' >&2
      exit 1
    fi
    st=\$(cat "\${state_dir}/mita.rpc_state" 2>/dev/null || printf 'IDLE')
    printf 'The mita server is %s.\n' "\$st"
    exit 0 ;;
  apply)
    if [ "\${2:-}" = 'config' ] && [ -f "\${3:-}" ]; then
      cp -- "\$3" "\${state_dir}/mita.live.json"
      cp -- "\$3" "\${etc_mita}/server.conf.pb"
      exit 0
    fi
    exit 1 ;;
  describe)
    if [ "\${2:-}" = 'config' ] && [ -f "\${state_dir}/mita.live.json" ]; then
      cat "\${state_dir}/mita.live.json"
      exit 0
    fi
    exit 1 ;;
  start)
    printf 'RUNNING\n' > "\${state_dir}/mita.rpc_state"
    exit 0 ;;
  stop)
    printf 'IDLE\n' > "\${state_dir}/mita.rpc_state"
    exit 0 ;;
  reload)
    printf 'reload\n' >> "\${state_dir}/mita.reload.log"
    exit 0 ;;
  export)
    if [ "\${2:-}" = 'traffic-pattern' ]; then
      printf 'CAEQABoGCAEQABgB\n'
      exit 0
    fi
    exit 1 ;;
  explain)
    if [ "\${2:-}" = 'traffic-pattern' ] && [ -n "\${3:-}" ]; then
      printf 'valid traffic pattern\n'
      exit 0
    fi
    exit 1 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0755 "${MOCK_STATE}/mita.template"

  cat > "${MOCK_BIN}/dpkg" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
mock_bin="${MOCK_BIN}"
unit_dir="${unit_dir}"
etc_mita="${etc_mita}"
var_run_mita="${var_run_mita}"
case "\${1:-}" in
  -i)
    pkg="\${2:-}"
    [ -f "\$pkg" ] || { printf 'dpkg: missing pkg %s\n' "\$pkg" >&2; exit 1; }
    ver=\$(awk -F= '/^MITA_MOCK_PKG_VER=/ { print \$2; exit }' "\$pkg")
    [ -n "\$ver" ] || ver='3.40.0'
    printf '%s\n' "\$ver" > "\${state_dir}/mita.ver"
    printf 'install ok installed\n' > "\${state_dir}/mita.dpkg_status"
    cp -- "\${state_dir}/mita.template" "\${mock_bin}/mita"
    chmod 0755 "\${mock_bin}/mita"
    printf '[Unit]\nDescription=Mock Mita\n' > "\${unit_dir}/mita.service"
    printf 'yes\n' > "\${state_dir}/mita.user_exists"
    printf 'yes\n' > "\${state_dir}/mita.group_exists"
    mkdir -p "\$etc_mita" "\$var_run_mita"
    : > "\${var_run_mita}/mita.sock"
    printf 'dpkg -i %s\n' "\$ver" >> "\${state_dir}/dpkg.log"
    exit 0 ;;
  -P)
    if [ -f "\${state_dir}/dpkg_purge_fail" ]; then
      printf 'dpkg: simulated postrm failure for mita\n' >&2
      exit 1
    fi
    rm -f -- "\${state_dir}/mita.ver" "\${state_dir}/mita.dpkg_status" "\${mock_bin}/mita" "\${unit_dir}/mita.service"
    printf 'dpkg -P mita\n' >> "\${state_dir}/dpkg.log"
    exit 0 ;;
  *) exit 1 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/dpkg"

  cat > "${MOCK_BIN}/dpkg-query" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
if [ ! -f "\${state_dir}/mita.dpkg_status" ]; then
  exit 1
fi
case "\$*" in
  *Version*) cat "\${state_dir}/mita.ver"; exit 0 ;;
  *) cat "\${state_dir}/mita.dpkg_status"; exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/dpkg-query"

  cat > "${MOCK_BIN}/getent" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
if [ "\${1:-}" = 'passwd' ] && [ "\${2:-}" = 'mita' ]; then
  [ -f "\${state_dir}/mita.user_exists" ] && { printf 'mita:x:999:999::/nonexistent:/usr/sbin/nologin\n'; exit 0; }
  exit 2
fi
if [ "\${1:-}" = 'group' ] && [ "\${2:-}" = 'mita' ]; then
  [ -f "\${state_dir}/mita.group_exists" ] && { printf 'mita:x:999:\n'; exit 0; }
  exit 2
fi
exit 2
EOF
  chmod 0755 "${MOCK_BIN}/getent"

  cat > "${MOCK_BIN}/userdel" <<EOF
#!/usr/bin/env bash
rm -f -- "${MOCK_STATE}/mita.user_exists"
printf 'userdel %s\n' "\$*" >> "${MOCK_STATE}/acct.log"
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/userdel"

  cat > "${MOCK_BIN}/groupdel" <<EOF
#!/usr/bin/env bash
rm -f -- "${MOCK_STATE}/mita.group_exists"
printf 'groupdel %s\n' "\$*" >> "${MOCK_STATE}/acct.log"
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/groupdel"

  : > "${MOCK_STATE}/ufw.rules"
  cat > "${MOCK_BIN}/ufw" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
rules_file="\${state_dir}/ufw.rules"
case "\${1:-}" in
  status)
    printf 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n'
    if [ -f "\$rules_file" ]; then
      while IFS='|' read -r r c; do
        [ -n "\$r" ] || continue
        printf '%-26s ALLOW       Anywhere\n' "\$r"
      done < "\$rules_file"
    fi
    exit 0 ;;
  show)
    if [ "\${2:-}" = 'added' ]; then
      printf 'Added user rules:\n'
      if [ -f "\$rules_file" ]; then
        while IFS='|' read -r r c; do
          [ -n "\$r" ] || continue
          if [ -n "\$c" ]; then
            printf "ufw allow %s comment '%s'\n" "\$r" "\$c"
          else
            printf 'ufw allow %s\n' "\$r"
          fi
        done < "\$rules_file"
      fi
      exit 0
    fi
    exit 1 ;;
  allow)
    printf 'ufw %s\n' "\$*" >> "\${state_dir}/ufw.log"
    rule="\${2:-}"
    tag=''
    if [ "\${3:-}" = 'comment' ]; then
      tag="\${4:-}"
    fi
    if [ -n "\$rule" ]; then
      if [ -f "\$rules_file" ]; then
        tmp="\${rules_file}.tmp"
        RULE="\$rule" LC_ALL=C awk -F'|' '\$1 != ENVIRON["RULE"]' "\$rules_file" > "\$tmp" && mv -f -- "\$tmp" "\$rules_file"
      fi
      printf '%s|%s\n' "\$rule" "\$tag" >> "\$rules_file"
    fi
    exit 0 ;;
  delete|--force)
    printf 'ufw %s\n' "\$*" >> "\${state_dir}/ufw.log"
    [ "\${1:-}" = '--force' ] && shift
    if [ "\${1:-}" = 'delete' ] && [ "\${2:-}" = 'allow' ] && [ -n "\${3:-}" ]; then
      rule="\$3"
      if [ -f "\$rules_file" ]; then
        tmp="\${rules_file}.tmp"
        RULE="\$rule" LC_ALL=C awk -F'|' '\$1 != ENVIRON["RULE"]' "\$rules_file" > "\$tmp" && mv -f -- "\$tmp" "\$rules_file"
      fi
    fi
    exit 0 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/ufw"

  cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
unit_dir="${unit_dir}"
root_dir="${root_dir}"
live_pid="${live_pid}"
caddy_pid="${caddy_pid}"
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --no-pager|--quiet|-q|--now) shift ;;
    *) break ;;
  esac
done
cmd="\${1:-}"
shift || true
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --no-pager|--quiet|-q) shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done
case "\$cmd" in
  daemon-reload) exit 0 ;;
  show)
    unit=''
    while [ "\$#" -gt 0 ]; do
      case "\$1" in
        -p|--property) shift 2 ;;
        -p*|--property=*) shift ;;
        --) shift ;;
        *.service) unit="\$1"; shift ;;
        *) shift ;;
      esac
    done
    if [ ! -f "\${unit_dir}/\${unit}" ]; then
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\nMainPID=0\n'
      exit 0
    fi
    act='inactive'
    [ -f "\${state_dir}/act.\${unit}" ] && act=\$(cat "\${state_dir}/act.\${unit}")
    en='disabled'
    [ -f "\${state_dir}/en.\${unit}" ] && en=\$(cat "\${state_dir}/en.\${unit}")
    pid='0'
    if [ "\$act" = 'active' ]; then
      if [ "\$unit" = 'agsbx-caddy.service' ]; then
        pid="\$caddy_pid"
      else
        pid="\$live_pid"
      fi
    fi
    printf 'LoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=%s\nMainPID=%s\n' "\$act" "\$act" "\$en" "\$pid"
    exit 0 ;;
  start|restart)
    unit="\${1:-}"
    printf 'active\n' > "\${state_dir}/act.\${unit}"
    printf '%s %s\n' "\$cmd" "\$unit" >> "\${state_dir}/systemctl.log"
    if [ "\$unit" = 'agsbx-caddy.service' ] && [ -f "\${state_dir}/caddy_auto_cert_domain" ]; then
      dom=\$(cat "\${state_dir}/caddy_auto_cert_domain")
      cdir="\${root_dir}/certs/caddy/certificates/acme-v02.api.letsencrypt.org-directory/\${dom}"
      if [ ! -f "\${cdir}/\${dom}.crt" ]; then
        mkdir -p "\$cdir"
        openssl ecparam -genkey -name prime256v1 -out "\${cdir}/\${dom}.key" 2>/dev/null
        chmod 0600 -- "\${cdir}/\${dom}.key"
        openssl req -new -key "\${cdir}/\${dom}.key" -subj "/CN=\${dom}" -out "\${cdir}/\${dom}.csr" 2>/dev/null
        printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "\$dom" > "\${cdir}/\${dom}.ext"
        openssl x509 -req -in "\${cdir}/\${dom}.csr" -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
          -CAcreateserial -out "\${cdir}/\${dom}.crt" -days 30 -extfile "\${cdir}/\${dom}.ext" >/dev/null 2>&1
        chmod 0600 -- "\${cdir}/\${dom}.key" "\${cdir}/\${dom}.crt"
        rm -f -- "\${cdir}/\${dom}.csr" "\${cdir}/\${dom}.ext"
      fi
    fi
    exit 0 ;;
  stop)
    unit="\${1:-}"
    printf 'inactive\n' > "\${state_dir}/act.\${unit}"
    printf 'stop %s\n' "\$unit" >> "\${state_dir}/systemctl.log"
    exit 0 ;;
  enable)
    unit="\${1:-}"
    printf 'enabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  disable)
    unit="\${1:-}"
    printf 'disabled\n' > "\${state_dir}/en.\${unit}"
    exit 0 ;;
  *) exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/systemctl"

  cat > "${MOCK_BIN}/ss" <<EOF
#!/usr/bin/env bash
state_dir="${MOCK_STATE}"
want_tcp=0
want_udp=0
for a in "\$@"; do
  case "\$a" in
    -t) want_tcp=1 ;;
    -u) want_udp=1 ;;
  esac
done
emit_file() {
  local f="\$1" mode="\$2" p proc pid
  [ -f "\$f" ] || return 0
  while IFS=':' read -r p proc pid; do
    [ -n "\$p" ] || continue
    if [ "\$mode" = 'tcp' ]; then
      printf 'LISTEN 0 128 [::]:%s [::]:* users:(("%s",pid=%s,fd=5))\n' "\$p" "\$proc" "\$pid"
    else
      printf 'UNCONN 0 0 [::]:%s [::]:* users:(("%s",pid=%s,fd=6))\n' "\$p" "\$proc" "\$pid"
    fi
  done < "\$f"
}
if [ "\$want_tcp" -eq 1 ]; then
  emit_file "\${state_dir}/tcp_listeners" tcp
  [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/singbox_tcp_listeners" tcp
  [ "\$(cat "\${state_dir}/act.agsbx-caddy.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/caddy_tcp_listeners" tcp
  if [ "\$(cat "\${state_dir}/act.mita.service" 2>/dev/null || true)" = 'active' ]; then
    cur_v=\$(cat "\${state_dir}/mita.ver" 2>/dev/null || true)
    if [ ! -f "\${state_dir}/mita_drop_listener_ver" ] || [ "\$(cat "\${state_dir}/mita_drop_listener_ver")" != "\$cur_v" ]; then
      emit_file "\${state_dir}/mita_tcp_listeners" tcp
    fi
  fi
fi
if [ "\$want_udp" -eq 1 ]; then
  emit_file "\${state_dir}/udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-singbox.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/singbox_udp_listeners" udp
  [ "\$(cat "\${state_dir}/act.agsbx-caddy.service" 2>/dev/null || true)" = 'active' ] && emit_file "\${state_dir}/caddy_udp_listeners" udp
  if [ "\$(cat "\${state_dir}/act.mita.service" 2>/dev/null || true)" = 'active' ]; then
    emit_file "\${state_dir}/mita_udp_listeners" udp
  fi
fi
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/ss"

  : > "${MOCK_STATE}/live.crontab"
  cat > "${MOCK_BIN}/crontab" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = '-l' ]; then
  cat "${MOCK_STATE}/live.crontab"
  exit 0
fi
cp -- "\$1" "${MOCK_STATE}/live.crontab"
exit 0
EOF
  chmod 0755 "${MOCK_BIN}/crontab"

  cat > "${MOCK_BIN}/wget" <<'EOF'
#!/usr/bin/env bash
printf 'UNEXPECTED_WGET %s\n' "$*" >&2
exit 99
EOF
  chmod 0755 "${MOCK_BIN}/wget"
}

# --- Test 1: Caddy / NaiveProxy Gates, #23 Hardening, Shared Cert Lifecycle & Zero-Downtime rep (Family 05) ---

@test "P4/S4.2 Caddy/NaiveProxy: enforces arm64/build gates, #23 Caddyfile hardening, shared cert lifecycle, zero-downtime rep & rotation" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules

  make_mock_singbox "${AGSBX_DIR_BIN}/sing-box" '1.14.0'
  make_mock_caddy "${AGSBX_DIR_BIN}/caddy"
  local caddy_pid
  caddy_pid=$(resolve_distinct_caddy_pid)
  install_cm_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT" "$AGSBX_MITA_ETC_DIR" "$AGSBX_MITA_VAR_RUN_DIR" "$caddy_pid"

  # 1A. Platform/D-3 gates: arm64 dl -> exit 6 (amd64-only); build without xcaddy/go -> exit 6
  run agsbx_core_caddy_stage_binary "${TEST_TMPDIR}/st_arm64" 'dl' '' 'arm64'
  [ "$status" -eq 6 ]
  [[ "$output" == *'amd64'* ]]
  if ! PATH='/bin:/usr/bin' command -v xcaddy >/dev/null 2>&1; then
    PATH='/bin:/usr/bin' run agsbx_core_caddy_stage_binary "${TEST_TMPDIR}/st_build" 'build' '' 'amd64'
    [ "$status" -eq 6 ]
    [[ "$output" == *'xcaddy'* ]]
  fi

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 1B. Shared Caddy Cert E2E (`naive` + `shypt`): Caddy starts first, issues cert, Sing-box imports immutable gen1
  make_test_ca
  printf 'naive.example.test\n' > "${MOCK_STATE}/caddy_auto_cert_domain"
  printf '443:caddy:%s\n' "$caddy_pid" > "${MOCK_STATE}/caddy_tcp_listeners"
  printf '443:caddy:%s\n' "$caddy_pid" > "${MOCK_STATE}/caddy_udp_listeners"
  printf '25443:sing-box:%s\n' "$$" > "${MOCK_STATE}/singbox_udp_listeners"

  agsbx_opt_reset
  agsbx_opt_set naive 'naive.example.test'
  agsbx_opt_set shypt '25443'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Verify #23 hardened Caddyfile invariants
  grep -q 'order forward_proxy first' "${AGSBX_DIR_CONFIG}/Caddyfile"
  grep -q 'admin unix/.*|0600' "${AGSBX_DIR_CONFIG}/Caddyfile"
  grep -q 'header_up -Proxy-Authorization' "${AGSBX_DIR_CONFIG}/Caddyfile"
  grep -q 'deny 127.0.0.0/8' "${AGSBX_DIR_CONFIG}/Caddyfile"

  # Verify immutable shared Caddy certificate imported & consumed by Sing-box + all 4 Naive URIs exported
  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" C_ACT1
  local gen1 sha1
  gen1=$(agsbx_kv_get C_ACT1 'generation')
  sha1=$(agsbx_kv_get C_ACT1 'sha256')
  [ "$(agsbx_kv_get C_ACT1 'source')" = 'caddy' ]
  grep -q "${gen1}/cert.pem" "${AGSBX_DIR_CONFIG}/sing-box.json"
  grep -q '^naive+https://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^naive+quic://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^http2://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^http3://' "${AGSBX_DIR_EXPORT}/jh.txt"
  grep -q '^hysteria2://' "${AGSBX_DIR_EXPORT}/jh.txt"

  # 1C. Zero-downtime Caddy preservation on `rep` when Naive config is unchanged!
  : > "${MOCK_STATE}/systemctl.log"
  printf '25444:sing-box:%s\n' "$$" > "${MOCK_STATE}/singbox_tcp_listeners"
  agsbx_opt_reset
  agsbx_opt_set naive 'naive.example.test'
  agsbx_opt_set shypt '25443'
  agsbx_opt_set arpt '25444'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize rep
  run agsbx_engine_deploy_run rep
  [ "$status" -eq 0 ]
  ! grep -q 'agsbx-caddy.service' "${MOCK_STATE}/systemctl.log"

  # 1D. Shared cert rotation (`agsbx cert rotate`) detects renewed Caddy cert -> rotates Sing-box WITHOUT restarting Caddy!
  generate_caddy_tls_pair 'naive.example.test' "${AGSBX_DIR_CERT_CADDY}" '2002'
  : > "${MOCK_STATE}/systemctl.log"
  agsbx_opt_reset
  run agsbx_engine_cert_run rotate
  [ "$status" -eq 0 ]

  agsbx_cert_load_active "${AGSBX_DIR_CERTS}" C_ACT2
  local gen2 sha2
  gen2=$(agsbx_kv_get C_ACT2 'generation')
  sha2=$(agsbx_kv_get C_ACT2 'sha256')
  [ "$gen2" != "$gen1" ]
  [ "$sha2" != "$sha1" ]
  grep -q "${gen2}/cert.pem" "${AGSBX_DIR_CONFIG}/sing-box.json"
  ! grep -q 'agsbx-caddy.service' "${MOCK_STATE}/systemctl.log"

  PATH="$saved_path"
}

# --- Test 2: Mita / Mieru Gates, Port-Range E2E (R3-04) & Hot Reload (R3-10) (Family 25) ---

@test "P4/S4.3 Mita/Mieru: enforces systemd/residue gates, deploys UDP range with R3-04 listener check & R3-10 hot reload guard" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_cm_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT" "$AGSBX_MITA_ETC_DIR" "$AGSBX_MITA_VAR_RUN_DIR"

  local arch pkg_dir sha_340
  arch=$(agsbx_sys_detect_arch)
  pkg_dir="${TEST_TMPDIR}/mita_pkgs"
  mkdir -p "$pkg_dir"
  printf 'MITA_MOCK_PKG_VER=3.40.0\n' > "${pkg_dir}/mita_3.40.0_${arch}.deb"
  sha_340=$(agsbx_fs_sha256_file "${pkg_dir}/mita_3.40.0_${arch}.deb")
  printf '%s  mita_3.40.0_%s.deb\n' "$sha_340" "$arch" > "${pkg_dir}/mita_3.40.0_${arch}.deb.sha256.txt"

  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
hdr='' out='' url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -w|-A|-H|--connect-timeout|--max-time|--max-redirs|--proto) shift 2 ;;
    --) shift; url="\${1:-}"; break ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
case "\$url" in
  https://api.github.com/repos/enfein/mieru/releases/latest|https://api.github.com/repos/enfein/mieru/releases/tags/v3.40.0)
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cat > "\$out" <<JEOF
{
  "tag_name": "v3.40.0",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "mita_3.40.0_${arch}.deb",
      "browser_download_url": "https://github.com/enfein/mieru/releases/download/v3.40.0/mita_3.40.0_${arch}.deb",
      "digest": "sha256:${sha_340}"
    },
    {
      "name": "mita_3.40.0_${arch}.deb.sha256.txt",
      "browser_download_url": "https://github.com/enfein/mieru/releases/download/v3.40.0/mita_3.40.0_${arch}.deb.sha256.txt"
    }
  ]
}
JEOF
    printf '200'; exit 0 ;;
  https://github.com/enfein/mieru/releases/download/v3.40.0/*)
    fname="\${url##*/}"
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cp "${pkg_dir}/\${fname}" "\$out"
    printf '200'; exit 0 ;;
  *) printf '404'; exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # 2A. Platform gate: non-systemd -> exit 6 leaving zero state
  agsbx_opt_reset
  agsbx_opt_set mierupt '21000'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  AGSBX_SERVICE_BACKEND='noinit' run agsbx_engine_deploy_run install
  [ "$status" -eq 6 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]

  # 2B. Unmanaged residue refusal: pre-existing server.conf.pb -> exit 3
  printf 'unmanaged\n' > "${AGSBX_MITA_ETC_DIR}/server.conf.pb"
  run agsbx_engine_deploy_run install
  [ "$status" -eq 3 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  rm -f -- "${AGSBX_MITA_ETC_DIR}/server.conf.pb"

  # 2C. Full UDP port-range E2E deploy (`mierurange=21000-21002` + `mierutrans=udp`)
  printf '21000:mita:%s\n21001:mita:%s\n21002:mita:%s\n' "$$" "$$" "$$" > "${MOCK_STATE}/mita_udp_listeners"
  agsbx_opt_reset
  agsbx_opt_set mierurange '21000-21002'
  agsbx_opt_set mierutrans 'udp'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]

  # Verify config/mita.json (single-pass flatten), state/mita.kv, pkg cache, UFW range & mierus:// URI
  local m_flat
  m_flat=$(agsbx_json_flatten "${AGSBX_DIR_CONFIG}/mita.json")
  printf '%s\n' "$m_flat" | LC_ALL=C awk -F'\t' '
    $1 == "/portBindings/0/portRange" && $3 == "21000-21002" { ok_r = 1 }
    $1 == "/portBindings/0/protocol" && $3 == "UDP" { ok_p = 1 }
    END { exit (ok_r && ok_p) ? 0 : 1 }
  '
  agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" MST 'mita_state' 1
  [ "$(agsbx_kv_get MST 'managed')" = 'yes' ]
  [ "$(agsbx_kv_get MST 'installed_ver')" = '3.40.0' ]
  [ "$(agsbx_kv_get MST 'created_user')" = 'yes' ]
  [ "$(agsbx_kv_get MST 'created_group')" = 'yes' ]
  [ -f "${AGSBX_DIR_MITA_PKG_CACHE}/mita_3.40.0.deb" ]
  [ -f "${AGSBX_DIR_MITA_PKG_CACHE}/mita_3.40.0.deb.sha256" ]
  grep -q '21000:21002/udp' "${MOCK_STATE}/ufw.log"
  grep -q '^mierus://.*port=21000-21002&protocol=UDP&traffic-pattern=CAEQABoGCAEQABgB' "${AGSBX_DIR_EXPORT}/jh.txt"

  # 2D. R3-04 Disk-state listener check: missing middle port 21001 fails closed!
  printf '21000:mita:%s\n21002:mita:%s\n' "$$" "$$" > "${MOCK_STATE}/mita_udp_listeners"
  run agsbx_core_mita_health "${AGSBX_DIR_CONFIG}/mita.json"
  [ "$status" -ne 0 ]
  printf '21000:mita:%s\n21001:mita:%s\n21002:mita:%s\n' "$$" "$$" "$$" > "${MOCK_STATE}/mita_udp_listeners"
  run agsbx_core_mita_health "${AGSBX_DIR_CONFIG}/mita.json"
  [ "$status" -eq 0 ]

  # 2E. R3-10 Hot reload diff gate: reject portBindings & egress changes (exit 3), allow users-only change (exit 0)
  cp -- "${AGSBX_DIR_CONFIG}/mita.json" "${TEST_TMPDIR}/mita.orig.json"
  sed 's/21000-21002/21010-21012/' "${TEST_TMPDIR}/mita.orig.json" > "${AGSBX_DIR_CONFIG}/mita.json"
  run agsbx_core_mita_reload "${AGSBX_DIR_CONFIG}/mita.json"
  [ "$status" -eq 3 ]

  sed 's/"loggingLevel": "INFO"/"egress": {"proxies": []}, "loggingLevel": "INFO"/' "${TEST_TMPDIR}/mita.orig.json" > "${AGSBX_DIR_CONFIG}/mita.json"
  run agsbx_core_mita_reload "${AGSBX_DIR_CONFIG}/mita.json"
  [ "$status" -eq 3 ]

  sed 's/"password": "[^"]*"/"password": "rotated-safe-pass-2026"/' "${TEST_TMPDIR}/mita.orig.json" > "${AGSBX_DIR_CONFIG}/mita.json"
  run agsbx_core_mita_reload "${AGSBX_DIR_CONFIG}/mita.json"
  [ "$status" -eq 0 ]
  grep -q '^reload$' "${MOCK_STATE}/mita.reload.log"

  PATH="$saved_path"
}

# --- Test 3: Mita `upm` (R3-11/R3-12/Boundary #12/Health Rollback) & VPS-01/VPS-02 Uninstall/Reinstall ---

@test "P4/S4.3 Mita upm & uninstall: enforces R3-11/R3-12/Boundary #12, rolls back exit 4 on health failure, and retries VPS-01/VPS-02 purge cleanly" {
  if [ "$(id -u)" -ne 0 ]; then
    skip "requires root inside Linux CI container"
  fi
  load_all_modules
  install_cm_host_mocks "$$" "$AGSBX_SYSTEMD_UNIT_DIR" "$AGSBX_ROOT" "$AGSBX_MITA_ETC_DIR" "$AGSBX_MITA_VAR_RUN_DIR"

  local arch pkg_dir v sha_340 sha_341 sha_342
  arch=$(agsbx_sys_detect_arch)
  pkg_dir="${TEST_TMPDIR}/mita_upm_pkgs"
  mkdir -p "$pkg_dir"
  for v in 3.40.0 3.41.0 3.42.0; do
    printf 'MITA_MOCK_PKG_VER=%s\n' "$v" > "${pkg_dir}/mita_${v}_${arch}.deb"
  done
  sha_340=$(agsbx_fs_sha256_file "${pkg_dir}/mita_3.40.0_${arch}.deb")
  sha_341=$(agsbx_fs_sha256_file "${pkg_dir}/mita_3.41.0_${arch}.deb")
  sha_342=$(agsbx_fs_sha256_file "${pkg_dir}/mita_3.42.0_${arch}.deb")
  printf '%s  mita_3.40.0_%s.deb\n' "$sha_340" "$arch" > "${pkg_dir}/mita_3.40.0_${arch}.deb.sha256.txt"
  printf '%s  mita_3.41.0_%s.deb\n' "$sha_341" "$arch" > "${pkg_dir}/mita_3.41.0_${arch}.deb.sha256.txt"
  printf '%s  mita_3.42.0_%s.deb\n' "$sha_342" "$arch" > "${pkg_dir}/mita_3.42.0_${arch}.deb.sha256.txt"

  printf 'yes\n' > "${MOCK_STATE}/allow_v340_tag"
  cat > "${MOCK_BIN}/curl" <<EOF
#!/usr/bin/env bash
hdr='' out='' url=''
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -D) hdr="\$2"; shift 2 ;;
    -o) out="\$2"; shift 2 ;;
    -w|-A|-H|--connect-timeout|--max-time|--max-redirs|--proto) shift 2 ;;
    --) shift; url="\${1:-}"; break ;;
    https://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
emit_m() {
  local v="\$1" sha="\$2"
  printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
  cat > "\$out" <<JEOF
{
  "tag_name": "v\${v}",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "mita_\${v}_${arch}.deb",
      "browser_download_url": "https://github.com/enfein/mieru/releases/download/v\${v}/mita_\${v}_${arch}.deb",
      "digest": "sha256:\${sha}"
    },
    {
      "name": "mita_\${v}_${arch}.deb.sha256.txt",
      "browser_download_url": "https://github.com/enfein/mieru/releases/download/v\${v}/mita_\${v}_${arch}.deb.sha256.txt"
    }
  ]
}
JEOF
  printf '200'; exit 0
}
case "\$url" in
  https://api.github.com/repos/enfein/mieru/releases/latest) emit_m 3.40.0 "${sha_340}" ;;
  https://api.github.com/repos/enfein/mieru/releases/tags/v3.40.0)
    [ "\$(cat "${MOCK_STATE}/allow_v340_tag")" = 'yes' ] && emit_m 3.40.0 "${sha_340}"
    printf '404'; exit 0 ;;
  https://api.github.com/repos/enfein/mieru/releases/tags/v3.41.0) emit_m 3.41.0 "${sha_341}" ;;
  https://api.github.com/repos/enfein/mieru/releases/tags/v3.42.0) emit_m 3.42.0 "${sha_342}" ;;
  https://github.com/enfein/mieru/releases/download/*)
    printf 'DL %s\n' "\$url" >> "${MOCK_STATE}/asset_dl.log"
    fname="\${url##*/}"
    printf 'HTTP/2 200\r\n\r\n' > "\$hdr"
    cp "${pkg_dir}/\${fname}" "\$out"
    printf '200'; exit 0 ;;
  *) printf '404'; exit 0 ;;
esac
EOF
  chmod 0755 "${MOCK_BIN}/curl"

  local saved_path="$PATH"
  PATH="${MOCK_BIN}:${PATH}"

  # Initial Mita 3.40.0 TCP deploy on port 21050
  printf '21050:mita:%s\n' "$$" > "${MOCK_STATE}/mita_tcp_listeners"
  agsbx_opt_reset
  agsbx_opt_set mierupt '21050'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]
  [ "$(agsbx_core_mita_installed_version deb)" = '3.40.0' ]

  # 3A. R3-11: RPC NOT RUNNING must map to IDLE (rc=1, never RUNNING); UNKNOWN aborts upm (exit 3) BEFORE download!
  printf 'The mita server is NOT RUNNING.\n' > "${MOCK_STATE}/mita.rpc_force"
  run agsbx_core_mita_rpc_status
  [ "$status" -eq 1 ]
  [ "$output" = 'IDLE' ]
  printf 'UNKNOWN_FAIL\n' > "${MOCK_STATE}/mita.rpc_force"
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core upm '3.41.0'
  [ "$status" -eq 3 ]
  [ ! -s "${MOCK_STATE}/asset_dl.log" ]
  rm -f -- "${MOCK_STATE}/mita.rpc_force"

  # 3B. Boundary #12: missing local rollback pkg + unavailable upstream rollback tag -> aborts exit 3 BEFORE downloading 3.41.0!
  mv -- "${AGSBX_DIR_MITA_PKG_CACHE}/mita_3.40.0.deb" "${TEST_TMPDIR}/saved_340.deb"
  printf 'no\n' > "${MOCK_STATE}/allow_v340_tag"
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core upm '3.41.0'
  [ "$status" -eq 3 ]
  ! grep -q '3.41.0' "${MOCK_STATE}/asset_dl.log"
  mv -- "${TEST_TMPDIR}/saved_340.deb" "${AGSBX_DIR_MITA_PKG_CACHE}/mita_3.40.0.deb"
  printf 'yes\n' > "${MOCK_STATE}/allow_v340_tag"

  # 3C. R3-12 direction guard (downgrade exit 2, same version idempotent exit 0; ZERO download)
  : > "${MOCK_STATE}/asset_dl.log"
  run agsbx_engine_upgrade_core upm '3.39.0'
  [ "$status" -eq 2 ]
  run agsbx_engine_upgrade_core upm '3.40.0'
  [ "$status" -eq 0 ]
  [ ! -s "${MOCK_STATE}/asset_dl.log" ]

  # 3D. Clean upgrade 3.40.0 -> 3.41.0 commits & finalizes (run/tx/ empty, 3.41.0 cached)
  run agsbx_engine_upgrade_core upm '3.41.0'
  [ "$status" -eq 0 ]
  agsbx_tx_scan_leftovers
  [ "$(agsbx_core_mita_installed_version deb)" = '3.41.0' ]
  [ -f "${AGSBX_DIR_MITA_PKG_CACHE}/mita_3.41.0.deb" ]

  # 3E. Stage 5 health failure on 3.42.0 rolls back cleanly (exit 4) back to 3.41.0!
  printf '3.42.0\n' > "${MOCK_STATE}/mita_drop_listener_ver"
  run agsbx_engine_upgrade_core upm '3.42.0'
  [ "$status" -eq 4 ]
  agsbx_tx_scan_leftovers
  [ "$(agsbx_core_mita_installed_version deb)" = '3.41.0' ]
  rm -f -- "${MOCK_STATE}/mita_drop_listener_ver"

  # 3F. VPS-01/VPS-02 Uninstall failure preserves ownership (cleanup_pending=yes) & logs error; retry cleans residue + user/group
  : > "${MOCK_STATE}/dpkg_purge_fail"
  run agsbx_engine_uninstall_run clear-deploy
  [ "$status" -ne 0 ]
  [ -f "${AGSBX_FILE_INSTALL_JSON}" ]
  [ -f "${AGSBX_FILE_STATE_MITA}" ]
  agsbx_kv_load "${AGSBX_FILE_STATE_MITA}" MST_FAIL 'mita_state' 1
  [ "$(agsbx_kv_get MST_FAIL 'cleanup_pending')" = 'yes' ]
  grep -q 'simulated postrm failure' "${AGSBX_DIR_LOGS}/mita-pkg.log"

  rm -f -- "${MOCK_STATE}/dpkg_purge_fail"
  run agsbx_engine_uninstall_run clear-deploy
  [ "$status" -eq 0 ]
  [ ! -e "${AGSBX_FILE_INSTALL_JSON}" ]
  [ ! -e "${AGSBX_FILE_STATE_MITA}" ]
  [ ! -e "${AGSBX_MITA_ETC_DIR}/server.conf.pb" ]
  [ ! -e "${AGSBX_MITA_VAR_RUN_DIR}/mita.sock" ]
  grep -q 'userdel mita' "${MOCK_STATE}/acct.log"
  grep -q 'groupdel mita' "${MOCK_STATE}/acct.log"

  # 3G. Clean same-host reinstall succeeds after VPS-01/VPS-02 cleanup
  agsbx_opt_reset
  agsbx_opt_set mierupt '21050'
  agsbx_opt_set showlinks 'n'
  agsbx_spec_normalize install
  run agsbx_engine_deploy_run install
  [ "$status" -eq 0 ]
  [ "$(agsbx_core_mita_installed_version deb)" = '3.40.0' ]

  PATH="$saved_path"
}
