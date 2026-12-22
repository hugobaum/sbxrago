# Airgosbx dev2 — L0 Canonical Paths (zero I/O, zero side effects)

[ -n "${_AGSBX_MOD_CORE_PATHS_LOADED:-}" ] && return 0
_AGSBX_MOD_CORE_PATHS_LOADED=1

agsbx_paths_init() {
  local root_override="${1:-}"
  local home_dir="${HOME:-/root}"

  # Trim trailing slashes except bare /
  while [ "${#home_dir}" -gt 1 ] && [ "${home_dir%/}" != "$home_dir" ]; do
    home_dir="${home_dir%/}"
  done

  AGSBX_HOME="$home_dir"
  if [ -n "$root_override" ]; then
    AGSBX_ROOT="$root_override"
  else
    AGSBX_ROOT="${AGSBX_HOME}/agsbx"
  fi
  while [ "${#AGSBX_ROOT}" -gt 1 ] && [ "${AGSBX_ROOT%/}" != "$AGSBX_ROOT" ]; do
    AGSBX_ROOT="${AGSBX_ROOT%/}"
  done

  # External paths outside removable root
  AGSBX_LAUNCHER_PATH="${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}"
  AGSBX_LOCK_FILE="${AGSBX_LOCK_FILE:-${AGSBX_HOME}/.agsbx-operation.lock}"
  AGSBX_WEBSBX_DIR="${AGSBX_WEBSBX_DIR:-${AGSBX_HOME}/websbx}"

  # 11 top-level managed directories (app/ implementation_private; 10 shared_data)
  AGSBX_DIR_APP="${AGSBX_ROOT}/app"
  AGSBX_DIR_META="${AGSBX_ROOT}/meta"
  AGSBX_DIR_BIN="${AGSBX_ROOT}/bin"
  AGSBX_DIR_CONFIG="${AGSBX_ROOT}/config"
  AGSBX_DIR_SECRETS="${AGSBX_ROOT}/secrets"
  AGSBX_DIR_CERTS="${AGSBX_ROOT}/certs"
  AGSBX_DIR_STATE="${AGSBX_ROOT}/state"
  AGSBX_DIR_SUB="${AGSBX_ROOT}/sub"
  AGSBX_DIR_EXPORT="${AGSBX_ROOT}/export"
  AGSBX_DIR_RUN="${AGSBX_ROOT}/run"
  AGSBX_DIR_LOGS="${AGSBX_ROOT}/logs"

  # App bundle paths (dev2 private)
  AGSBX_DIR_APP_RELEASES="${AGSBX_DIR_APP}/releases"
  AGSBX_FILE_APP_CURRENT="${AGSBX_DIR_APP}/current.kv"
  AGSBX_FILE_APP_PENDING="${AGSBX_DIR_APP}/pending-switch.kv"

  # Meta commit point & diagnostic files
  AGSBX_FILE_INSTALL_JSON="${AGSBX_DIR_META}/install.json"
  AGSBX_FILE_VERSION_KV="${AGSBX_DIR_META}/version.kv"
  AGSBX_FILE_OPERATION_KV="${AGSBX_DIR_META}/operation.kv"

  # Certs immutable generations & CA homes
  AGSBX_DIR_CERT_RELEASES="${AGSBX_DIR_CERTS}/releases"
  AGSBX_FILE_CERT_ACTIVE="${AGSBX_DIR_CERTS}/active.kv"
  AGSBX_DIR_CERT_ACME="${AGSBX_DIR_CERTS}/acme"
  AGSBX_DIR_CERT_ACME_CLIENT="${AGSBX_DIR_CERT_ACME}/client"
  AGSBX_FILE_CERT_ACME_KV="${AGSBX_DIR_CERT_ACME}/client.kv"
  AGSBX_DIR_CERT_ACME_HOME="${AGSBX_DIR_CERT_ACME}/home"
  AGSBX_DIR_CERT_EXTERNAL="${AGSBX_DIR_CERTS}/external"
  AGSBX_FILE_CERT_EXTERNAL_KV="${AGSBX_DIR_CERT_EXTERNAL}/source.kv"
  AGSBX_DIR_CERT_CADDY="${AGSBX_DIR_CERTS}/caddy"

  # State files & independent host tuning state
  AGSBX_FILE_STATE_PORTS="${AGSBX_DIR_STATE}/ports.kv"
  AGSBX_FILE_STATE_DEPLOY="${AGSBX_DIR_STATE}/deployment.kv"
  AGSBX_FILE_STATE_PATHS="${AGSBX_DIR_STATE}/transport-paths.kv"
  AGSBX_DIR_SECONDARY="${AGSBX_DIR_STATE}/secondary"
  AGSBX_FILE_SECONDARY_INDEX="${AGSBX_DIR_SECONDARY}/index.kv"
  AGSBX_DIR_IP_POLICY="${AGSBX_DIR_STATE}/ip-policy"
  AGSBX_FILE_STATE_FIREWALL="${AGSBX_DIR_STATE}/firewall.kv"
  AGSBX_FILE_STATE_MITA="${AGSBX_DIR_STATE}/mita.kv"
  AGSBX_DIR_MITA_PKG_CACHE="${AGSBX_DIR_STATE}/mita-pkg"
  AGSBX_FILE_STATE_CADDY="${AGSBX_DIR_STATE}/caddy.kv"
  AGSBX_FILE_STATE_ARGO="${AGSBX_DIR_STATE}/argo.kv"
  AGSBX_DIR_SYS_TUNING="${AGSBX_DIR_STATE}/sys-tuning"
  AGSBX_FILE_SYS_TUNING_STATE="${AGSBX_DIR_SYS_TUNING}/state.kv"
  AGSBX_FILE_PKG_BOOTSTRAP="${AGSBX_DIR_STATE}/pkg-bootstrap.kv"

  # Secret file shortcuts for P4+ domain modules
  AGSBX_FILE_SECRET_WARP="${AGSBX_DIR_SECRETS}/warp.kv"
  AGSBX_FILE_SECRET_NAIVE="${AGSBX_DIR_SECRETS}/naive.kv"
  AGSBX_FILE_SECRET_NAIVE_SIDECAR="${AGSBX_DIR_SECRETS}/naive-sidecar.kv"
  AGSBX_FILE_SECRET_MIERU="${AGSBX_DIR_SECRETS}/mieru.kv"
  AGSBX_FILE_SECRET_ARGO_TOKEN="${AGSBX_DIR_SECRETS}/argo.token"
  AGSBX_FILE_SECRET_SUB_PASS="${AGSBX_DIR_SECRETS}/sub.pass"
  AGSBX_FILE_SECRET_SEC_BRIDGES="${AGSBX_DIR_SECRETS}/secondary-bridges.kv"

  # Subscription & runtime paths
  AGSBX_FILE_SUB_CONFIG="${AGSBX_DIR_SUB}/config.kv"
  AGSBX_FILE_SUB_PENDING="${AGSBX_DIR_SUB}/pending.kv"
  AGSBX_FILE_SUB_HTTPD="${AGSBX_DIR_SUB}/httpd.conf"
  AGSBX_DIR_SUB_PLAIN="${AGSBX_DIR_SUB}/plain"
  AGSBX_FILE_SUB_GATEWAY="${AGSBX_DIR_SUB}/gateway.sh"
  AGSBX_FILE_SUB_START="${AGSBX_DIR_SUB}/http-start.sh"

  AGSBX_FILE_CADDY_ADMIN_SOCK="${AGSBX_DIR_RUN}/caddy-admin.sock"
  AGSBX_DIR_PIDS="${AGSBX_DIR_RUN}/pids"
  AGSBX_DIR_TX="${AGSBX_DIR_RUN}/tx"

  return 0
}

# Strict b1.kv..b16.kv path resolver (rejects b0, b17, b1-note, etc.)
agsbx_path_secondary_group_file() {
  local idx="${1:-}"
  local re='^([1-9]|1[0-6])$'
  if ! [[ "$idx" =~ $re ]]; then
    return 1
  fi
  printf '%s/b%s.kv\n' "${AGSBX_DIR_SECONDARY:?}" "$idx"
}

# Strict immutable certificate generation directory resolver
agsbx_path_cert_release_dir() {
  local gen_id="${1:-}"
  local re='^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'
  if ! [[ "$gen_id" =~ $re ]]; then
    return 1
  fi
  printf '%s/%s\n' "${AGSBX_DIR_CERT_RELEASES:?}" "$gen_id"
}

# Strict dev2 app release directory resolver (prevents arbitrary path injection)
agsbx_path_app_release_dir() {
  local rel_id="${1:-}"
  local re='^v2\.[0-9]+\.[0-9]+-[0-9]{6}(\.[1-9][0-9]*)?-[0-9a-f]{7,12}$'
  if ! [[ "$rel_id" =~ $re ]]; then
    return 1
  fi
  printf '%s/%s\n' "${AGSBX_DIR_APP_RELEASES:?}" "$rel_id"
}

agsbx_paths_init "${AGSBX_ROOT:-}"
