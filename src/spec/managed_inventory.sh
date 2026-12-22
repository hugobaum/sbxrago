# Airgosbx dev2 — L3 Single Authoritative Managed Path & Type Inventory
# Serves creation, pre-write type gating (R3-24), ownership checks, rep rollback preservation (#22),
# Clear Deployment (retains app/, launcher, state/sys-tuning/), Full Uninstall, and Mita cleanup (VPS-02).
# Pure metadata only — zero disk I/O.

[ -n "${_AGSBX_MOD_SPEC_MANAGED_INVENTORY_LOADED:-}" ] && return 0
_AGSBX_MOD_SPEC_MANAGED_INVENTORY_LOADED=1

# Format: <relpath_under_root>\t<type:dir|file|socket>\t<mode>\t<scope>\t<keep_on_clear>\t<keep_on_rep_rollback>
agsbx_inv_list_root_dirs() {
  cat <<'EOF_ROOT_DIRS'
app	dir	0700	implementation_private	yes	yes
meta	dir	0700	shared_data	no	no
bin	dir	0700	shared_data	no	no
config	dir	0700	shared_data	no	no
secrets	dir	0700	shared_data	no	no
certs	dir	0700	shared_data	no	no
state	dir	0700	shared_data	no	no
sub	dir	0700	shared_data	no	no
export	dir	0700	shared_data	no	no
run	dir	0700	shared_data	no	no
logs	dir	0700	shared_data	no	yes
EOF_ROOT_DIRS
}

# Static entries directly under $AGSBX_ROOT (dynamic patterns handled in agsbx_inv_classify_path)
agsbx_inv_list_static_entries() {
  cat <<'EOF_STATIC_INV'
app	dir	0700	implementation_private	yes	yes
app/current.kv	file	0600	implementation_private	yes	yes
app/pending-switch.kv	file	0600	implementation_private	yes	yes
app/releases	dir	0700	implementation_private	yes	yes
meta	dir	0700	shared_data	no	no
meta/install.json	file	0600	shared_data	no	no
meta/version.kv	file	0600	shared_data	no	no
meta/operation.kv	file	0600	shared_data	no	no
bin	dir	0700	shared_data	no	no
bin/xray	file	0700	shared_data	no	no
bin/sing-box	file	0700	shared_data	no	no
bin/caddy	file	0700	shared_data	no	no
bin/cloudflared	file	0700	shared_data	no	no
config	dir	0700	shared_data	no	no
config/xray.json	file	0600	shared_data	no	no
config/sing-box.json	file	0600	shared_data	no	no
config/Caddyfile	file	0600	shared_data	no	no
config/mita.json	file	0600	shared_data	no	no
secrets	dir	0700	shared_data	no	no
secrets/uuid	file	0600	shared_data	no	no
secrets/obfs_pass	file	0600	shared_data	no	no
secrets/ss2022.kv	file	0600	shared_data	no	no
secrets/socks.kv	file	0600	shared_data	no	no
secrets/naive.kv	file	0600	shared_data	no	no
secrets/naive-sidecar.kv	file	0600	shared_data	no	no
secrets/mieru.kv	file	0600	shared_data	no	no
secrets/argo.token	file	0600	shared_data	no	no
secrets/sub.pass	file	0600	shared_data	no	no
secrets/reality-xray.kv	file	0600	shared_data	no	no
secrets/reality-singbox.kv	file	0600	shared_data	no	no
secrets/vlessenc-xray.kv	file	0600	shared_data	no	no
secrets/secondary-bridges.kv	file	0600	shared_data	no	no
secrets/warp.kv	file	0600	shared_data	no	no
secrets/xray-profiles	dir	0700	shared_data	no	no
certs	dir	0700	shared_data	no	no
certs/releases	dir	0700	shared_data	no	no
certs/active.kv	file	0600	shared_data	no	no
certs/acme	dir	0700	shared_data	no	yes
certs/acme/client	dir	0700	shared_data	no	yes
certs/acme/client.kv	file	0600	shared_data	no	yes
certs/acme/home	dir	0700	shared_data	no	yes
certs/external	dir	0700	shared_data	no	no
certs/external/source.kv	file	0600	shared_data	no	no
certs/caddy	dir	0700	shared_data	no	yes
state	dir	0700	shared_data	no	no
state/ports.kv	file	0600	shared_data	no	no
state/deployment.kv	file	0600	shared_data	no	no
state/transport-paths.kv	file	0600	shared_data	no	no
state/secondary	dir	0700	shared_data	no	no
state/secondary/index.kv	file	0600	shared_data	no	no
state/ip-policy	dir	0700	shared_data	no	no
state/firewall.kv	file	0600	shared_data	no	no
state/mita.kv	file	0600	shared_data	no	no
state/mita-pkg	dir	0700	shared_data	no	yes
state/caddy.kv	file	0600	shared_data	no	no
state/argo.kv	file	0600	shared_data	no	no
state/sys-tuning	dir	0700	shared_data	yes	yes
state/sys-tuning/state.kv	file	0600	shared_data	yes	yes
state/pkg-bootstrap.kv	file	0600	shared_data	no	yes
sub	dir	0700	shared_data	no	no
sub/config.kv	file	0600	shared_data	no	no
sub/pending.kv	file	0600	shared_data	no	no
sub/httpd.conf	file	0600	shared_data	no	no
sub/plain	dir	0700	shared_data	no	no
sub/gateway.sh	file	0700	shared_data	no	no
sub/http-start.sh	file	0700	shared_data	no	no
export	dir	0700	shared_data	no	no
export/jh.txt	file	0600	shared_data	no	no
export/clmi.yaml	file	0600	shared_data	no	no
export/xdns-client.json	file	0600	shared_data	no	no
export/xicmp-client.json	file	0600	shared_data	no	no
export/xdrive-client.json	file	0600	shared_data	no	no
run	dir	0700	shared_data	no	no
run/caddy-admin.sock	socket	0600	shared_data	no	no
run/pids	dir	0700	shared_data	no	no
run/tx	dir	0700	shared_data	no	no
logs	dir	0700	shared_data	no	yes
EOF_STATIC_INV
}

# Single authoritative Mita system resource manifest (VPS-01, VPS-02)
# Format: <resource_kind>\t<path_or_name>\t<type>\t<notes>
agsbx_inv_list_mita_resources() {
  cat <<'EOF_MITA_RES'
package	mita	pkg	deb_or_rpm
service	mita.service	unit	systemd
config_file	/etc/mita/agsbx-secondary.conf	file	managed_secondary_conf
runtime_residue	/var/run/mita/mita.sock	socket_or_file	clean_when_stopped_no_symlink
runtime_residue	/var/run/mita.sock	socket_or_file	legacy_compat_clean_when_stopped
runtime_residue	/var/lib/mita/metrics.pb	file	clean_when_stopped_no_symlink
empty_dir	/var/run/mita	dir	rmdir_only_if_empty
empty_dir	/var/lib/mita	dir	rmdir_only_if_empty
empty_dir	/etc/mita	dir	rmdir_only_if_empty
user	mita	account	remove_only_if_created_by_agsbx
group	mita	group	remove_only_if_created_by_agsbx
EOF_MITA_RES
}

# Classify any absolute path against the strict managed allowlist.
# Prints: "<type>\t<scope>\t<keep_on_clear>\t<keep_on_rep_rollback>" and returns 0 if managed;
# Returns 1 for any unknown/unmanaged path (must be preserved during uninstall).
agsbx_inv_classify_path() {
  local abs_path="${1:-}"
  local root="${AGSBX_ROOT:-/root/agsbx}"
  local rel line e_path e_type e_mode e_scope e_clear e_rep
  local re_sec_file='^state/secondary/b([1-9]|1[0-6])\.kv$'
  local re_cert_dir='^certs/releases/[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$'
  local re_cert_file='^certs/releases/[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}/(cert\.pem|private\.key|meta\.kv)$'
  local re_app_rel='^app/releases/v2\.[0-9]+\.[0-9]+-[0-9]{6}(\.[1-9][0-9]*)?-[0-9a-f]{7,12}(/.*)?$'
  local re_tx='^run/tx/[0-9]{8}T[0-9]{6}Z-[a-z0-9-]{4,32}(/.*)?$'
  local re_pid='^run/pids/(xray|singbox|caddy|cloudflared|sub_httpd)\.(pid|svc)$'
  local re_prof='^secrets/xray-profiles/(vlpt|xhpt|xhypt|vxpt|vwpt|vmpt|xvcdnpt|xvargopt)\.kv$'
  local re_log='^logs/[a-z0-9_.-]+\.log$'
  local re_sub_plain='^sub/plain/[A-Za-z0-9_-]{16,128}(/(jh\.txt|jhsub\.txt|jhsub\.txt\.sha256|clmi\.yaml|clmi\.yaml\.sha256|password\.sha256|\.complete))?$'
  local re_tuning='^state/sys-tuning/[a-z0-9_.-]+\.(kv|conf)$'
  local re_ippol='^state/ip-policy/[a-z0-9_.-]+\.(kv|conf|bak)$'
  local re_mita_pkg='^state/mita-pkg/mita[_-][0-9A-Za-z._-]+\.(deb|rpm|sha256)$'

  agsbx_fs_is_safe_abs_path "$abs_path" || return 1
  while [ "${#abs_path}" -gt 1 ] && [ "${abs_path%/}" != "$abs_path" ]; do
    abs_path="${abs_path%/}"
  done

  # External paths
  if [ "$abs_path" = "${AGSBX_LAUNCHER_PATH:-/usr/local/bin/agsbx}" ]; then
    printf 'file\texternal\tyes\tyes\n'; return 0
  fi
  if [ "$abs_path" = "${AGSBX_LOCK_FILE:-${HOME:-/root}/.agsbx-operation.lock}" ]; then
    printf 'file\texternal\tyes\tyes\n'; return 0
  fi
  if [ "$abs_path" = "${AGSBX_WEBSBX_DIR:-${HOME:-/root}/websbx}" ]; then
    printf 'dir\texternal\tno\tno\n'; return 0
  fi
  if [ "$abs_path" = "$root" ]; then
    printf 'dir\tshared_data\tyes\tyes\n'; return 0
  fi

  case "$abs_path" in
    "${root}/"*) rel="${abs_path#"$root"/}" ;;
    *) return 1 ;;
  esac

  # 1. Exact static allowlist lookup
  while IFS='	' read -r e_path e_type e_mode e_scope e_clear e_rep; do
    if [ "$e_path" = "$rel" ]; then
      printf '%s\t%s\t%s\t%s\n' "$e_type" "$e_scope" "$e_clear" "$e_rep"
      return 0
    fi
  done <<EOF_INV_LOOKUP
$(agsbx_inv_list_static_entries)
EOF_INV_LOOKUP

  # 2. Strict dynamic subpaths (rejects b1-note.kv, arbitrary files, etc.)
  if [[ "$rel" =~ $re_sec_file ]]; then
    printf 'file\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_cert_dir ]]; then
    printf 'dir\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_cert_file ]]; then
    printf 'file\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_app_rel ]]; then
    printf 'any\timplementation_private\tyes\tyes\n'; return 0
  fi
  if [[ "$rel" =~ $re_tx ]]; then
    printf 'any\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_pid ]]; then
    printf 'file\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_prof ]]; then
    printf 'file\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_log ]]; then
    printf 'file\tshared_data\tno\tyes\n'; return 0
  fi
  if [[ "$rel" =~ $re_sub_plain ]]; then
    case "$rel" in
      *.txt|*.yaml|*.sha256|*/.complete) printf 'file\tshared_data\tno\tno\n' ;;
      *)                                 printf 'dir\tshared_data\tno\tno\n' ;;
    esac
    return 0
  fi
  if [[ "$rel" =~ $re_tuning ]]; then
    printf 'file\tshared_data\tyes\tyes\n'; return 0
  fi
  if [[ "$rel" =~ $re_ippol ]]; then
    printf 'file\tshared_data\tno\tno\n'; return 0
  fi
  if [[ "$rel" =~ $re_mita_pkg ]]; then
    printf 'file\tshared_data\tno\tyes\n'; return 0
  fi
  case "$rel" in
    certs/acme/*|certs/caddy/*)
      printf 'any\tshared_data\tno\tyes\n'; return 0
      ;;
  esac

  return 1
}

agsbx_inv_is_managed_path() {
  agsbx_inv_classify_path "${1:-}" >/dev/null
}

agsbx_inv_expected_type() {
  local info
  info=$(agsbx_inv_classify_path "${1:-}") || return 1
  printf '%s\n' "${info%%	*}"
}

agsbx_inv_keep_on_clear_deploy() {
  local info rest keep_clear
  info=$(agsbx_inv_classify_path "${1:-}") || return 1
  rest="${info#*	}"
  rest="${rest#*	}"
  keep_clear="${rest%%	*}"
  [ "$keep_clear" = 'yes' ]
}
