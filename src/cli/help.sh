# Airgosbx dev2 — L6 Version, Help, Commands & Variable Reference (lockless, non-root safe)

[ -n "${_AGSBX_MOD_CLI_HELP_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_HELP_LOADED=1

agsbx_cli_version() {
  printf 'Airgosbx %s (contract=%s, impl=%s)\n' \
    "${AGSBX_VERSION:-v2.0.0 (261225.10)}" \
    "${AGSBX_CONTRACT_VERSION:-2.0.0}" \
    "${AGSBX_IMPLEMENTATION:-dev2-shell}"
}

agsbx_cli_help() {
  agsbx_cli_version
  cat <<'EOF_HELP'

Usage:
  agsbx                         Open interactive 6-item menu (TTY) or redacted status/usage (non-TTY)
  agsbx <command> [args...]     Run a specific subcommand directly (bypasses TUI)
  <vars...> agsbx install       Deploy protocols non-interactively with explicit variables
  <vars...> agsbx rep           Rebuild proxy configuration with explicit variables

Core Commands:
  status                        Redacted summary, single-pass /proc+ss stats, PQC & Mita RPC status
  list [basic|full|net] [--redact] [--format=text|json]
                                Show committed nodes and links (read-only)
  export [--format=uri|clash|json|all] [--out=<dir>] [--include-storage-secrets]
                                Export committed client configs (read-only)
  install | rep                 Deploy or rebuild protocols (full 19 protocols, 4 cores)
  cert [status|reload|rotate|rollback]
                                Manage existing certificates (v2.0.0: same-source, same-SNI)
  restore-ip                    Restore managed IP stack policy (equivalent to `ipv= agsbx`)
  start|stop|restart|reload [all|xray|sb|caddy|mita|cloudflared|sub_httpd]
  res                           Restart proxy services and Argo tunnel
  upx|ups|upm|downx|downs [ver] Upgrade or downgrade Xray, Sing-box, or Mita core
  update | upacme               Update Airgosbx app bundle or local acme.sh client
  check [basic|local|full]      Read-only environment & PQC check (default: local, zero external net)
  doctor [local|full]           Prioritized diagnostics, tx recovery lead-in & confirmed fixes
  tune <status|apply|restore> [net|journald|all]
                                Standalone host network/journald tuning
  clear-deploy                  Remove managed proxies (incl. Caddy), keep app/ & sys-tuning
  del                           Full uninstall: restore untouched tuning, remove proxies & app/
  tx <status|recover>           Inspect or recover unfinished deployment transactions
  version | help | vars | cmds | schema --json

Exit Codes:
  0 OK  1 Runtime/Post-commit pending  2 Input/Mutex  3 Preflight/Conflict
  4 Rolled back cleanly  5 Partial rollback  6 Platform/Deferred v2.0.0  7 Pre-cutover tempfail
EOF_HELP
}

agsbx_cli_cmds() {
  cat <<'EOF_CMDS'
status       Redacted host, core, traffic, cert, subscription & tuning summary
list         Show committed node links (basic|full|net, --redact, --format=text|json)
export       Export committed URI / Mihomo YAML / client JSON
install      Initial protocol deployment
rep          Rebuild protocol configuration
restore-ip   Restore managed IP stack policy only
cert         Certificate maintenance (status|reload|rotate|rollback)
start        Start core(s)
stop         Stop core(s)
restart      Restart core(s)
reload       Reload core config(s)
res          Restart proxy services and tunnel
upx          Upgrade Xray-core
ups          Upgrade Sing-box
upm          Upgrade Mita
downx        Downgrade Xray-core (target version required)
downs        Downgrade Sing-box (target version required)
update       Update Airgosbx dev2 app bundle (keeps proxy deployment untouched)
upacme       Update managed local acme.sh client
check        Read-only environment/PQC/health check (default: local, zero external net)
doctor       Prioritized diagnostics, unfinished tx recovery & confirmed fixes
tune         Standalone host sysctl/journald tuning (status|apply|restore)
clear-deploy Clear proxy deployment (incl. Caddy); keep app/, launcher & sys-tuning
del          Full uninstall (restore untouched tuning, remove proxies, app/ & launcher)
tx           Inspect or recover deployment transaction state (status|recover)
schema       Print machine-readable contract JSON (`agsbx schema --json`)
version      Print Airgosbx full 3-segment version
vars         Print public variable reference
cmds         Print this command list
help         Print full help
EOF_CMDS
}

agsbx_cli_vars() {
  cat <<'EOF_VARS'
Protocol Entry Variables (tri-state: unset=off, empty=auto/random, value=explicit):
  Xray (10):    vlpt xhpt xhypt vxpt vwpt xvcdnpt xvargopt xdns(y|n) xicmp(y|n) xdrive(y|n)
  Sing-box (5): shypt tupt anpt arpt sspt
  Auto (2):     vmpt sopt
  Caddy (1):    naive (domain|y|n)
  Mita (1):     mierupt (single >=1025) / mierurange (START-END, 2..100 ports)

Access, Outbound & Common:
  cdnym argo(vmpt|vwpt|xvargopt) agn agk
  warp(sx|x|s|x4|x6|s4|s6|...) secp1..16 securl1..16 secuot1..16
  name uuid reym ipv(unset=keep, empty=restore, 4|6|4;6|6;4) ippz

Certificates, Subscription & Runtime Policies:
  cert(auto|http|alpn|dns|ip|external|interactive) acmeca acmem acmetimeout certym certip certwild(y|n)
  certcrt certkey CF_Token CF_Account_ID CF_Zone_ID CF_Key CF_Email
  zerossl_eab_kid zerossl_eab_hmac sslcom_eab_kid sslcom_eab_hmac
  sub(y|n) subpt subid subauth(y|n; omit on rep to preserve) subpass subcipher(plain-v1|aes-v1)
  hyjpt shyjpt xhyjpt agsbxurl showlinks(auto|y|n; default auto) systune(off|net|journald|all; default off)
EOF_VARS
}
