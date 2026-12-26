# Airgosbx dev2 — L6 Version, Help, Commands & Variable Reference (lockless, non-root safe)

[ -n "${_AGSBX_MOD_CLI_HELP_LOADED:-}" ] && return 0
_AGSBX_MOD_CLI_HELP_LOADED=1

agsbx_cli_version() {
  local ver="${AGSBX_VERSION:-v2.0.0 (261225.12)}"
  local cver="${AGSBX_CONTRACT_VERSION:-2.0.0}"
  local impl="${AGSBX_IMPLEMENTATION:-dev2-shell}"
  if agsbx_ui_is_human && agsbx_tty_supports_color 1; then
    printf '  \033[1;32mAirGoSBX\033[1;36mみ\033[0m  \033[1m%s\033[0m  \033[2m(contract %s · %s)\033[0m\n' "$ver" "$cver" "$impl"
  else
    printf 'Airgosbx %s (contract=%s, impl=%s)\n' "$ver" "$cver" "$impl"
  fi
}

agsbx_cli_help() {
  if ! agsbx_ui_is_human; then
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
    return 0
  fi

  agsbx_ui_section 'AirGoSBX 使用說明' "${AGSBX_VERSION:-v2.0.0 (261225.12)}"
  agsbx_ui_kv_row '互動選單：' 'agsbx（僅無參數且在互動終端執行時進入 6 項 TUI）' 12 '1'
  agsbx_ui_kv_row '直接部署：' 'vlpt=443 shypt=8443 agsbx（沿用 v1 環境變數直傳風格）' 12 '33'
  agsbx_ui_kv_row '子命令：'   'agsbx <命令> [參數]（直接執行並跳過 TUI）' 12
  agsbx_ui_note 'Usage: agsbx | <vars...> agsbx [install|rep] | agsbx <command> [args...]'

  agsbx_ui_vg '① 狀態、節點與匯出'
  agsbx_ui_vrow 'status' '脫敏運行摘要、/proc+ss 資源流量、PQC 與 Mita RPC 狀態' 16
  agsbx_ui_vrow 'list'   '檢視已提交節點連結（basic|full|net，--redact，--format=text|json）' 16
  agsbx_ui_vrow 'export' '匯出 URI / Mihomo YAML / 專用 JSON（--format=uri|clash|json|all）' 16

  agsbx_ui_vg '② 部署、憑證與 IP 策略'
  agsbx_ui_vrow 'install / rep' '初次部署或事務重建（19 協議、4 核心；rep 保留 Caddy 在線）' 16
  agsbx_ui_vrow 'cert'          '憑證維護（status|reload|rotate|rollback；v2.0.0 同來源同 SNI）' 16
  agsbx_ui_vrow 'restore-ip'    '僅還原主機 IP 優先策略（等同 ipv= agsbx）' 16

  agsbx_ui_vg '③ 核心控制與版本管理'
  agsbx_ui_vrow 'start / stop'  '啟停核心（all|xray|sb|caddy|mita|cloudflared|sub_httpd）' 16
  agsbx_ui_vrow 'restart/reload' '重啟或重載單一／全部受管服務' 16
  agsbx_ui_vrow 'res'           '一鍵重啟全部受管代理服務與 Argo 隧道' 16
  agsbx_ui_vrow 'upx / ups / upm' '升級 Xray / Sing-box / Mita（驗校現有配置後切換）' 16
  agsbx_ui_vrow 'downx / downs' '降級 Xray / Sing-box 至指定 SemVer 版本' 16
  agsbx_ui_vrow 'update / upacme' '更新 AirGoSBX 管理程式或本地 acme.sh 客戶端' 16

  agsbx_ui_vg '④ 診斷、系統調優與卸載'
  agsbx_ui_vrow 'check [basic|local|full]' '唯讀環境與 PQC 檢查（預設 local，零外網請求）' 26
  agsbx_ui_vrow 'doctor [local|full]'      '優先級診斷、未結交易恢復與逐項確認修復' 26
  agsbx_ui_vrow 'tune <status|apply|restore>' '獨立主機網路 sysctl 與 journald 日誌調優' 26
  agsbx_ui_vrow 'tx <status|recover>'      '檢視或恢復未結部署交易（run/tx/）' 26
  agsbx_ui_vrow 'clear-deploy / del'       '清空代理（保留 app/ 與調優）或完整卸載' 26
  agsbx_ui_vrow 'vars / cmds / version'    '檢視變數速查、命令速查、版本與 schema --json' 26

  agsbx_ui_subsection '退出碼約定'
  agsbx_ui_note '0 正常  ·  1 執行/提交後待收尾  ·  2 參數或互斥錯誤  ·  3 預檢/埠衝突'
  agsbx_ui_note '4 已乾淨回滾  ·  5 回滾未完全（證據已保留）  ·  6 平台不支援或延後項  ·  7 切換前暫時失敗'
  printf '\n'
}

agsbx_cli_cmds() {
  if ! agsbx_ui_is_human; then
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
    return 0
  fi

  agsbx_ui_section 'AirGoSBX 命令速查表' "${AGSBX_VERSION:-v2.0.0 (261225.12)}"
  agsbx_ui_kv_row '用法：' 'agsbx <命令> [參數]（直接執行，不進入 TUI）' 8 '1'

  agsbx_ui_vg '① 查看與匯出'
  agsbx_ui_vrow 'status'  '主機、核心、/proc+ss 資源流量、PQC、憑證與訂閱脫敏摘要' 14
  agsbx_ui_vrow 'list'    '唯讀顯示節點連結（basic|full|net，支援 --redact、--format=json）' 14
  agsbx_ui_vrow 'export'  '匯出 URI / Clash Mihomo YAML / 專用客戶端 JSON' 14
  agsbx_ui_vrow 'vars'    '變數速查表（含三態說明與 19 協議參數）' 14
  agsbx_ui_vrow 'cmds'    '命令速查表（本頁）' 14
  agsbx_ui_vrow 'help'    '完整使用說明與退出碼表' 14
  agsbx_ui_vrow 'version' '顯示三位版號與契約版本（另有 schema --json）' 14

  agsbx_ui_vg '② 部署、憑證與主機策略'
  agsbx_ui_vrow 'install'      '初次部署代理協議（支援前置環境變數直傳）' 14
  agsbx_ui_vrow 'rep'          '事務重建配置（保留受管 Caddy 在線不停服）' 14
  agsbx_ui_vrow 'cert'         '憑證維護：status / reload / rotate / rollback' 14
  agsbx_ui_vrow 'restore-ip'   '僅還原主機 IP 棧優先策略（等同 ipv= agsbx）' 14
  agsbx_ui_vrow 'tune'         '獨立主機調優：status / apply / restore [net|journald|all]' 14
  agsbx_ui_vrow 'clear-deploy' '清空受管代理（含 Caddy）；保留 app/、啟動器與系統調優' 14
  agsbx_ui_vrow 'del'          '完整卸載（先還原未改調優，最後移除 app/ 與啟動器）' 14

  agsbx_ui_vg '③ 核心啟停與版本管理'
  agsbx_ui_note '目標 = all | xray | sb | caddy | mita | cloudflared | sub_httpd（省略即 all）'
  agsbx_ui_vrow 'start / stop'   '啟動或停止受管核心服務' 16
  agsbx_ui_vrow 'restart/reload' '重啟或驗校後重載受管核心配置' 16
  agsbx_ui_vrow 'res'            '一鍵重啟全部受管代理與 Argo 隧道' 16
  agsbx_ui_vrow 'upx / ups / upm' '升級 Xray / Sing-box / Mita（可選指定版本）' 16
  agsbx_ui_vrow 'downx / downs'  '降級 Xray / Sing-box（必須指定目標 SemVer）' 16
  agsbx_ui_vrow 'update / upacme' '更新 AirGoSBX 管理程式或本地 acme.sh 客戶端' 16

  agsbx_ui_vg '④ 診斷與交易恢復'
  agsbx_ui_vrow 'check'  '唯讀環境與 PQC 檢查：basic | local（預設零外網）| full' 14
  agsbx_ui_vrow 'doctor' '優先級異常診斷、未結交易恢復與逐項確認修復' 14
  agsbx_ui_vrow 'tx'     '檢視或恢復未結部署交易（status | recover）' 14
  printf '\n'
  agsbx_ui_hr
  printf '\n'
}

agsbx_cli_vars() {
  if ! agsbx_ui_is_human; then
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
    return 0
  fi

  agsbx_ui_section 'AirGoSBX 變數速查表' "${AGSBX_VERSION:-v2.0.0 (261225.12)}"
  agsbx_ui_kv_row '三態約定：' '未設定＝關閉  ·  留空（如 vlpt=）＝自動隨機埠  ·  填值＝顯式指定' 12 '1'
  agsbx_ui_kv_row '部署示例：' 'vlpt=443 shypt=8443 ipv="4;6" warp=x4 agsbx' 12 '33'
  agsbx_ui_kv_row '還原 IP：'  'ipv= agsbx（或 agsbx restore-ip，不動代理與服務）' 12

  agsbx_ui_vg '① Xray 核心協議 (10)'
  agsbx_ui_vrow 'vlpt'     'VLESS ENC + TCP + REALITY + Vision（可配 vlfm）' 16
  agsbx_ui_vrow 'xhpt'     'VLESS ENC + XHTTP + REALITY + Vision（可配 xhextra / xhmode / xhfm）' 16
  agsbx_ui_vrow 'xhypt'    'Xray Hysteria2（QUIC，需 TLS 憑證；可配 xhyjpt / xhycc / xhyfm）' 16
  agsbx_ui_vrow 'vxpt'     'VLESS ENC + XHTTP + Vision（直連或配 cdnym 走 CDN）' 16
  agsbx_ui_vrow 'vwpt'     'VLESS ENC + WS + Vision（直連 / CDN / Argo）' 16
  agsbx_ui_vrow 'xvcdnpt'  'VLESS ENC + XHTTP + TLS CDN（預設 2087，須配 cdnym）' 16
  agsbx_ui_vrow 'xvargopt' 'VLESS ENC + XHTTP Argo 專用回源（packet-up）' 16
  agsbx_ui_vrow 'xdns'     'DNS 隧道（y|n；須配 xdnsym，可配 xdnsres；匯出專用 JSON）' 16
  agsbx_ui_vrow 'xicmp'    'ICMP 隧道（y|n；無埠號，匯出專用 JSON）' 16
  agsbx_ui_vrow 'xdrive'   'XDRIVE 雲存儲隧道（y|n；配 xdriveservice / xdrivefolder / xdriveauthfile）' 16

  agsbx_ui_vg '② Sing-box 核心協議 (5)'
  agsbx_ui_vrow 'shypt' 'Hysteria2（QUIC，需 TLS 憑證；可配 shyjpt / obfs_pass）' 16
  agsbx_ui_vrow 'tupt'  'TUIC v5（QUIC，需 TLS 憑證）' 16
  agsbx_ui_vrow 'anpt'  'AnyTLS（TCP，需 TLS 憑證）' 16
  agsbx_ui_vrow 'arpt'  'Any-Reality（AnyTLS over REALITY）' 16
  agsbx_ui_vrow 'sspt'  'Shadowsocks 2022（256-bit，可作為二級代理入口）' 16

  agsbx_ui_vg '③ 自動共用與獨立核心協議 (4)'
  agsbx_ui_vrow 'vmpt'  'VMess + WS（自動落在 Xray 或 Sing-box；支援 CDN / Argo）' 16
  agsbx_ui_vrow 'sopt'  'SOCKS5 入站（自動落在當前啟用核心）' 16
  agsbx_ui_vrow 'naive' 'Caddy NaiveProxy（443 埠；填域名或 y 自動）' 16
  agsbx_ui_vrow 'mierupt / mierurange' 'Mita Mieru（單埠 >=1025 或 START-END 範圍 2..100 埠）' 22

  agsbx_ui_vg '④ 接入、Argo、WARP 與二級代理'
  agsbx_ui_vrow 'cdnym'          'Cloudflare CDN 域名或優選域名' 16
  agsbx_ui_vrow 'argo / agn / agk' 'Argo 目標（vmpt|vwpt|xvargopt）與固定隧道域名／Token' 18
  agsbx_ui_vrow 'warp'           'WARP 出站規則（sx / x / s / x4 / x6 / s4 / s6 / s4x4 等 15 種）' 16
  agsbx_ui_vrow 'secpN / securlN / secuotN' 'B1..B16 二級代理入站分配、上游連結與 SS UoT 開關' 26

  agsbx_ui_vg '⑤ 通用參數、憑證與 HTTPS 訂閱'
  agsbx_ui_vrow 'name / uuid / reym' '節點名稱、自訂 UUID、REALITY SNI 域名' 20
  agsbx_ui_vrow 'ipv / ippz'         '主機 IP 優先級（4|6|4;6|6;4|空=還原）與匯出單棧偏好（4|6）' 20
  agsbx_ui_vrow 'cert / certym / certip' '憑證模式（auto|http|alpn|dns|ip|external）與域名／IP' 24
  agsbx_ui_vrow 'certcrt / certkey'  '外部既有憑證與私鑰絕對路徑' 20
  agsbx_ui_vrow 'CF_Token / acmeca'  'DNS-01 憑據（CF_* / EAB）與 ACME CA（auto|letsencrypt|zerossl|sslcom）' 20
  agsbx_ui_vrow 'sub / subpt / subauth' 'HTTPS 訂閱開關（須配公信憑證）、埠號與密碼保護（rep 留空沿用）' 24
  agsbx_ui_vrow 'subid / subpass / subcipher' '訂閱路徑、密碼與格式（aes-v1|plain-v1）' 28

  agsbx_ui_vg '⑥ 跳埠、展示與系統調優策略'
  agsbx_ui_vrow 'hyjpt / shyjpt / xhyjpt' 'Hysteria2 UDP 跳埠範圍（如 20000-21000）' 24
  agsbx_ui_vrow 'showlinks'               '部署後明文連結顯示策略（auto|y|n；預設 TTY 顯示、非 TTY 隱藏）' 24
  agsbx_ui_vrow 'systune'                 '部署後選配主機調優（off|net|journald|all；預設 off）' 24
  printf '\n'
  agsbx_ui_hr
  printf '\n'
}
