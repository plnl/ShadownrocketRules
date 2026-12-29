#!/usr/bin/env bash
# =============================================================================
# shaddns-whitelist.sh — VPS 入站访问控制（默认封锁全部入站，仅放行白名单）
# -----------------------------------------------------------------------------
# 设计要点：
#   - nftables 独立表 inet shaddns，input 链 policy drop（默认拒绝所有入站）
#   - 永远放行：回环 lo、已建立/相关连接（让出站请求的回应能回来）
#   - 白名单文件 $CONF_DIR/whitelist.txt 持久化，一行一条：
#       IP / CIDR（IPv4/IPv6）      原样放行
#       域名                        每次 apply 时解析 A/AAAA 后放行（配合 ShadDNS
#                                   更新解析记录 → 家庭宽带 IP 变化自动跟随）
#       # 开头为注释；行尾 # 后为备注
#   - 生成结果保存为 $CONF_DIR/ruleset.nft；install 写入 systemd service+timer
#     实现开机加载 + 每 5 分钟重解析域名（定时任务可持久化）
#   - 防锁死：白名单为空默认拒绝 apply（需 --allow-empty）；apply 前 nft -c
#     预检，失败自动回滚上一份可用规则；add-self 可把当前 SSH 客户端加入白名单
#
# 用法：
#   shaddns-whitelist.sh add <IP|CIDR|域名> [备注]     添加白名单
#   shaddns-whitelist.sh add-self                     把当前 SSH 客户端 IP 加入（防锁死）
#   shaddns-whitelist.sh remove <IP|CIDR|域名>        删除白名单
#   shaddns-whitelist.sh list                         查看白名单
#   shaddns-whitelist.sh show                         打印将生成的 nft 规则
#   shaddns-whitelist.sh apply [--dry-run] [--allow-empty]   应用规则（原子替换）
#   shaddns-whitelist.sh status                       查看当前生效规则
#   shaddns-whitelist.sh install [--apply]            安装脚本 + systemd service/timer
#   shaddns-whitelist.sh uninstall                    停用并移除 systemd 单元（保留白名单文件）
#
# 示例（首次使用，先把自己加进白名单再 apply）：
#   ./shaddns-whitelist.sh add-self
#   ./shaddns-whitelist.sh add home.example.com 家庭宽带DDNS
#   ./shaddns-whitelist.sh add 203.0.113.0/24   公司出口
#   ./shaddns-whitelist.sh apply
#   ./shaddns-whitelist.sh install --apply
# =============================================================================

CONF_DIR="${SHADDNS_CONF_DIR:-/etc/shaddns}"
WL_FILE="$CONF_DIR/whitelist.txt"
RULESET="$CONF_DIR/ruleset.nft"
LAST_GOOD="$CONF_DIR/last-good.nft"
BIN_DST="${SHADDNS_BIN_PATH:-/usr/local/sbin/shaddns-whitelist.sh}"
SYSTEMD_DIR="${SHADDNS_SYSTEMD_DIR:-/etc/systemd/system}"
NFT_BIN="${SHADDNS_NFT_BIN:-nft}"
TABLE="shaddns"
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

info() { printf '%s\n' "$*"; }
warn() { printf '警告: %s\n' "$*" >&2; }
err()  { printf '错误: %s\n' "$*" >&2; }

ensure_dir() {
  mkdir -p "$CONF_DIR" || { err "无法创建目录 $CONF_DIR"; exit 1; }
  if [ ! -f "$WL_FILE" ]; then
    {
      printf '# ShadDNS 白名单（一行一条：IP / CIDR / 域名），# 开头为注释\n'
      printf '# 修改后执行: %s apply\n' "$(basename "$0")"
    } > "$WL_FILE"
  fi
}

# ----------------------------- 校验函数 -------------------------------------
is_ipv4() {
  local ip="$1" o
  case "$ip" in *[!0-9.]*|"") return 1 ;; esac
  local IFS='.'
  local parts
  # shellcheck disable=SC2206
  parts=($ip)
  [ "${#parts[@]}" -eq 4 ] || return 1
  for o in "${parts[@]}"; do
    case "$o" in
      "" ) return 1 ;;
      0?*) [ "$o" = "0" ] || return 1 ;;
    esac
    [ "$o" -ge 0 ] 2>/dev/null && [ "$o" -le 255 ] || return 1
  done
  return 0
}

is_ipv6() {
  local ip="$1"
  case "$ip" in *:*:*) ;; *) return 1 ;; esac
  case "$ip" in *[!0-9a-fA-F:]*) return 1 ;; esac
  case "$ip" in :::*|*:::*) return 1 ;; esac
  return 0
}

# 输出 family（4 / 6），非 IP 返回 1
ip_family() {
  if is_ipv4 "$1"; then echo 4; return 0; fi
  if is_ipv6 "$1"; then echo 6; return 0; fi
  return 1
}

is_cidr() {
  local v="$1" base prefix fam
  case "$v" in */*) ;; *) return 1 ;; esac
  base="${v%%/*}"; prefix="${v##*/}"
  case "$prefix" in ""|*[!0-9]*) return 1 ;; esac
  fam="$(ip_family "$base")" || return 1
  if [ "$fam" = "4" ]; then
    [ "$prefix" -ge 1 ] && [ "$prefix" -le 32 ] || return 1
  else
    [ "$prefix" -ge 1 ] && [ "$prefix" -le 128 ] || return 1
  fi
  return 0
}

is_domain() {
  local d="$1"
  [ "${#d}" -le 253 ] || return 1
  case "$d" in *[!a-zA-Z0-9.-]*|.*|*.) return 1 ;; esac
  case "$d" in *..*|*.-*|*-.*|*--) return 1 ;; esac
  case "$d" in *.*) ;; *) return 1 ;; esac
  return 0
}

# 校验一条白名单值：IP / CIDR / 域名
valid_entry() {
  is_cidr "$1" && return 0
  ip_family "$1" >/dev/null && return 0
  is_domain "$1" && return 0
  return 1
}

# ----------------------------- 白名单文件操作 --------------------------------
# 读取有效行（去掉注释和首尾空白），输出 "value<TAB>comment"
read_entries() {
  [ -f "$WL_FILE" ] || return 0
  local line val cmt
  while IFS= read -r line || [ -n "$line" ]; do
    # 去行尾 \r
    line="${line%$'\r'}"
    case "$line" in \#*|"") continue ;; esac
    val="${line%%#*}"
    cmt=""
    case "$line" in *#*) cmt="${line#*#}" ;; esac
    # trim
    val="$(printf '%s' "$val" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    cmt="$(printf '%s' "$cmt" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [ -n "$val" ] || continue
    printf '%s\t%s\n' "$val" "$cmt"
  done < "$WL_FILE"
}

wl_contains() {
  local want="$1" v c
  while IFS="$(printf '\t')" read -r v c; do
    [ "$v" = "$want" ] && return 0
  done <<EOF
$(read_entries)
EOF
  return 1
}

cmd_add() {
  local value="$1" comment="${2:-}" tmp
  if [ -z "$value" ]; then err "用法: add <IP|CIDR|域名> [备注]"; return 1; fi
  if ! valid_entry "$value"; then err "无效的白名单值: ${value}（支持 IPv4/IPv6、CIDR、域名）"; return 1; fi
  ensure_dir
  if wl_contains "$value"; then info "已存在，跳过: ${value}"; return 0; fi
  tmp="$WL_FILE.tmp.$$"
  cat "$WL_FILE" > "$tmp" || { err "写入失败"; return 1; }
  if [ -n "$comment" ]; then
    printf '%s  # %s\n' "$value" "$comment" >> "$tmp"
  else
    printf '%s\n' "$value" >> "$tmp"
  fi
  mv "$tmp" "$WL_FILE"
  if [ -n "$comment" ]; then info "已添加白名单: ${value}（${comment}），执行 apply 后生效"; else info "已添加白名单: ${value}，执行 apply 后生效"; fi
}

cmd_add_self() {
  local cip=""
  cip="${SSH_CONNECTION%% *}"
  if [ -z "$cip" ] && [ -n "${SSH_CLIENT:-}" ]; then cip="${SSH_CLIENT%% *}"; fi
  if [ -z "$cip" ]; then err "未检测到 SSH_CONNECTION / SSH_CLIENT，请手动 add <你的出口 IP>"; return 1; fi
  cmd_add "$cip" "当前 SSH 客户端 $(date '+%F %T')"
}

cmd_remove() {
  local value="$1" tmp removed=0 line val
  if [ -z "$value" ]; then err "用法: remove <IP|CIDR|域名>"; return 1; fi
  ensure_dir
  tmp="$WL_FILE.tmp.$$"
  : > "$tmp"
  while IFS= read -r line || [ -n "$line" ]; do
    val="${line%%#*}"
    val="$(printf '%s' "$val" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [ "$val" = "$value" ] && [ -n "$val" ]; then removed=1; continue; fi
    printf '%s\n' "$line" >> "$tmp"
  done < "$WL_FILE"
  mv "$tmp" "$WL_FILE"
  if [ "$removed" = "1" ]; then
    info "已删除白名单: ${value}，执行 apply 后生效"
  else
    warn "白名单中不存在: ${value}"
  fi
}

cmd_list() {
  ensure_dir
  local n=0 v c count
  count="$(read_entries | wc -l | tr -d ' ')"
  if [ "$count" = "0" ]; then info "白名单为空（${WL_FILE}）"; return 0; fi
  info "白名单（${WL_FILE}）共 ${count} 条："
  while IFS="$(printf '\t')" read -r v c; do
    n=$((n + 1))
    if [ -n "$c" ]; then printf '  %2d. %-40s # %s\n' "$n" "$v" "$c"; else printf '  %2d. %s\n' "$n" "$v"; fi
  done <<EOF
$(read_entries)
EOF
}

# ----------------------------- 解析与生成规则 --------------------------------
resolve_domain() {
  local d="$1"
  if command -v getent >/dev/null 2>&1; then
    getent ahosts "$d" 2>/dev/null | awk '{print $1}' | sort -u
  elif command -v dig >/dev/null 2>&1; then
    { dig +short A "$d" 2>/dev/null; dig +short AAAA "$d" 2>/dev/null; } | grep -E '^[0-9a-fA-F:.]+$' | sort -u
  elif command -v nslookup >/dev/null 2>&1; then
    nslookup "$d" 2>/dev/null | awk '/^Address:? /{print $NF}' | grep -E '^[0-9a-fA-F:.]+$' | sort -u
  fi
}

# 构建规则文本输出到 stdout；返回码 2 表示白名单解析后为空
build_ruleset() {
  ensure_dir
  local v4="" v6="" v c out seen tmp
  seen=""
  while IFS="$(printf '\t')" read -r v c; do
    [ -n "$v" ] || continue
    if is_cidr "$v"; then
      local base="${v%%/*}" fam
      fam="$(ip_family "$base" 2>/dev/null || true)"
      if [ -z "$fam" ]; then continue; fi
      case "
$seen
" in *"
$v
"*) continue ;; esac
      seen="$seen
$v"
      if [ "$fam" = "4" ]; then v4="${v4:+$v4, }$v"; else v6="${v6:+$v6, }$v"; fi
    elif ip_family "$v" >/dev/null 2>&1; then
      case "
$seen
" in *"
$v
"*) continue ;; esac
      seen="$seen
$v"
      local f2; f2="$(ip_family "$v")"
      if [ "$f2" = "4" ]; then v4="${v4:+$v4, }$v"; else v6="${v6:+$v6, }$v"; fi
    elif is_domain "$v"; then
      out="$(resolve_domain "$v" | sort -u)"
      if [ -z "$out" ]; then
        warn "域名解析失败，已跳过: ${v}"
        continue
      fi
      local ip f3
      for ip in $out; do
        f3="$(ip_family "$ip" 2>/dev/null || true)"
        [ -n "$f3" ] || continue
        case "
$seen
" in *"
$ip
"*) continue ;; esac
        seen="$seen
$ip"
        if [ "$f3" = "4" ]; then v4="${v4:+$v4, }$ip"; else v6="${v6:+$v6, }$ip"; fi
      done
    else
      warn "忽略无效条目: $v"
    fi
  done <<EOF
$(read_entries)
EOF

  printf '#!/usr/sbin/nft -f\n'
  printf '# 由 shaddns-whitelist.sh 生成于 %s，请勿手改（改 %s 后重新 apply）\n' "$(date '+%F %T')" "$WL_FILE"
  printf '# 默认拒绝所有入站，仅放行以下白名单：\n'
  printf '#   IPv4: %s\n' "${v4:-（无）}"
  printf '#   IPv6: %s\n' "${v6:-（无）}"
  printf 'table inet %s\n' "$TABLE"
  printf 'delete table inet %s\n' "$TABLE"
  printf 'table inet %s {\n' "$TABLE"
  if [ -n "$v4" ]; then
    printf '    set allow_v4 {\n        type ipv4_addr\n        flags interval\n        elements = { %s }\n    }\n' "$v4"
  fi
  if [ -n "$v6" ]; then
    printf '    set allow_v6 {\n        type ipv6_addr\n        flags interval\n        elements = { %s }\n    }\n' "$v6"
  fi
  printf '    chain input {\n'
  printf '        type filter hook input priority filter - 20; policy drop;\n'
  printf '        iif "lo" accept comment "shaddns: allow loopback"\n'
  printf '        ct state established,related accept comment "shaddns: allow established"\n'
  printf '        meta nfproto ipv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept comment "shaddns: allow ipv6 ndp"\n'
  if [ -n "$v4" ]; then printf '        ip saddr @allow_v4 accept comment "shaddns: whitelist v4"\n'; fi
  if [ -n "$v6" ]; then printf '        ip6 saddr @allow_v6 accept comment "shaddns: whitelist v6"\n'; fi
  printf '        counter drop comment "shaddns: default drop"\n'
  printf '    }\n'
  printf '}\n'

  if [ -z "$v4" ] && [ -z "$v6" ]; then return 2; fi
  return 0
}

cmd_show() {
  local rc=0
  build_ruleset || rc=$?
  [ "$rc" = "2" ] && warn "白名单解析后没有任何可用 IP，apply 将只放行回环与已建立连接"
  return 0
}

cmd_apply() {
  local dry_run=0 allow_empty=0 arg
  for arg in "$@"; do
    case "$arg" in
      --dry-run) dry_run=1 ;;
      --allow-empty) allow_empty=1 ;;
      *) err "未知参数: $arg"; return 1 ;;
    esac
  done
  ensure_dir
  local tmp="$CONF_DIR/.ruleset.tmp.$$" rc=0 out
  build_ruleset > "$tmp" || rc=$?
  if [ "$rc" = "2" ] && [ "$allow_empty" != "1" ]; then
    rm -f "$tmp"
    err "白名单为空（或域名全部解析失败），拒绝应用默认拒绝规则以免锁死；确认要应用请加 --allow-empty"
    return 2
  fi
  if [ "$dry_run" = "1" ]; then
    info "----- dry-run：将应用的规则 -----"
    cat "$tmp"
    rm -f "$tmp"
    return 0
  fi
  if ! command -v "$NFT_BIN" >/dev/null 2>&1; then
    err "找不到 nft 命令（${NFT_BIN}），请先安装 nftables"
    rm -f "$tmp"
    return 1
  fi
  # 预检：语法/元素校验，失败不改动现有规则
  if ! out="$("$NFT_BIN" -c -f "$tmp" 2>&1)"; then
    err "nft 预检失败，现有规则未改动："
    printf '%s\n' "$out" >&2
    rm -f "$tmp"
    return 1
  fi
  # 保存上一份可用规则用于回滚
  if "$NFT_BIN" list table inet "$TABLE" > "$LAST_GOOD" 2>/dev/null; then :; else rm -f "$LAST_GOOD"; fi
  if ! out="$("$NFT_BIN" -f "$tmp" 2>&1)"; then
    err "nft 应用失败："
    printf '%s\n' "$out" >&2
    if [ -f "$LAST_GOOD" ]; then
      warn "尝试回滚到上一份规则…"
      "$NFT_BIN" -f "$LAST_GOOD" >/dev/null 2>&1 && info "已回滚" || err "回滚失败，请立即人工检查防火墙！"
    fi
    rm -f "$tmp"
    return 1
  fi
  cp "$tmp" "$RULESET" && chmod 600 "$RULESET"
  rm -f "$tmp"
  info "已应用 ShadDNS 白名单规则（table inet ${TABLE}，默认 drop）："
  grep '^#   IPv' "$RULESET" || true
}

cmd_status() {
  if ! command -v "$NFT_BIN" >/dev/null 2>&1; then err "找不到 nft 命令"; return 1; fi
  if ! "$NFT_BIN" list table inet "$TABLE" 2>/dev/null; then
    info "尚未应用 ShadDNS 规则（table inet ${TABLE} 不存在）"
    return 1
  fi
}

cmd_install() {
  local do_apply=0 arg
  for arg in "$@"; do
    case "$arg" in
      --apply) do_apply=1 ;;
      *) err "未知参数: $arg"; return 1 ;;
    esac
  done
  ensure_dir
  if [ "$SCRIPT_PATH" != "$BIN_DST" ]; then
    mkdir -p "$(dirname "$BIN_DST")" && cp "$SCRIPT_PATH" "$BIN_DST" && chmod 755 "$BIN_DST" || { err "复制脚本到 $BIN_DST 失败"; return 1; }
  fi
  mkdir -p "$SYSTEMD_DIR" || { err "无法创建目录 ${SYSTEMD_DIR}"; return 1; }
  cat > "$SYSTEMD_DIR/shaddns-whitelist.service" <<EOF
[Unit]
Description=ShadDNS inbound whitelist (default-deny, nftables)
Documentation=https://github.com/plnl/ShadownrocketRules/tree/main/Shadowrocket/shaddns
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN_DST apply
ExecReload=$BIN_DST apply
Environment=SHADDNS_CONF_DIR=$CONF_DIR

[Install]
WantedBy=multi-user.target
EOF
  cat > "$SYSTEMD_DIR/shaddns-whitelist.timer" <<EOF
[Unit]
Description=Refresh ShadDNS whitelist (re-resolve DDNS domains) every 5 minutes

[Timer]
OnBootSec=20s
OnUnitActiveSec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF
  info "已写入 systemd 单元：${SYSTEMD_DIR}/shaddns-whitelist.{service,timer}"
  if [ "${SHADDNS_SKIP_SYSTEMCTL:-0}" = "1" ]; then
    info "SHADDNS_SKIP_SYSTEMCTL=1，跳过 systemctl 操作"
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable shaddns-whitelist.service >/dev/null 2>&1 || warn "enable service 失败"
    systemctl enable --now shaddns-whitelist.timer >/dev/null 2>&1 || warn "enable timer 失败"
    if [ "$do_apply" = "1" ]; then
      systemctl restart shaddns-whitelist.service || warn "service 执行 apply 失败，请查看：journalctl -u shaddns-whitelist"
    fi
    info "已启用 shaddns-whitelist.service + shaddns-whitelist.timer（每 5 分钟重解析域名）"
  else
    warn "未找到 systemctl，请手动在开机脚本中执行: $BIN_DST apply"
  fi
}

cmd_uninstall() {
  if command -v systemctl >/dev/null 2>&1 && [ "${SHADDNS_SKIP_SYSTEMCTL:-0}" != "1" ]; then
    systemctl disable --now shaddns-whitelist.timer >/dev/null 2>&1 || true
    systemctl disable --now shaddns-whitelist.service >/dev/null 2>&1 || true
  fi
  rm -f "$SYSTEMD_DIR/shaddns-whitelist.service" "$SYSTEMD_DIR/shaddns-whitelist.timer"
  if command -v systemctl >/dev/null 2>&1 && [ "${SHADDNS_SKIP_SYSTEMCTL:-0}" != "1" ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if command -v "$NFT_BIN" >/dev/null 2>&1; then
    "$NFT_BIN" delete table inet "$TABLE" 2>/dev/null || true
  fi
  info "已卸载 ShadDNS 白名单规则与 systemd 单元（白名单文件保留在 ${WL_FILE}）"
}

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

main() {
  local cmd="${1:-}"
  [ $# -gt 0 ] && shift
  case "$cmd" in
    add) [ $# -ge 1 ] || { err "用法: add <IP|CIDR|域名> [备注]"; exit 1; }; cmd_add "$@" ;;
    add-self) cmd_add_self ;;
    remove|del|rm) [ $# -ge 1 ] || { err "用法: remove <IP|CIDR|域名>"; exit 1; }; cmd_remove "$1" ;;
    list|ls) cmd_list ;;
    show) cmd_show ;;
    apply) cmd_apply "$@" ;;
    status) cmd_status ;;
    install) cmd_install "$@" ;;
    uninstall) cmd_uninstall ;;
    ""|-h|--help|help) usage ;;
    *) err "未知命令: $cmd"; usage; exit 1 ;;
  esac
}

main "$@"
