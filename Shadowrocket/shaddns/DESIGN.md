# ShadDNS 设计文档

> 面向 "Shadow"（Shadowrocket）软件新增的**可配置 DDNS 模块**及其配套的 **VPS 访问控制**子系统的设计说明。
> 内容：模块结构、配置项、预期行为、异常处理、验证要点。

## 1. 背景与目标

家庭/办公宽带公网 IP 会变。VPS 上如果只放行固定 IP，宽带重拨后就失联；如果放开全部入站又扩大攻击面。本模块解决两件事：

1. **DDNS（Shadowrocket 内）**：定时或手动检测当前公网 IP，同步到域名解析记录；支持腾讯云 DNSPod、阿里云 DNS、Cloudflare 三家；可配置多条记录；对更新失败、权限校验、重复更新有明确处理。
2. **VPS 访问控制**：默认封锁全部入站 IP，仅放行白名单；白名单可配置、持久化，并支持域名条目随 DDNS 变化自动生效。

**非目标**：不实现多用户账号体系、不做流量计费、不替代服务端防火墙的完整策略管理；Shadowrocket 模块不直接登录 VPS（它只负责把 DNS 记录更新到最新，VPS 侧用脚本按白名单收敛）。

## 2. 模块结构

### 2.1 总体架构

```
┌──────────────────────────── iPhone / iPad（Shadowrocket） ────────────────────────────┐
│                                                                                        │
│  ShadDNS 模块（shaddns.module）                                                         │
│  ├─ [Script] type=cron          →  shaddns.js  entry(cron)                             │
│  └─ [Script] type=http-request  →  shaddns.js  entry(http)  (^http://shaddns\.set/)     │
│                                                                                        │
│  shaddns.js                                                                             │
│  ┌──────────────┐   ┌───────────────┐   ┌─────────────────────────────────────────┐   │
│  │ 配置层        │   │ 调度/入口层    │   │ 同步引擎                                 │   │
│  │ validateConfig│  │ cron 入口     │   │ detectPublicIp → detectPublicIp(v4/v6)  │   │
│  │ load/save    │→ │ /set /refresh │→ │ syncRecord → provider.sync               │   │
│  │ 记录归一化    │   │ /status /clear│   │ 幂等判定：远端 list 比对 + 本地状态快路径 │   │
│  └──────────────┘   └───────────────┘   └───────────────┬─────────────────────────┘   │
│         │                  │                             │                             │
│         ▼                  ▼                             ▼                             │
│  $persistentStore   $notification                  Provider 适配层                     │
│  shaddns.config     （通知 + 节流）                 ├─ cloudflare（API v4 / Bearer）     │
│  shaddns.state                                      ├─ aliyun（RPC / HMAC-SHA1）         │
│  （本地状态）                                        └─ tencent（TC3-HMAC-SHA256）       │
│                                                          │                             │
└──────────────────────────────────────────────────────────┼─────────────────────────────┘
                                                           ▼
                             IP 回显源（4.ipw.cn / myip.ipip.net / …）
                             厂商 DNS API（api.cloudflare.com / alidns.aliyuncs.com / dnspod.tencentcloudapi.com）

┌────────────────────────────── VPS（Debian / nftables） ────────────────────────────────┐
│  shaddns-whitelist.sh                                                                  │
│   whitelist.txt（持久化：IP / CIDR / 域名）                                              │
│        │ build_ruleset（解析域名 → v4/v6 集合）                                          │
│        ▼                                                                               │
│   nft 表 inet shaddns：chain input policy drop；放行 lo / established / NDP / 白名单集合  │
│        │ install                                                                       │
│        ▼                                                                               │
│   systemd service（开机加载）+ timer（每 5 分钟重解析域名 → DDNS 换 IP 自动跟随）          │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 组件职责

| 组件 | 位置 | 职责 |
| --- | --- | --- |
| 模块描述 `shaddns.module` | `Shadowrocket/shaddns/shaddns.module` | 声明 `#!name/#!desc`；注册 cron 脚本与 http-request 脚本两个入口；不含 `[MITM]`、不改规则 |
| 脚本 `shaddns.js` | 同目录 | 全部逻辑：编码/摘要（纯 JS SHA-256/SHA-1/HMAC/Base64）、IP 校验与提取、配置校验、状态机、三家厂商 API、通知、http 手动入口 |
| 配置生成器 `config-helper.html` | 同目录 | 纯本地页面：表单 → JSON → `http://shaddns.set/set?data=…` 链接；支持 JSON 导入/导出 |
| 自定义工具（内部） | `shaddns.js` 内 | `httpRequest`（Promise 化 `$httpClient` + 超时保护）、`withRetry`（可重试错误最多 1 次重试） |
| Provider 适配 | `syncCloudflare` / `syncAliyun` / `syncTencent` | 凭证校验、记录查询、更新、创建、错误分类 |
| 本地存储 | `$persistentStore` | `shaddns.config`（规范化后的配置）、`shaddns.state`（上次 IP、逐记录同步状态、配置指纹、通知节流标记、并发锁） |
| VPS 白名单脚本 | `vps/shaddns-whitelist.sh` | 白名单 CRUD、域名解析、nft 规则生成、预检/应用/回滚、systemd 持久化 |
| 测试 | `tests/run-tests.js` | 在 Node 中模拟 Shadowrocket 运行环境，24 项断言 |

### 2.3 脚本入口与生命周期

```
启动
 ├─ typeof $request !== "undefined"（http-request 触发）
 │     └─ handleRequest($request) → 路由 /set /refresh /status /config /clear
 │           └─ $done({status, headers, body})  （返回本地响应，请求不会真的发出去）
 └─ 否则（cron 触发）
       └─ runRefresh("cron") → $done()  （无返回值）
异常兜底：entry().catch → 通知「ShadDNS 运行异常」→ http 入口返回 500 / cron 调 $done()
```

`shaddns.js` 是一个 IIFE，不污染全局；可被宿主（"Shadow"）以 `vm` / `require` 方式加载后通过暴露的同上入口调用（见 §9）。

## 3. 数据结构

### 3.1 配置 `shaddns.config`（规范化后）

```jsonc
{
  "version": 1,
  "notify": "change",             // change | always | error | none
  "min_interval": 0,              // 手动刷新去抖（秒）
  "ip_urls": ["https://4.ipw.cn"],// 可选，IPv4 检测源
  "ip_urls_v6": ["https://6.ipw.cn"],
  "ip_policy": "DIRECT",          // 可选，检测请求的出口策略头
  "records": [{
    "provider": "cloudflare",     // cloudflare | aliyun | tencent（已归一化别名）
    "domain": "example.com",
    "subdomain": "home",          // "@" 表示根域名
    "type": "A",                  // A | AAAA
    "ttl": 120,                   // null 表示保持远端原值
    "create": false,
    "enabled": true,
    "name": "家里宽带",
    "credentials": { "api_token": "..." },
    "proxied": false,             // 仅 CF
    "zone_id": "...",             // 仅 CF，可选
    "line": "默认"                 // 仅阿里云/腾讯云，可选
  }]
}
```

记录的唯一键：`provider:domain:subdomain:type`（同键重复在配置校验阶段直接拒绝）。
配置指纹 `recordCfgHash = shortHash(provider|fqdn|type|ttl|proxied|line|zone_id|create|credsFingerprint)`，`credsFingerprint` 为凭证字段排序拼接后的哈希（不落明文）。

### 3.2 运行状态 `shaddns.state`

```jsonc
{
  "version": 1,
  "running_since": 0,                       // 并发锁时间戳（<50s 视为进行中）
  "last_check_at": 1798550000, "last_trigger": "cron",
  "last_ipv4": "45.128.210.122", "last_ipv6": null,
  "last_ok": true, "last_summary": "ok changed=1 failed=0 ip=...",
  "last_error_sig": "…", "last_error_notified_at": 1798550000,  // 失败通知节流
  "records": {
    "cloudflare:example.com:home:A": {
      "ip": "45.128.210.122", "record_id": "rec-1", "status": "ok", // ok | error
      "synced_at": 1798550000, "checked_at": null,
      "cfg_hash": "a1b2c3…", "fails": 0,
      "error": null, "category": null
    }
  }
}
```

约定：`ip` 只保存**最后一次成功同步**的值；失败时不清空旧 `ip`，也不推进。

### 3.3 白名单 `whitelist.txt`（VPS）

一行一条：`<值>  [# 备注]`，值为 IPv4 / IPv6 / CIDR / 域名。`#` 开头为注释。解析失败或格式非法的条目在 `apply` 时被跳过并告警，不影响其他条目。

## 4. 配置项（完整表）

| 配置项 | 类型 | 必填 | 默认 | 约束/说明 |
| --- | --- | --- | --- | --- |
| `notify` | enum | 否 | `change` | `change`：仅更新/创建/失败通知；`always`：每次刷新都通知；`error`：仅失败；`none`：静默 |
| `min_interval` | int | 否 | `0` | ≥0；手动刷新去抖秒数 |
| `ip_urls` | string[] | 否 | `4.ipw.cn`, `myip.ipip.net`, `api-ipv4.ip.sb/ip` | 仅接受 `http(s)://` 开头；按序回退 |
| `ip_urls_v6` | string[] | 否 | `6.ipw.cn`, `api-ipv6.ip.sb/ip` | 同上 |
| `ip_policy` | string | 否 | 空 | 透传为检测请求的 `X-Surge-Proxy` 头；用于强制检测流量走 `DIRECT` |
| `records[].provider` | enum | 是 | — | `cloudflare` / `aliyun` / `tencent`；别名 `cf` / `ali` / `alidns` / `dnspod` / `tx` |
| `records[].domain` | string | 是 | — | 合法域名；自动小写、去尾点 |
| `records[].subdomain` | string | 否 | `@` | `@` 或合法标签（允许 `*` 与 `_`，如 `_dmarc`） |
| `records[].type` | enum | 否 | `A` | `A` / `AAAA` |
| `records[].ttl` | int | 否 | 保持远端/600 | 1–86400；CF `proxied=true` 时强制 1 |
| `records[].create` | bool | 否 | `false` | 不存在是否创建 |
| `records[].enabled` | bool | 否 | `true` | 停用该条 |
| `records[].name` | string | 否 | 空 | 备注 |
| `records[].credentials`（Cloudflare） | object | 是 | — | `api_token`，或 `email` + `api_key` |
| `records[].credentials`（阿里云） | object | 是 | — | `access_key_id` + `access_key_secret` |
| `records[].credentials`（腾讯云） | object | 是 | — | `secret_id` + `secret_key` |
| `records[].proxied` | bool | 否 | `false` | 仅 CF |
| `records[].zone_id` | string | 否 | 空 | 仅 CF，留空按域名查询 |
| `records[].line` | string | 否 | 空 | 阿里云/腾讯云线路；腾讯云空则「默认」 |

**VPS 脚本环境变量**（可选）：`SHADDNS_CONF_DIR`（默认 `/etc/shaddns`）、`SHADDNS_NFT_BIN`（默认 `nft`）、`SHADDNS_BIN_PATH`（默认 `/usr/local/sbin/shaddns-whitelist.sh`）、`SHADDNS_SYSTEMD_DIR`、`SHADDNS_SKIP_SYSTEMCTL`。

## 5. 预期行为

### 5.1 刷新主流程 `runRefresh(trigger)`

```
loadConfig（无效 → 手动返回提示 / cron 静默跳过）
  → loadState
  → 去抖：manual 且 min_interval>0 且距上次 < min_interval → 跳过
  → 并发锁：running_since 距今 < 50s → 跳过（manual 返回「上一次刷新仍在进行中」）
  → state.running_since = now; saveState
  → 对每条启用记录：
        ├─ 该地址族本期未检测 → detectPublicIp(type)（失败：记 ip_detect 错误，继续下一条）
        ├─ 快速路径（仅 cron）：prev.status=ok 且 prev.ip=ip 且 prev.cfg_hash=hash
        │        → unchanged(fast)，不发任何 API 请求
        └─ syncRecord（手动触发总是走这里，用于核对远端漂移）
              ├─ 成功 → state.records[key] = {ip, record_id, status:ok, cfg_hash, fails:0}
              └─ 失败 → 保留上次 ip/record_id，status:error，fails+1，记录 error/category
  → finally：清 running_since，写 last_check_at/last_ipv4/last_ipv6/last_ok/last_summary
  → sendNotifications（节流/去重）
  → 返回 report（含逐条 action：updated | created | unchanged | error）
```

`syncRecord` 内部（三家统一模型，**先查后改**）：

```
list(name,type) ──有记录──► 值归一化比较相等 且 (TTL 未指定或相等) 且 (proxied 一致) ──► unchanged（不写）
                │                             └─ 否则 ──► update ──► updated
                ├─无记录─► create=true ─┬─► create ─► created
                │                       └─冲突(已存在)─► 重查 → 同值 unchanged / 异值 update
                └─无记录─► create=false ─► 错误 not_found（提示设置 create:true）
```

可重试错误（`network` / `rate_limit`）在 `withRetry` 内最多重试 1 次（间隔 800ms），覆盖在整条 `sync` 外层；`auth` / `permission` / `not_found` / `invalid` 不重试。

### 5.2 自动刷新调度

Shadowrocket 的 `type=cron` 脚本按 `cronexpr` 触发（默认 `*/10 * * * *`）。本模块不自带定时器，调度由宿主完成；模块内靠状态快速路径保证「IP 未变时每次触发只有 1 次 IP 回显请求，0 次厂商 API 请求」。iOS 后台调度可能延迟，属于平台限制（README 已说明）。

### 5.3 公网 IP 检测

- 地址族由记录类型决定：`A` → IPv4 源，`AAAA` → IPv6 源；同一次刷新内同族只检测一次。
- 单源 `timeout=8s`，HTTP 200 才解析；从响应文本中提取 IP（兼容 `4.ipw.cn` 纯 IP、`myip.ipip.net` 带中文说明的文本）。
- 公网性校验：IPv4 拒绝 `0/8, 10/8, 127/8, ≥224, 100.64/10, 169.254/16, 172.16/12, 192.168/16, 192.0.0/24, 192.0.2/24, 198.18/15, 198.51.100/24, 203.0.113/24, 192.88.99/24`；IPv6 拒绝 `::, ::1, ::ffff:0:0/96, 64:ff9b::/96, fe80::/10, fec0::/10, fc00::/7, ff00::/8, 2001:db8::/32`。
- 全部源失败 → 抛 `ip_detect`，本轮该族记录报错且不调用任何厂商 API。
- **注意**：`$httpClient` 遵循 Shadowrocket 分流，检测源默认选国内站点通常命中 DIRECT；若被代理则检测到的是代理出口 IP（可用 `ip_policy: "DIRECT"` 或给检测域名加 DIRECT 规则）。

### 5.4 幂等与「重复更新」的三层防护

| 层 | 机制 | 防什么 |
| --- | --- | --- |
| 调度/触发层 | `running_since` 并发锁（50s）、手动 `min_interval` 去抖 | 定时与手动同时触发、连点刷新导致的并发重复提交 |
| 本地状态层 | `status=ok && ip 相同 && cfg_hash 相同` → cron 直接 `unchanged`，不发 API | 稳定期每个 cron 周期的无意义 API 调用（防风控/限流） |
| 远端事实层 | 写之前必须 `list` 远端并与目标值归一化比较；相等即 unchanged | 本地状态丢失/被清、远端被第三方改动、创建时的并发冲突（81057 等重查后改更新） |

手动刷新故意绕过本地快速路径，总是 `list` 一次远端，以保证漂移可被发现与纠正。

### 5.5 通知

- `change`（默认）：有 `updated`/`created` → 「ShadDNS 已同步」（副标题 `fqdn [type] 厂商`，正文 `原 x → y` 或 `已创建 …`）；有 `error` → 「ShadDNS 更新失败」。
- 失败通知节流：错误签名（`key|error` 拼接）相同且距上次通知 < 1800s → 不再通知（状态里仍更新）。
- `always`：无变化也发「IP 未变化」；`none`：全部静默。

## 6. 异常处理

### 6.1 错误分类模型

每个异常带 `category`，决定是否重试、如何提示：

| category | 典型来源 | 可重试 | 用户提示重点 |
| --- | --- | --- | --- |
| `network` | `$httpClient` 回调 error、超时保护、HTTP 5xx | 是（1 次） | 网络错误/超时，附 host |
| `rate_limit` | HTTP 429、`Throttling*`、`RequestLimitExceeded`、CF 1015 | 是（1 次） | 触发限流 |
| `auth` | CF 401/10000；阿里云 `InvalidAccessKeyId*` / `SignatureDoesNotMatch`；腾讯云 `AuthFailure.*` | 否 | 「凭证无效」+ 检查哪个密钥 |
| `permission` | CF 403/9109；阿里云 `Forbidden.*`；腾讯云 `UnauthorizedOperation` | 否 | 「权限不足」+ 所需最小权限 |
| `not_found` | CF 404/81044/7003、Zone 查不到；阿里云域名/记录不存在；腾讯云 `ResourceNotFound` | 否 | 记录/域名不存在 + 是否开启 `create` |
| `conflict` | CF 81057 等创建时记录已存在 | 否（内部转为重查→更新） | — |
| `invalid` | 其余 4xx / 参数错误 / 业务校验失败 | 否 | 厂商原始 code + message |
| `config` | 配置校验/凭证字段缺失 | 否 | 指明第几条记录哪个字段 |
| `ip_detect` | 所有 IP 源失败或只返回非法地址 | 否（下轮再试） | 列出各源失败原因 |
| `env` | 缺少 `$httpClient` / 本地存储写失败 | 否 | 运行环境异常 |

### 6.2 状态迁移

```
(未同步) ──成功──► ok ──IP/配置变化──► 同步 ──成功──► ok
                   │                     └─失败──► error（保留上次成功 ip；fails+1）
                   ├─cron 且 IP 未变 & cfg_hash 未变 ──► unchanged(fast)
error ──cron 下次触发──► 重新尝试（快速路径不命中）──成功──► ok
error ──manual──► 总是重新尝试
```

失败时**不推进** `ip` / `synced_at`，保证下次 cron 一定重新尝试；成功才更新。凭证/权限错误在 cron 路径下同样每轮重试一次（厂商侧无写操作，成本低），通知被 30 分钟节流。

### 6.3 特殊场景处理

| 场景 | 处理 |
| --- | --- |
| 配置 JSON 损坏 / 校验失败 | `loadConfig` 返回 null：cron 静默跳过；`/set` 返回 400 并保留旧配置；`/status` 提示尚未配置 |
| 厂商返回非 JSON（网关错误页） | 当作无 body → 5xx 归 `network`、其余按 HTTP 状态分类 |
| IPv6 文本形式不同（`2400:cb00::1` vs 全展开） | `normalizeIp` 解析 8 组 16 位后按 RFC5952 风格压缩再比较，一致即 unchanged |
| TTL 未显式配置 | 不因 TTL 差异重写；新建用厂商默认（CF=1/auto，A/阿里/腾讯=600，CF proxied 强制 1） |
| 多条同名同类型记录 | 只取第一条（CF 同 name+type 不允许重复；阿里/腾讯同理） |
| 手动 `/refresh` 与 cron 撞车 | 后到者读到 50s 内的 `running_since` → 直接跳过并返回提示 |
| `/set` 链接里 data 非 base64 / 非 JSON | 400 + 具体错误，不写存储 |
| `/config` 输出 | 凭证只显示首尾 4 位（`maskSecret`），避免肩窥/截图泄露 |
| VPS 白名单为空 | `apply` 拒绝并退出码 2（防锁死），除非显式 `--allow-empty` |
| VPS 域名解析失败 | 告警并跳过该域名；其他条目正常生成规则；全部解析为空按「空白名单」处理 |
| VPS nft 语法/元素预检失败 | `nft -c -f` 拦截，现有规则完全不动 |
| VPS 应用阶段失败 | 自动 `nft -f last-good.nft` 回滚，仍失败则明确报「请立即人工检查防火墙」 |
| 删白名单误删自己 | `add-self` 可一键加入当前 SSH 客户端 IP；`uninstall` 保留白名单文件 |

## 7. VPS 访问控制设计

### 7.1 默认拒绝模型

nftables 独立表 `inet shaddns`，`chain input { type filter hook input priority filter - 20; policy drop; }`：

1. `iif "lo" accept`（回环）
2. `ct state established,related accept`（自己发起的连接的回包，否则出站 DNS/HTTP 全断）
3. `meta nfproto ipv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept`（IPv6 邻居发现，否则 v6 链路不可用）
4. `ip saddr @allow_v4 accept` / `ip6 saddr @allow_v6 accept`（白名单集合，`flags interval` 支持 CIDR）
5. `counter drop`（显式计数器，便于 `nft list table` 观察被拒流量）

其余全部入站，包括 ICMP，一律默认丢弃。`priority filter - 20` 保证本表先于系统其他 filter 表（宝塔/ufw/docker 等）生效，本链未放行的包不会到达后面的链。

### 7.2 白名单持久化与生效链

```
whitelist.txt（唯一事实来源，持久化）
   ├─ add/remove/list：原子改写（临时文件 + mv）
   └─ apply：build_ruleset → nft -c -f 预检 → 保存 last-good → nft -f 原子应用 → 落盘 ruleset.nft
install：复制脚本到 /usr/local/sbin → 写 shaddns-whitelist.service（开机 ExecStart apply）
         + shaddns-whitelist.timer（OnBootSec 20s / 每 5 分钟 → 重解析域名并 apply）
```

- 域名条目每次 `apply` 现场解析（`getent ahosts`，无则 `dig`/`nslookup`），解析出的每个 IP 并入对应族集合去重；因此 ShadDNS 改完解析记录后，VPS 最多 5 分钟自动放行新 IP，且因为规则集是全量重建（原子替换），**旧 IP 同时被撤销**，符合「仅放行白名单中的 IP」。
- 白名单条目类型：`IP`（精确放行）、`CIDR`（`/1`–`/32`、`/1`–`/128`，拒绝 `/0`）、`域名`（每次解析）。

### 7.3 与 DDNS 模块的联动时序

```
cron/手动触发 → 检测家宽新 IP → 更新 home.example.com 的 A 记录
                                         │
                                         ▼（≤5 分钟，VPS timer）
                      getent/ dig 解析 home.example.com → 新 IP
                                         │
                                         ▼
                      nft 集合 allow_v4 重建为 { 新 IP }（旧 IP 移除）
                      → 新 IP 可访问 VPS，旧 IP 被默认 drop
```

## 8. 验证要点

### 8.1 自动化（`node tests/run-tests.js`，24 项全过）

| 类别 | 用例 |
| --- | --- |
| 签名正确性 | Cloudflare Bearer 头与 PUT/POST 体；腾讯云 TC3-HMAC-SHA256（测试用 Node `crypto` 按官方规范独立重算签名、`SignedHeaders`、`X-TC-Version` 比对）；阿里云 RPC HMAC-SHA1（独立重算 `Signature` 并校验 `Timestamp` 格式） |
| 更新/创建 | 列表→更新（三家）；记录不存在 create=false 报错且不调写接口；create=true 走 CreateRecord/AddDomainRecord/POST；CF 81057 并发冲突重查后 PUT |
| 幂等/漂移 | 同 IP cron 二次运行 0 次厂商调用；手动刷新远端已一致 → unchanged 且无 PUT；本地状态 ok 但远端漂移 → 手动检测并更新；TTL 变更使 cfg_hash 变化 → cron 重同步 |
| IP 检测 | 首源 500 自动回退第二源并从中文文本提取 IP；私网/CGNAT/垃圾文本全部被拒 → `ip_detect` 且不碰厂商 API；v4+v6 混合分别检测 |
| 异常分类 | 阿里云 `Forbidden.RAM` → 权限不足提示 + `status=error` + 不推进 ip；CF 401/10000 → 凭证无效；CF 403/9109 → 权限不足；阿里云 429 重试后成功；网络错误重试后报错 |
| 通知 | 成功通知一次；失败同签名 30 分钟内只通知一次；`always` 时未变化也通知；`change` 时未变化不通知 |
| 配置/入口 | 6 种非法配置均 400 且旧配置保留；合法配置保存；`/status`、`/config` 脱敏、`/clear`、首页帮助 |
| 并发/去抖 | `running_since` 命中时 0 请求；`min_interval` 内重复手动刷新被跳过 |
| 归一化 | AAAA 全展开与压缩形式等价 → unchanged |

**VPS 脚本本地验证**（已执行）：`bash -n`；`add/list/remove`；非法值拒绝（`10.0.0.0/0`、`not_a_domain`）；空白名单 `apply` 退出码 2；域名解析（`example.com`）；用 fake `nft` 验证 `-c -f` 预检 → `list table` 存 last-good → `-f` 应用 → 失败自动回滚；`install`/`uninstall` 生成并清理 service+timer。

### 8.2 真机手工验收清单

见 README「验证要点 → 真机验收清单」9 条（导入、保存、首次刷新、二次幂等、手动改回漂移纠正、错凭证/缺权限提示、记录不存在提示、检测出口、定时生效 + VPS 端封锁/放行/重启保持/DDNS 跟随）。

### 8.3 验收标准

- 模块导入后两个脚本均处于启用状态，无 MITM/证书要求。
- 家宽 IP 变化后 ≤ 1 个 cron 周期 DNS 记录更新为新 IP；IP 不变时厂商 API 调用数为 0。
- 远端记录被改错时手动刷新可纠正；凭证错误、权限不足、记录不存在三类错误提示包含可操作的下一步。
- VPS 在 `apply` 后对非白名单 IP 的入站连接（含 SSH、业务端口、ICMP）全部超时；白名单条目（含域名解析结果）可访问；重启后规则仍在。
- 白名单变更失败（nft 预检或应用失败）不导致现有规则被破坏。

## 9. 安全与集成说明

- **凭证存放**：配置保存在 Shadowrocket 本地 `$persistentStore`；配置链接中的 `data` 只是 base64url 编码（不是加密），等同明文凭据——不要分享链接、导入后可 `/clear` 并清理历史记录。建议为模块单独创建最小权限 Token / RAM 用户 / CAM 子账号。
- **日志**：`console.log` 只打印动作与错误摘要，不打印凭证；`/config` 脱敏显示。
- **权限边界**：模块仅访问 IP 回显源与所选厂商官方 API，无第三方中转；http 手动入口只匹配本机 `http://shaddns.set/`，不开放到公网。
- **VPS 侧**：规则表只 hook `input`，不影响转发/出站；`uninstall` 删除表并恢复无该表状态；脚本不使用 `set -u` 以兼容 bash 3.2 的数组行为。
- **与 "Shadow" 宿主的集成约定**：宿主若要把该能力做成应用内模块，只需复用 `shaddns.js` 的同一入口语义——`entry()` 根据是否传入请求对象区分「执行一次刷新」与「处理控制请求」；宿主可把 `$persistentStore` 映射为本地配置存储、`$httpClient` 映射为带策略路由的 HTTP 客户端、`$notification` 映射为系统通知，即可无改动运行；cron 由宿主调度器按 `interval` 调用 refresh。VPS 侧能力由 `shaddns-whitelist.sh` 独立部署，不依赖 Shadowrocket。
