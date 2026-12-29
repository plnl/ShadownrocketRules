# ShadDNS — Shadowrocket 可配置 DDNS 模块

在 Shadowrocket 里运行的 DDNS 模块：定时/手动检测当前公网 IP，同步到 **Cloudflare / 阿里云 DNS / 腾讯云 DNSPod** 的解析记录；IP 未变不调用厂商 API，凭证/权限错误有明确提示，并附带 VPS 侧「默认封锁全部入站、仅放行白名单」的 nftables 访问控制脚本。

> 设计文档（模块结构、配置项、预期行为、异常处理、验证要点）：[`DESIGN.md`](./DESIGN.md)

## 模块链接（导入 Shadowrocket）

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Shadowrocket/shaddns/shaddns.module
```

国内访问慢的备用地址（jsDelivr）：

```text
https://cdn.jsdelivr.net/gh/plnl/ShadownrocketRules@main/Shadowrocket/shaddns/shaddns.module
```

导入方法：Shadowrocket → 底部「配置」→「模块」→ 右上角 `+` → 粘贴上面的链接 → 下载 → 确认启用。模块添加两条脚本（`[Script]`）和一组 DIRECT 规则（`[Rule]`，保证查 IP 与调厂商 API 直连、不查到节点出口 IP），**不需要 MITM / 证书**。

模块内包含：

| 脚本 | 触发方式 | 作用 |
| --- | --- | --- |
| ShadDNS 定时刷新 | `type=cron`，默认 `*/5 * * * *` | 每 5 分钟检测公网 IP，变化时同步解析记录 |
| ShadDNS 配置与手动刷新 | `type=http-request`，匹配 `^http://shaddns\.set/` | 打开 `http://shaddns.set/...` 时执行：保存配置 / 立即刷新 / 查看状态 |

## 快速开始

1. **导入并启用模块**（保持 Shadowrocket 已连接，VPN 图标亮着）。
2. **生成配置链接**：把 [`config-helper.html`](./config-helper.html) 下载到电脑或手机，用浏览器打开（纯本地页面，不联网上传），填好域名、解析记录、厂商凭证，点「生成配置链接」并复制。
   - 链接形如 `http://shaddns.set/set?data=<base64url(JSON)>`，凭证只编码在这条链接里，**不要发给别人**。
3. **在 iPhone 上用 Safari 打开该链接**（必须保持 Shadowrocket 连接）。出现「ShadDNS 配置已保存」通知即完成。
4. **手动刷新一次**：Safari 打开 `http://shaddns.set/refresh`，页面/通知会显示每条记录的结果。
5. **查看状态**：`http://shaddns.set/status`；查看当前配置（凭证脱敏）：`http://shaddns.set/config`；清空配置与状态：`http://shaddns.set/clear`。

之后模块会按 cron 自动刷新。IP 没变时只发起 1 次 IP 查询，不调用任何厂商 API。

## 手动入口一览

在 Safari 地址栏直接打开（保持 Shadowrocket 已连接）：

| 地址 | 作用 |
| --- | --- |
| `http://shaddns.set/set?data=<base64url(JSON)>` | 保存/覆盖配置（校验失败会保留旧配置） |
| `http://shaddns.set/refresh` | 立即手动刷新（会逐条向厂商查询远端记录，重复执行不会重复写入） |
| `http://shaddns.set/status` | 最近刷新时间、公网 IP、每条记录状态与失败原因 |
| `http://shaddns.set/config` | 当前配置摘要（Token/密钥只显示首尾 4 位） |
| `http://shaddns.set/clear` | 清除配置与本地状态 |

## 配置项

配置是一段 JSON，完整示例见 [`config.example.json`](./config.example.json)。

### 顶层

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `records` | 数组 | 必填 | 解析记录列表，至少 1 条 |
| `notify` | `change` / `always` / `error` / `none` | `change` | 通知策略：仅变更或失败 / 每次都通知 / 仅失败 / 不通知 |
| `min_interval` | 整数（秒） | `0` | 手动刷新去抖：距上次刷新不足该秒数时忽略重复点击。`0` 不去抖 |
| `ip_urls` | 字符串数组 | 内置 3 个 IPv4 回显源 | 自定义 IPv4 检测源，按顺序回退 |
| `ip_urls_v6` | 字符串数组 | 内置 2 个 IPv6 回显源 | 自定义 IPv6 检测源（`AAAA` 记录用） |
| `ip_policy` | 字符串 | 空 | 检测 IP 时通过 `X-Surge-Proxy` 头指定出口策略（推荐 `DIRECT`，与模块 DIRECT 规则双保险），留空跟随规则 |
| `ip_consensus` | 布尔 | `false` | 多源共识：查全部检测源，至少两源一致才采信、矛盾本轮放弃。蜂窝 CGNAT 地址池可能每连接出口不同，默认关闭 |

### `records[]`

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `provider` | `cloudflare` / `aliyun` / `tencent` | 必填 | 也接受别名 `cf`、`ali`、`dnspod`、`tx` |
| `domain` | 字符串 | 必填 | 主域名，如 `example.com` |
| `subdomain` | 字符串 | `@` | 子域名；`@` 表示根域名；支持多级如 `a.b` |
| `type` | `A` / `AAAA` | `A` | A 记录用 IPv4 检测，AAAA 用 IPv6 检测 |
| `ttl` | 1–86400 | 保持远端原值（新建默认 600 / CF 默认 60） | 解析 TTL |
| `create` | 布尔 | `false` | 记录不存在时是否自动创建；`false` 时返回「记录不存在」错误 |
| `enabled` | 布尔 | `true` | 设为 `false` 可临时停用该条 |
| `name` | 字符串 | 空 | 备注，仅用于展示 |
| `credentials` | 对象 | 必填 | 见下表 |
| `proxied` | 布尔 | `false` | 仅 Cloudflare：橙云代理；为真时 TTL 强制为 1 |
| `zone_id` | 字符串 | 空 | 仅 Cloudflare：可跳过按域名查 Zone |
| `line` | 字符串 | 空 | 仅阿里云/腾讯云：解析线路；腾讯云留空用「默认」 |

### 凭证字段

| 厂商 | 字段 | 需要的权限（最小） |
| --- | --- | --- |
| Cloudflare | `api_token`（推荐）或 `email` + `api_key` | API Token：`Zone:Read` + `DNS:Edit`（作用域限定到目标 Zone） |
| 阿里云 | `access_key_id` + `access_key_secret` | RAM 用户仅授予 `AliyunDNSFullAccess`（或仅 `alidns:DescribeDomainRecords/UpdateDomainRecord/AddDomainRecord`） |
| 腾讯云 | `secret_id` + `secret_key` | CAM 用户授予 `QcloudDNSPodFullAccess`（DNSPod 读写） |

## 预期行为

- **定时刷新（默认每 5 分钟）**：检测公网 IP → 若该记录「上次成功 + IP 未变 + 记录配置（含凭证指纹）未变」，直接跳过，不发任何厂商 API 请求；否则进入同步。
- **手动刷新**：总是向厂商 `list` 一次远端记录做核对（可发现远端被手动改回的漂移 / 本地状态丢失），但远端值已等于目标 IP 时不写、不产生重复更新。
- **IP 检测**：按 `ip_urls` 顺序尝试，单源 8 秒超时；只接受公网单播地址，自动剔除私网、回环、CGNAT（100.64/10）、链路本地、保留/测试网段；全部失败则本轮报错且不触碰任何厂商 API。
- **凭证/权限错误退避**：`auth`/`permission` 类失败后该记录进入退避（30 分钟→1 小时→3 小时→6 小时阶梯），cron 跳过不刷厂商 API；手动刷新与改配置（换凭证）不受退避限制。限流退避 15 分钟。
- **多条同名记录**：同名同类型（阿里/腾讯同线路）多于一条时报错不猜，请先清理到一条，避免只更新其中一条导致白名单解析到旧 IP。
- **同步单条记录**：`list → 找到记录` → 值已一致（IPv6 按压缩/展开归一化比较）则 `unchanged`；不一致则 `update`；找不到且 `create=true` 则 `create`，若创建时发现记录已被并发创建（CF 81057 等）会重查后改为更新。
- **通知**：默认仅在「有记录被更新/创建」或「有失败」时发通知；同样的失败 30 分钟内不重复通知，避免 cron 刷屏。
- **状态持久化**：配置与状态均保存在 Shadowrocket 本地存储（`$persistentStore`：`shaddns.config` / `shaddns.state`），卸载模块或 `/clear` 才会清掉。

## 异常处理

| 场景 | 识别方式 | 处理 | 状态变化 |
| --- | --- | --- | --- |
| 公网 IP 检测失败 | 所有源超时/非 200/返回非法或私网 IP | 本轮该地址族记录全部报错；不调用厂商 API | IP 不推进，下次 cron 重试 |
| 凭证无效 | CF 401/10000；阿里云 `InvalidAccessKeyId` / `SignatureDoesNotMatch`；腾讯云 `AuthFailure.*` | 报「凭证无效」，提示检查对应密钥 | 记录 `status=error`，下轮 cron 仍会重试，通知 30 分钟节流 |
| 权限不足 | CF 403/9109；阿里云 `Forbidden.*`；腾讯云 `UnauthorizedOperation` | 报「权限不足」并提示所需最小权限 | 同上 |
| 记录不存在 | list 结果为空且 `create=false` | 报「不存在解析记录」，提示把 `create` 设为 true | 同上 |
| 域名/Zone 不存在 | CF 无匹配 zone、厂商报域名不存在 | 报错并提示检查域名拼写/权限 | 同上 |
| 限流 | HTTP 429 / `Throttling` / `RequestLimitExceeded` | 自动重试 1 次（间隔 800ms），仍失败则报错 | 不推进状态 |
| 网络错误/5xx | 回调 error、超时保护、5xx | 自动重试 1 次后报错 | 不推进状态 |
| 重复更新 | 远端值已等于目标 IP；或 cron 快速路径 | 直接 `unchanged`，不调用写接口 | 记为成功 |
| 并发触发 | `state.running_since` 距今 < 50 秒 | 后到的触发直接跳过（BUSY），避免重复提交 | 无副作用 |
| 配置非法 | `/set` 校验失败 | 返回 400 + 原因，**保留旧配置** | 无变化 |
| 写状态失败 | `$persistentStore.write` 异常 | 忽略并记日志；下次手动刷新以远端 list 兜底幂等 | — |

## VPS 访问控制（配合本模块）

仓库附带 [`vps/shaddns-whitelist.sh`](./vps/shaddns-whitelist.sh)：在 VPS 上用 nftables 建立独立表 `inet shaddns`，**input 链 `policy drop`（默认封锁全部入站）**，仅放行：回环、已建立/相关连接、IPv6 NDP、以及白名单里的 IP/CIDR/域名解析出的 IP。白名单文件 `whitelist.txt` 持久化，`install` 会写入 systemd service（开机加载规则）+ timer（每 5 分钟重解析域名，让家庭宽带 IP 变化后 VPS 白名单自动跟随 DDNS）。

```bash
# 在 VPS 上（root）
chmod +x shaddns-whitelist.sh
./shaddns-whitelist.sh add-self                 # 先把自己的 SSH 出口 IP 加白名单，防锁死
./shaddns-whitelist.sh add home.example.com 家庭宽带DDNS
./shaddns-whitelist.sh add 203.0.113.0/24    公司出口
./shaddns-whitelist.sh list
./shaddns-whitelist.sh apply --dry-run          # 先看生成的 nft 规则
./shaddns-whitelist.sh apply                    # 预检 → 应用（失败自动回滚上一份规则）
./shaddns-whitelist.sh install --apply          # 写入 /usr/local/sbin + systemd，开机自动加载、每 5 分钟刷新域名
./shaddns-whitelist.sh status
./shaddns-whitelist.sh uninstall
```

安全设计：白名单为空（或域名全部解析失败）时 `apply` 直接拒绝（除非 `--allow-empty`）；`apply` 先 `nft -c` 预检，失败不动现有规则；应用失败自动回滚 `last-good.nft`。注意该表优先级为 `filter - 20`，会先于系统其他表生效；默认不放行 ICMP，如需 ping 自行在 `ruleset.nft` 添加。

## 验证要点

**自动化测试**（Node.js，无需安装依赖）：

```bash
cd Shadowrocket/shaddns
node tests/run-tests.js        # 29 项，全部通过
```

覆盖：三家厂商签名（用 Node `crypto` 独立重算 TC3-HMAC-SHA256 / 阿里云 RPC HMAC-SHA1 比对）、列表→更新/创建、81057 并发冲突回退、幂等与漂移纠正、配置变更触发重同步、IP 检测回退与私网过滤、限流重试、凭证/权限错误分类、通知节流、AAAA 归一化、配置校验、手动入口、并发锁、v4/v6 混合。

**真机验收清单**：

1. 导入模块 → 「配置 → 模块」里能看到 ShadDNS 且两条脚本均为启用状态。
2. Safari 打开配置链接 → 收到「ShadDNS 配置已保存」，`http://shaddns.set/status` 能看到记录列表。
3. `http://shaddns.set/refresh` → 首次把记录改成当前公网 IP，通知「ShadDNS 已同步（原 x → y）」；立即再打开一次 → 显示「未变化」，**厂商控制台无新写入**（且无第二次通知）。
4. 在厂商控制台手动把记录改回旧值，再 `/refresh` → 自动纠正回当前 IP（漂移纠正）。
5. 故意填错 Token 或删掉 DNS 写权限 → 通知「更新失败」并给出「凭证无效 / 权限不足 + 所需权限」提示；`/status` 里该记录为 ❌ 且保留上次成功 IP。
6. 把 `create` 关掉并填一个不存在的子域名 → 报「不存在解析记录，如需自动创建请把 create 设为 true」。
7. 断开 Wi-Fi 用蜂窝/连代理后再测：若 `/refresh` 检测到的 IP 是代理出口 IP 而非家宽 IP，检查 IP 检测域名是否走 DIRECT（或设置 `ip_policy: "DIRECT"`）。
8. 等待 5 分钟以上（或改小 cron 间隔）确认定时刷新自动执行且 IP 未变时不产生厂商 API 调用（可看厂商审计日志/状态时间戳 `synced_at` 不变）。
9. VPS 侧：`apply` 后从非白名单 IP 执行 `ssh`/访问端口应超时；把该 IP `add` 并 `apply` 后恢复；`reboot` 后 `nft list table inet shaddns` 仍存在；DDNS 域名换 IP 后 5 分钟内白名单自动放行新 IP 并撤销旧 IP。

## 常见问题

- **Safari 打开 `http://shaddns.set/...` 没反应/报错**：确认 Shadowrocket VPN 已连接且模块已启用；确认链接是 `http://` 而不是 `https://`。即使页面提示网络错误，只要收到 ShadDNS 通知就说明脚本已执行（结果以通知和 `/status` 为准）。
- **检测到的 IP 是 VPS/代理出口 IP**：`$httpClient` 走 Shadowrocket 分流。给 `4.ipw.cn`、`myip.ipip.net` 等检测域名加 DIRECT 规则，或在配置里加 `"ip_policy": "DIRECT"`。
- **定时刷新不准时**：iOS 会限制后台调度，锁屏/低电量/切换网络时可能延后；对实时性要求高就手动 `/refresh`，且 VPS 侧白名单跟随 DDNS 最多再延迟 5 分钟。
- **刚推送后模块/脚本 404**：raw.githubusercontent.com 对新文件有 CDN 缓存，等几十秒或强制刷新模块即可。
- **模块脚本更新**：删掉模块重新添加同一链接即可拉到最新版本。

## 文件

```text
Shadowrocket/shaddns/
├── shaddns.module            # Shadowrocket 模块（导入链接指向它）
├── shaddns.js                # 模块全部逻辑（无第三方依赖，可单独复用）
├── config-helper.html        # 本地配置生成器（生成 /set 链接）
├── config.example.json       # 配置示例
├── README.md                 # 本文件
├── DESIGN.md                 # 设计文档：模块结构 / 配置项 / 预期行为 / 异常处理 / 验证要点
├── vps/shaddns-whitelist.sh  # VPS 侧默认拒绝 + 白名单（nftables + systemd）
└── tests/run-tests.js        # 本地自动化测试（Node，29 项）
```
