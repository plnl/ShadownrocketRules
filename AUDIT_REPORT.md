# 规则集合校验与优化报告

生成时间：2026-12-17
分析对象：

| 数据库 | 用途 | 总行数 | 规则数 | 数据时间 |
| --- | --- | --- | --- | --- |
| `sr_cnip_ad.db` | 主配置：国内IP直连 + 广告过滤 + 应用分流 | 17,063 | 16,330 | 2026-12 |
| `sr_top500_banlist_ad.db` | 黑名单配置：GFWList + 广告过滤 | 21,879 | 21,872 | 2025-11 |
| `sr_proxy_list.db` | 代理域名列表（海外需代理域名） | 26,420 | 26,419 | 2024-01 |

三个库均为 SQLite（FTS3 虚拟表 `config`），本质是 Shadowrocket `.conf` 配置的数据库存储形式，源自已归档项目 `h2y/Shadowrocket-ADBlock-Rules`（最后更新 2021-04）。

---

## 一、发现的问题

### 1. 外部规则集链接大面积失效（最严重）
配置中的应用分流依赖 `https://whatshub.top/rule/*.list` 共 **32 个 RULE-SET/DOMAIN-SET 链接**，实测全部 301 跳转到 `yfamilys.com`（无关站点），即 **分流规则已全部失效**：Netflix、YouTube、Telegram、Google、Apple 等 30+ 应用分流全部空挂。

35 个外链中仅 3 个仍有效（均为 h2y 归档项目的 conf）。

### 2. 重复规则
| 库 | 完全重复条目 |
| --- | --- |
| `sr_cnip_ad.db` | 3 组：`eclick.baidu.com`、`google-analytics.com`、`taboola.com`（均 REJECT） |
| `sr_top500_banlist_ad.db` | 5 组：上述 3 个 + `news.now.com`、`news.ycombinator.com`（PROXY） |
| `sr_proxy_list.db` | 无 |

跨库重叠：`sr_cnip_ad` 与 `sr_top500` 有 **16,253 条**规则完全相同（广告规则高度冗余）；`sr_top500` 与 `sr_proxy_list` 有 4,584 条重叠。

### 3. 无效规则
- `sr_cnip_ad.db` / `sr_top500_banlist_ad.db`：各 20 条 `DOMAIN-SUFFIX` 带前导点（如 `.maizhenai.cn`、`.criteo.com`），格式不规范。
- `sr_proxy_list.db`：**76 条无顶级域的无效 DOMAIN-SUFFIX**，如 `windows`、`office`、`yahoo`、`guge`、`porn`、`bloomberg`、`playstation`、`sony`、`mcdonalds` 等——这类规则会过度匹配（任何以该词结尾的域名都会被代理），属于错误/污染数据。
- `8.8.8.8/32`、`8.8.4.4/32` 被 REJECT：初判疑似与 DNS 设定冲突，但经用户确认这是其有意修改，属于白名单前置规则，**予以保留**（见下方"用户自定义规则"）。

### 4. 策略冲突（12 组）
11 个广告域名在广告库中被 REJECT、却在 `sr_proxy_list.db` 中被 PROXY，例如 `google-analytics.com`、`doubleclick.net`、`taboola.com`、`googlesyndication.com`、`addthis.com`、`googleadservices.com` 等。另有 1 组 `FINAL` 同时存在 PROXY 与策略选择。**正确做法应为 REJECT 优先**（避免广告域名被代理放行）。

---

## 二、优化方案

1. **分流规则改用活跃维护的源**：应用分流全部改指向本仓库 `Shadowrocket/rules/*.list`（经实测 17 个列表均 200 可用，最近更新 2026-05）；国内直连继续使用 `blackmatrix7/ios_rule_script`（28.8k stars，2026-10 前活跃）。
2. **去广告规则重建**：合并三个库的 REJECT 规则 → 去重 → 修复前导点 → 剔除无 TLD 与 DNS IP 规则 → 广告域名 REJECT 优先，得到 **16,251 条**干净规则，输出为 `rules/AdLocal.list`。
3. **补充活跃广告源**：加入 `privacy-protection-tools/anti-AD` 的 Surge 规则（10 万+ 条，当天更新，中文区命中率最高）作为第二层广告过滤。
4. **保留有效增值内容**：原配置的 500 条 URL Rewrite 拦截规则、214 条 Script（去广告脚本，外部 URL 实测可用）、MITM hostname 全部保留。
5. **General 与用户自定义规则按 sr_cnip_ad.db 原样保留**：用户明确要求 `[General]` 基础设置以 `sr_cnip_ad.db` 为准（含其加入的内网段 `10.82.13.0/24`、`100.99.13.0/24` 与 DNS `system,114.114.114.114,112.124.47.27,8.8.8.8,8.8.4.4`）；`lxp.club` 及其前面的 7 条自定义规则（含 `8.8.8.8/32`、`8.8.4.4/32` REJECT）原样置于 Rule 段最高优先级。`update-url` 例外：保留指向本配置自身的地址，避免自更新链路回退到已归档的 h2y 旧配置。

---

## 三、产出文件

- `Shadowrocket/optimal_adblock.conf` —— 优化后的完整配置（16,251 本地广告规则 + anti-AD + 分流 + 重写 + 脚本 + MITM）
- `Shadowrocket/rules/AdLocal.list` —— 清洗合并后的本地广告规则（16,251 条）
- `AUDIT_REPORT.md` —— 本报告

导入方式：Shadowrocket 一键导入 `optimal_adblock.conf`，或在配置中填写远程地址：
`https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Shadowrocket/optimal_adblock.conf`
