# ShadownrocketRules

一套代理分流规则配置，支持 Shadowrocket、Clash Mi、Clash / Mihomo、FlClash、V2rayN 等客户端。

- 国内网站直连，海外网站代理
- AI 服务、YouTube 等专用代理组
- 广告 / 追踪拦截
- 局域网直连
- DNS 防泄漏（Shadowrocket / Clash Mi / FlClash）

---

## 支持的客户端

| 客户端 | 平台 | 配置文件 | 导入方式 |
| --- | --- | --- | --- |
| Shadowrocket | 苹果端 | [`perfect_rules.conf`](./Shadowrocket/perfect_rules.conf) | 一键导入 |
| Clash Mi | 全平台 | [`Clash_mi.js`](./Clash/Clash_mi.js) | 一键导入（覆写脚本） |
| FlClash | 全平台（不含 iOS） | [`FlClash.js`](./Clash/FlClash.js) | 一键导入（覆写脚本） |
| Clash / Mihomo | PC | [`Clash_merge.yaml`](./Clash/Clash_merge.yaml) | 复制粘贴 |
| V2rayN | PC | [`V2rayN.json`](./V2rayN.json) | 下载后配置 |

希望在不同设备上使用统一规则并解决 DNS 泄漏，推荐 **Clash Mi**。

---

## Shadowrocket

macOS / iOS 端使用 [`perfect_rules.conf`](./Shadowrocket/perfect_rules.conf)，一键导入即可。

远程配置地址：

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Shadowrocket/perfect_rules.conf
```

### 优化版去广告配置（推荐）

[`optimal_adblock.conf`](./Shadowrocket/optimal_adblock.conf) 是在校验三份传统规则库（cnip / top500 / proxy_list）后重建的增强配置，特点：

- **双层广告拦截**：本地清洗合并的 16,251 条广告规则（`rules/AdLocal.list`）+ 活跃维护的 [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 10 万+ 条规则。
- **分流全部复活**：原配置依赖的 `whatshub.top` 规则集已失效，改用本仓库持续维护的 `rules/*.list`，实测全部可用。
- **保留增值内容**：500 条 URL Rewrite 拦截、214 条去广告脚本、MITM 配置。

远程配置地址：

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Shadowrocket/optimal_adblock.conf
```

规则校验与优化详情见 [`AUDIT_REPORT.md`](./AUDIT_REPORT.md)。

> 策略组名称（如 `香港节点`、`Netflix`）需与你的订阅节点命名匹配，导入后按需微调。

### ShadDNS 模块（DDNS + VPS 白名单）

可配置的 DDNS 模块：定时/手动检测公网 IP，同步到 Cloudflare / 阿里云 DNS / 腾讯云 DNSPod 的解析记录（IP 未变不调厂商 API），并附带 VPS 侧「默认封锁全部入站、仅放行白名单」的 nftables 脚本。导入模块即可使用，无需 MITM / 证书。

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Shadowrocket/shaddns/shaddns.module
```

配置方法、配置项、异常处理与验证要点见 [`Shadowrocket/shaddns/README.md`](./Shadowrocket/shaddns/README.md) 和 [`DESIGN.md`](./Shadowrocket/shaddns/DESIGN.md)。

---

## Clash Mi

使用 [`Clash_mi.js`](./Clash/Clash_mi.js)，通过覆写脚本一键导入。

获取脚本 Raw 地址后，在 Clash Mi 中依次打开：**核心设置 → 覆写 → 右上角 + → 添加配置链接**，选择 `JS` 类型，粘贴地址并保存。将覆写方式设为 **「内置-覆写」**，然后重启代理连接使配置生效。

远程配置地址：

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Clash/Clash_mi.js
```

---

## FlClash

使用 [`FlClash.js`](./Clash/FlClash.js)，通过覆写脚本一键导入。

获取脚本 Raw 地址后，在 FlClash 中依次打开：**工具 → 进阶配置 → 脚本 → 右上角“添加” → 外部获取 → 通过 URL 导入**，粘贴地址并保存，再在配置中启用该脚本覆写。

远程配置地址：

```text
https://raw.githubusercontent.com/plnl/ShadownrocketRules/main/Clash/FlClash.js
```

---

## Clash / Mihomo

复制 [`Clash_merge.yaml`](./Clash/Clash_merge.yaml) 的全部内容，在客户端的「全局覆写扩展配置」中粘贴并保存，然后选择节点、按需微调代理组即可使用。

---

## V2rayN

下载 [`V2rayN.json`](./V2rayN.json)，在 V2rayN 中依次打开：**设置 → 路由设置 → 添加规则集 → 从文件中导入规则**，选择该文件后按需创建专用代理组与分流规则。

---

## 分流内容

- 国内网站 → DIRECT
- 海外网站 → 代理
- AI 服务 → AI 专用策略
- YouTube → YouTube 专用策略
- 广告 / 追踪 → REJECT
- 局域网 → DIRECT

规则会持续更新和优化。

---

## 免责声明

本项目仅用于网络技术研究、学习以及配置交流。请遵守所在地法律法规以及相关软件、网络服务的平台规则。
