# vpngate-jp-sub：自动真测活的纯日本家宽节点池

基于开源项目 [erick-hj010/vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub)（MIT 协议）构建，结合 GitHub Actions 每 3 小时自动运行 **Mihomo 真实连通性与出口 IP 核验**，只保留真正存活的日本住宅家宽节点（剔除握手失败死节点、机房 IP 及套娃商业 VPN）。

> 本仓库仅包含公开的 VPN Gate 志愿者节点池与脚本，**不含任何个人机场订阅链接、密码或私密凭据**。

## 节点池自动刷新订阅链接

- **jsDelivr CDN（国内/手机拉取推荐）**：  
  `https://cdn.jsdelivr.net/gh/lzpyyy/vpngate-jp-sub@main/vpngate-jp.yaml`
- **GitHub Raw（实时无缓存）**：  
  `https://raw.githubusercontent.com/lzpyyy/vpngate-jp-sub/main/vpngate-jp.yaml`
- **最近测活状态**：[`status.json`](./status.json)

## 电脑（Clash Verge Rev）与安卓手机（FlClash）使用方法

因为国内裸连 OpenVPN 会受干扰，请使用仓库内的 [`jp-home-merge.yaml`](./jp-home-merge.yaml)（机场前置 + 日本家宽自动保鲜合并配置）：

1. 下载 `jp-home-merge.yaml` 到本地设备（电脑或手机）。
2. 用文本编辑器打开，把 `proxy-providers.airport.url` 中的 `<填入你的机场订阅链接>` 替换为你的 Clash 机场订阅链接后保存（**切勿把含真实机场链接的文件上传回公开仓库**）。
3. 导入客户端：
   - **Windows 电脑（Clash Verge Rev）**：将修改后的 `jp-home-merge.yaml` 拖拽/作为「本地配置」导入；确认内核 ≥ Mihomo 1.19.33（推荐 ≥ 1.19.34）；排障时先关闭全局 Merge/Script 覆写，TUN 网络栈选 `system` 或 `mixed`（不要选 `gvisor`）。
   - **Android 手机（FlClash）**：导入本地 YAML 配置文件即可（FlClash 最新版内置 Mihomo ≥ 1.19.34）。
4. 选中 **`🎯 仅日本纯家宽(自动-宁断不串)`**，打开 IP 检测页确认出口为日本住宅运营商（如 NTT、KDDI、SoftBank、Sony 等）。

## 安全与使用纪律

- **注册、登录、验证**：开工前先切到 `📌 日本纯家宽(手动钉死)` 手动固定一个节点，全程不换 IP；节点断了就停手，不要中途跳 IP。
- **高敏感禁区**：重要账号、银行支付、敏感密码**永远不要走志愿者节点**，本线路仅适合地区侦察、比价、查资料及低敏感测试。
- **宁断不串**：默认组在纯家宽全灭时会直接 `REJECT` 断网，避免静默回落到机场机房 IP。
- **防 DNS 泄漏**：请勿在客户端开启强行覆写 DNS，保持配置自带的 `fake-ip` 与走 `#节点选择` 的 DoH 设置。
