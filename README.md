# MyHomeIP

跨平台（macOS 与 Windows）双引擎网络代理桌面客户端，将 **常规代理（Clash 多订阅 / 分流规则）** 与 **家宽系列锁定（应用 + 域名集合固定住宅出口）** 合二为一，基于原生系统壳层（macOS AppKit `WKWebView` / Windows 原生 `WebView2` 窗口与系统托盘）+ Go 守护进程 (`myhomeipd`) + `sing-box 1.13` 构建。

## 核心特性

1. **双引擎协同（家宽系列优先于常规代理）**
   - **家宽系列锁定**：按「系列 = 关联应用 + 域名规则集合」固定绑定指定住宅 SOCKS5/HTTP(S) 出口，前置跳板默认动态跟随当前「常规代理」生效节点（订阅刷新或节点切换后自动同步，也支持物理网卡直连或自定义固定前置），内置 `SNIBridge` 从 TLS `ClientHello` / HTTP `Host` 还原真实域名，免环境变量注入、免疫国内 DNS 污染。
   - **常规代理（标准 Clash 体验）**：支持一键导入 Clash YAML / Base64 / 节点链接订阅，提供 `规则 / 全局 / 直连` 三种模式、动态地区筛选与延迟测速。
2. **标准 Clash 规则视图与编辑**
   - 独立「规则」视图按优先级完整展示全量生效规则（`Prepend` 前置自定义规则、订阅下发规则、`Append` 后置自定义规则、可编辑大陆域名 / `GEOIP,CN` / `MATCH` 兜底）。
   - 支持可视化规则编辑与标准 Clash `prepend-rules:` / `append-rules:` 文本双向同步（`DOMAIN-SUFFIX`、`DOMAIN`、`DOMAIN-KEYWORD`、`IP-CIDR`、`DST-PORT`、`PROCESS-NAME`）。
3. **企业 VPN 与国内软件零干扰**
   - 采用用户态虚拟网卡（macOS `utun99` / Windows 内置签名 `WinTun` `MyHomeIP` 网卡，`198.51.100.1/30`），自动识别 OpenVPN、WireGuard、Tailscale、ZeroTier、Cisco AnyConnect、FortiClient、深信服 EasyConnect、飞连等企业 VPN 路由与内网 DNS，确保企业内网与国内软件直通不冲突。

## 环境要求

- **macOS 构建与运行**：macOS 14.0+，Go 1.22+（启用 CGO，需 Xcode Command Line Tools），Node.js 20+，`sing-box` 1.13+
- **Windows 运行环境**：Windows 10 / Windows 11 (x64)，零外部依赖（安装包已内置 `sing-box.exe` 与签名 `wintun.dll`）

## 构建与测试

```bash
# 编译前端、Go 守护进程与原生 macOS 客户端并打包签名到 dist/MyHomeIP.app
./scripts/build.sh

# 交叉编译 Windows x64 绿色压缩包与一键安装程序到 dist/
./scripts/build-windows.sh

# 运行全量单元与集成测试
go test -v ./...
```

- **macOS 安装**：将 `dist/MyHomeIP.app` 拷入 `/Applications` 打开，在左下角点击「开启授权」安装一次 `LaunchDaemon` 即可启用完整系统代理与 TUN 接管能力。
- **Windows 安装**：运行 `MyHomeIP-vX.Y.Z-windows-amd64-setup.exe` 一键安装并自动创建桌面与开始菜单快捷方式（或直接解压绿色版 `.zip` 运行 `MyHomeIP.exe`）；普通用户权限即可自动接管系统代理，点击左下角「启用管理员」授权一次即可开启 `WinTun`（TUN 模式）并注册开机免弹窗自启任务。
