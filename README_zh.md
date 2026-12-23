<p align="center">
  <a href="https://github.com/Watfaq/clash-rs">
    <img width="200" src="https://github.com/Watfaq/clash-rs/assets/543405/76122ef1-eac8-478a-8ba4-ca5e54f8e272">
  </a>
</p>

<h1 align="center">ClashRS</h1>

<div align="center">

基于自定义协议、规则分流的网络代理软件（Rust 实现）。

[English](README.md) · **简体中文**


</div>

> [!NOTE]
> **本 Fork 分支特性与说明**：
> - ⚡ **性能与稳定性优化**：针对核心路径进行了大量重构与性能调优，重写了部分协议栈实现。
> - 🚀 **新功能特性**：支持基于 BoringSSL 实现的浏览器 TLS 指纹、VLESS Encryption、VLESS XHTTP、Shadowsocks UOT (UDP-over-TCP)、域名嗅探（TLS SNI / HTTP Host / QUIC SNI）和 H2MUX。
> - ⚡ **eBPF 内核透明代理**：新增基于 eBPF 的高性能透明代理入站，支持内核态直连快路径决策（Direct Fast-Path）（仅限 Linux）。
> - 🎯 **ECMP 源端口优选**：支持为 TCP 与 QUIC 出站自动探测并筛选低延迟 ECMP 路径对应的本地源端口。
> - 🌐 **FullCone NAT 支持**：重构 UDP NAT 机制，代理出站支持 FullCone。
> - 🌐 **灵活的 DNS2 路由引擎**：新增两阶段 DNS 路由子系统，支持对上游 DNS 服务器池（直连 / 代理 Detour / Fake-IP）与分流规则进行更灵活精细的配置。
> - 🪶 **Minimal 轻量版本**：`minimal` feature 在核心协议之外启用 Shadowsocks 和 TUIC；`standard` 进一步启用 SSH、WireGuard、Tailscale 和 Shadowquic；`plus` 再启用 Tor。默认 feature 仍会保留，除非显式指定 `--no-default-features`。
> - 📖 **配置说明文档**：请参阅 [clash-rs-alpha-docs](https://chkayanami.github.io/clash-rs-alpha-docs)。

## ✨ 特性

- 🌈 **灵活的路由分流**：基于源/目标 IP、域名、GeoIP、GeoSite、Rule-Set 等规则进行精确流量调度。
- 📦 **本地防污染 DNS**：支持 UDP / TCP / DoH / DoT / DoH3 上游，并可作为本地 DNS 服务器对外暴露服务；支持 Fake-IP、策略分流（`nameserver-policy`）与纯 IP 反查。
- 🔍 **域名嗅探（Domain Sniffer）**：从 TCP/UDP 首包中零拷贝解密提取 TLS SNI、HTTP Host、QUIC Initial SNI，无缝支持透明代理域名还原与分流规则匹配。
- ⚡ **eBPF 内核线速透明代理**：利用 TC Ingress/Egress 与 Cgroup eBPF Hook 拦截转发流量，并在内核态完成直连 IP 规则快路径转发（Direct Offload），避免用户态开销与数据包拷贝。
- ⚙️ **丰富的出站协议支持**：AnyTLS / Hysteria2 / Shadowquic / Shadowsocks / HTTP(S) / Socks5(TCP/UDP) / SSH / Tailscale / Tor(onion) / Trojan / TUIC / VLESS / VMess / WireGuard(userspace)，各协议分别支持 TCP / HTTP / WebSocket / H2 / gRPC / XHTTP 传输及 TLS / REALITY 安全层。
- 🔀 **多样化入站模式**：HTTP、SOCKS5、Mixed、Shadowsocks、AnyTLS、Redir、TProxy、eBPF 以及 TUN 透明代理。
- 🌍 **动态远程规则/节点加载**：支持订阅与 Rule-Provider 动态更新。

## 📡 协议支持

### 入站协议 (Inbounds)

| 类型 | 说明 | 备注 |
|------|-------------|-------|
| `http` | HTTP 代理 | |
| `socks` | SOCKS5（TCP + UDP） | |
| `mixed` | 单端口混合 HTTP + SOCKS5 | |
| `shadowsocks` | Shadowsocks 入站（支持多用户） | `shadowsocks` 特性 |
| `anytls` | AnyTLS 入站（支持多用户与 GFW 回落伪装） | |
| `ebpf` | eBPF 内核级透明代理（零拷贝线速转发） | Linux；`ebpf` 特性 |
| `tun` | TUN 虚拟网卡设备（透明代理） | `tun` 特性；设备配置因平台而异 |
| `tproxy` | TProxy 透明代理（TCP + UDP） | Linux；`tproxy` 特性 |
| `redir` | TCP 重定向 (Redirect) | Linux；`redir` 特性 |
| `tunnel` | 流量固定目标转发隧道 | |

### 出站协议 (Outbounds)

| 协议 | 传输层 / 安全层 | 备注 |
|----------|-----------|-------|
| `direct` | 直连 | |
| `reject` | 拦截丢弃 | |
| `ss` | plain · obfs-http · obfs-tls · v2ray-plugin-ws · v2ray-plugin-ws-tls · shadow-tls | `shadowsocks` 特性；UDP、UOT v2、H2MUX |
| `socks5` | plain TCP · TLS | |
| `http` | HTTP CONNECT · HTTPS CONNECT | TCP；Basic 认证、自定义请求头 |
| `anytls` | TLS | |
| `trojan` | TCP · WebSocket · gRPC，使用 TLS | TCP/UDP；H2MUX |
| `vmess` | TCP · HTTP · WebSocket · H2 · gRPC；可选 TLS | TCP/UDP；H2MUX |
| `vless` | TCP（`tcp` / `raw`）· HTTP · WebSocket · H2 · gRPC · XHTTP；可选 TLS 或 REALITY | TCP/XUDP；Vision；VLESS Encryption；未启用 Encryption 时支持 H2MUX |
| `wireguard` | UDP (userspace) | `wireguard` 特性（`standard` / `plus` 构建） |
| `hysteria2` | QUIC · obfs-salamander | |
| `tuic` | QUIC (bbr / cubic / new_reno) | `tuic` 特性 |
| `shadowquic` | QUIC · over-stream | `shadowquic` 特性（`standard` / `plus` 构建） |
| `ssh` | SSH 隧道 | `ssh` 特性（`standard` / `plus` 构建） |
| `tor` | 洋葱路由 (Onion) | `onion` 特性 (`plus` 构建) |
| `tailscale` | Mesh VPN | `tailscale` 特性（`standard` / `plus` 构建） |

### UDP FullCone 支持

**前置条件**：入站目标为真实 IP，且未启用域名目标覆写。

**支持入站**：TUN、TProxy、eBPF、SOCKS5

**支持的出站协议**：

- Direct
- Shadowsocks UDP / UOT
- Trojan UDP
- SOCKS5 UDP
- Hysteria2 UDP
- TUIC UDP
- AnyTLS UDP
- H2MUX UDP
- VLESS XUDP

> **说明**：以上仅说明客户端支持能力，实际达成 FullCone 还需代理节点服务端本身提供支持。

### VLESS 与 XHTTP

- **VLESS Encryption**：支持 `mlkem768x25519plus`、`native` / `xorpub` / `random` 模式及 `0rtt` / `1rtt`。Encryption 独立于外层 TLS/REALITY，可搭配上表中的 VLESS 传输方式，无需启用 `shadowsocks` feature；不能与 `smux` 同时启用。
- **Vision 与 ALPN**：支持 `xtls-rprx-vision`，TLS 和 REALITY 均支持配置 `alpn`。XHTTP 上使用 Vision 必须启用 VLESS Encryption。
- **XHTTP**：仅用于 VLESS，采用 Mihomo 风格的扁平 `xhttp-opts`。支持 `auto`、`packet-up`、`stream-up`、`stream-one`，HTTP/1.1 和 HTTP/2，独立下行端点 `download-settings`、连接复用 `reuse-settings`、padding 及会话/序号/数据位置配置。`stream-one` 要求 HTTP/2，且不能配置 `download-settings`；REALITY 也要求 HTTP/2。XHTTP 尚未实现 HTTP/3。

Shadowsocks、Trojan、VMess 和 VLESS 可通过 `smux` / `multiplex` 配置 H2MUX。当前仅实现 `protocol: h2mux`，选择 `smux` 或 `yamux` 协议会被拒绝。XHTTP 的 `reuse-settings` 单独管理 HTTP 连接池。

## 🖥 运行环境支持

- Linux
- macOS
- Windows
  - Windows MSVC 发布包内置 [Wintun](https://www.wintun.net/)。使用 TUN 模式时请以管理员身份运行 ClashRS。选择 `-static-crt` 包可免装 Microsoft Visual C++ 运行库，其余 Windows 包需要对应架构的运行库。


### 本地编译

编译依赖：

* cmake (3.29 或更新版本)
* libclang ([LLVM](https://github.com/llvm/llvm-project/releases/tag/llvmorg-16.0.4))
* [nasm](https://www.nasm.us/pub/nasm/releasebuilds/2.16/win64/) (Windows)

```shell

$ cargo build
```

## 🔨 使用说明

### 示例配置

sample.yaml:

```yaml
port: 7890
```

### 运行
```shell
-> % ./target/debug/clash-rs -c sample.yaml
```

### 命令行帮助
```shell
-> % ./target/debug/clash-rs -h
Usage: clash-rs [OPTIONS]

Options:
  -d, --directory <DIRECTORY>      设置工作目录（相对路径解析基准）
  -c, --config <FILE>              指定配置文件 [默认: config.yaml] [短别名: f]
  -t, --test-config                测试配置有效性并退出
  -v, --version                    输出 clash-rs 版本并退出 [短别名: V]
  -l, --log-file <LOG_FILE>        额外输出日志到文件
      --help-improve               启用崩溃报告以协助改进 clash
      --controller-ipc <IPC_PATH>  指定外部控制器的 IPC 路径 [别名: --ext-ctl-pipe, --ext-ctl-unix]
      --compatibility              启用兼容模式（保持与 mihomo 一致的行为）
  -h, --help                       输出帮助信息
```

## FFI 跨平台开发

### 编译 Apple 平台 Framework

为 iOS 与 macOS 构建 framework：

```shell
git clone https://github.com/CHKayanami/clash-rs.git
cd clash-rs
chmod +x scripts/build_apple.sh
./scripts/build_apple.sh
```

该命令将在 `build` 目录下生成 `clashrs.xcframework`。

## 🔗 相关链接

- [文档手册 (User Manual)](https://chkayanami.github.io/clash-rs-alpha-docs)



## ❤️ 致敬与灵感来源
- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [eycorsican/leaf](https://github.com/eycorsican/leaf)
