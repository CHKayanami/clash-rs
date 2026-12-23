<p align="center">
  <a href="https://github.com/Watfaq/clash-rs">
    <img width="200" src="https://github.com/Watfaq/clash-rs/assets/543405/76122ef1-eac8-478a-8ba4-ca5e54f8e272">
  </a>
</p>

<h1 align="center">ClashRS</h1>

<div align="center">

A custom protocol, rule based network proxy software.

**English** · [简体中文](README_zh.md)


</div>

> [!NOTE]
> **About this Fork**:
> - ⚡ **Performance & Stability**: Extensively refactored and performance-tuned with rewritten core protocol stacks.
> - 🚀 **New Features**: BoringSSL-based browser TLS fingerprints, VLESS Encryption, VLESS XHTTP, Shadowsocks UOT (UDP-over-TCP), Domain Sniffing (TLS SNI / HTTP Host / QUIC SNI), and H2MUX.
> - ⚡ **eBPF Kernel Transparent Proxy**: High-performance in-kernel transparent proxy inbound powered by eBPF with direct fast-path offload (Linux only).
> - 🎯 **ECMP Preferred Source-Port Selection**: Automatically probes and selects low-latency local source ports across ECMP paths for TCP and QUIC outbounds.
> - 🌐 **Full-Cone NAT Support**: Refactored UDP NAT mechanism with full-cone support for proxy outbounds.
> - 🌐 **Flexible DNS2 Routing Engine**: Introduces a two-stage DNS routing subsystem, allowing flexible upstream steering (direct, proxy detour, Fake-IP) and fine-grained rule-based dispatching.
> - 🪶 **Minimal Build**: The `minimal` feature adds Shadowsocks and TUIC to the core protocols; `standard` also adds SSH, WireGuard, Tailscale, and Shadowquic; `plus` adds Tor. Default features remain enabled unless `--no-default-features` is specified.
> - 📖 **Configuration Documentation**: See [clash-rs-alpha-docs](https://chkayanami.github.io/clash-rs-alpha-docs).

## ✨ Features

- 🌈 Flexible traffic routing rules based off source/destination IP/Domain/GeoIP etc.
- 📦 Local anti spoofing DNS with support of UDP/TCP/DoH/DoT remote, and expose it as a local UDP/TCP/DoH/DoT server.
- 🔍 Domain Sniffer for TLS SNI, HTTP Host, and QUIC Initial SNI decryption to enable accurate routing for transparent proxies.
- ⚡ **eBPF In-Kernel Transparent Proxy**: Wire-rate packet interception via TC Ingress/Egress and Cgroup eBPF hooks with direct kernel fast-path offload to eliminate userspace overhead.
- ⚙️ **Outbound Protocol Support**: AnyTLS/Hysteria2/Shadowquic/Shadowsocks/HTTP(S)/Socks5(TCP/UDP)/SSH/Tailscale/Tor(onion)/Trojan/TUIC/VLESS/VMess/WireGuard(userspace) outbounds, with protocol-specific TCP/HTTP/WebSocket/H2/gRPC/XHTTP transports and TLS/REALITY security.
- 🔀 Multiple inbound modes: HTTP, SOCKS5, Mixed, Shadowsocks, AnyTLS, Redir, TProxy, eBPF, and TUN for transparent proxying.
- 🌍 Dynamic remote rule/proxy loader.

## 📡 Protocol Support

### Inbounds

| Type | Description | Notes |
|------|-------------|-------|
| `http` | HTTP proxy | |
| `socks` | SOCKS5 (TCP + UDP) | |
| `mixed` | HTTP + SOCKS5 on a single port | |
| `shadowsocks` | Shadowsocks inbound with multi-user support | `shadowsocks` feature |
| `anytls` | AnyTLS inbound with multi-user support, GFW fallback camouflage | |
| `ebpf` | eBPF in-kernel transparent proxy (zero-copy / line-rate) | Linux; `ebpf` feature |
| `tun` | TUN device for transparent proxying | `tun` feature; platform-dependent device setup |
| `tproxy` | Transparent proxy (TCP + UDP) | Linux; `tproxy` feature |
| `redir` | TCP redirect | Linux; `redir` feature |
| `tunnel` | Routes all traffic to a fixed target | |

### Outbounds

| Protocol | Transports / Security | Notes |
|----------|-----------|-------|
| `direct` | — | |
| `reject` | — | |
| `ss` | plain · obfs-http · obfs-tls · v2ray-plugin-ws · v2ray-plugin-ws-tls · shadow-tls | `shadowsocks` feature; UDP, UOT v2, H2MUX |
| `socks5` | plain TCP · TLS | |
| `http` | HTTP CONNECT · HTTPS CONNECT | TCP; Basic authentication, custom headers |
| `anytls` | TLS | |
| `trojan` | TCP · WebSocket · gRPC, with TLS | TCP/UDP; H2MUX |
| `vmess` | TCP · HTTP · WebSocket · H2 · gRPC; optional TLS | TCP/UDP; H2MUX |
| `vless` | TCP (`tcp` / `raw`) · HTTP · WebSocket · H2 · gRPC · XHTTP; optional TLS or REALITY | TCP/XUDP; Vision; VLESS Encryption; H2MUX without Encryption |
| `wireguard` | UDP (userspace) | `wireguard` feature (`standard` / `plus` builds) |
| `hysteria2` | QUIC · obfs-salamander | |
| `tuic` | QUIC (bbr / cubic / new_reno) | `tuic` feature |
| `shadowquic` | QUIC · over-stream | `shadowquic` feature (`standard` / `plus` builds) |
| `ssh` | SSH tunnel | `ssh` feature (`standard` / `plus` builds) |
| `tor` | Onion routing | `onion` feature (`plus` build) |
| `tailscale` | Mesh VPN | `tailscale` feature (`standard` / `plus` builds) |

### UDP Full-Cone Support

**Prerequisites**: The inbound destination must be a real IP, and domain destination override must be disabled.

**Supported Inbounds**: TUN, TProxy, eBPF, and SOCKS5.

**Supported Outbound Protocols**:

- Direct
- Shadowsocks UDP / UOT
- Trojan UDP
- SOCKS5 UDP
- Hysteria2 UDP
- TUIC UDP
- AnyTLS UDP
- H2MUX UDP
- VLESS XUDP

> **Note**: The above only denotes client-side capabilities; achieving Full-Cone NAT also requires support from the upstream proxy server.

### VLESS and XHTTP

- **VLESS Encryption**: Supports `mlkem768x25519plus`, `native` / `xorpub` / `random` modes, and `0rtt` / `1rtt`. Encryption is independent of outer TLS/REALITY and can be used across the VLESS transports above; it does not require the `shadowsocks` feature. Encryption cannot be combined with enabled `smux`.
- **Vision and ALPN**: Supports `xtls-rprx-vision` and configurable `alpn` for TLS and REALITY. Vision over XHTTP requires VLESS Encryption.
- **XHTTP**: VLESS only, with flat Mihomo-style `xhttp-opts`. Supports `auto`, `packet-up`, `stream-up`, and `stream-one`, HTTP/1.1 and HTTP/2, independent `download-settings`, `reuse-settings`, padding, and configurable session/sequence/data placement. `stream-one` requires HTTP/2 and cannot use `download-settings`; REALITY also requires HTTP/2. HTTP/3 is not implemented for XHTTP.

H2MUX is configured through `smux` / `multiplex` for Shadowsocks, Trojan, VMess, and VLESS. Only `protocol: h2mux` is implemented; `smux` and `yamux` protocol selections are rejected. XHTTP's `reuse-settings` manages its HTTP connection pool separately.

## 🖥 Environment Support

- Linux
- macOS
- Windows
  - Windows MSVC release builds include [Wintun](https://www.wintun.net/). Run ClashRS as administrator to use TUN mode. Choose a `-static-crt` build to avoid installing the Microsoft Visual C++ Redistributable. The other Windows builds use the redistributable for the matching architecture.


### Local Build

Dependencies

* cmake (3.29 or newer)
* libclang([LLVM](https://github.com/llvm/llvm-project/releases/tag/llvmorg-16.0.4))
* [nasm](https://www.nasm.us/pub/nasm/releasebuilds/2.16/win64/) (Windows)

```shell
$ cargo build
```

## 🔨 Usage

### Example Config

sample.yaml:

```yaml
port: 7890
```

### Run
```shell
-> % ./target/debug/clash-rs -c sample.yaml
```

### Help
```shell
-> % ./target/debug/clash-rs -h
Usage: clash-rs [OPTIONS]

Options:
  -d, --directory <DIRECTORY>      Set working directory (config-relative paths resolve from here)
  -c, --config <FILE>              Specify configuration file [default: config.yaml] [short aliases: f]
  -t, --test-config                Test configuration and exit
  -v, --version                    Print clash-rs version and exit [short aliases: V]
  -l, --log-file <LOG_FILE>        Additionally log to file
      --help-improve               Enable crash report to help improve clash
      --controller-ipc <IPC_PATH>  Specify the IPC path for the controller [aliases: --ext-ctl-pipe, --ext-ctl-unix]
      --compatibility              Enable compatibility mode for mihomo-consistent behavior
  -h, --help                       Print help
```

## FFI

### Compile for apple platforms

To create a framework for iOS and macOS platforms

```shell
git clone https://github.com/CHKayanami/clash-rs.git
cd clash-rs
chmod +x scripts/build_apple.sh
./scripts/build_apple.sh
```

This command will generate a `clashrs.xcframework` file in the `build` directory.

## 🔗 Links

- [Documentation](https://chkayanami.github.io/clash-rs-alpha-docs)



## ❤️ Inspired By
- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [eycorsican/leaf](https://github.com/eycorsican/leaf)
