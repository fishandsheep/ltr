# LTR

[英文版](README.en.md)

[![构建状态](https://img.shields.io/github/actions/workflow-status/fishandsheep/ltr/ci.yml)](https://github.com/fishandsheep/ltr/actions)
[![Crates.io 版本](https://img.shields.io/crates/v/ltr-cli.svg)](https://crates.io/crates/ltr-cli)

LTR（Local-to-Remote）是一个基于异步 Rust 的 TCP 隧道工具。它把本地 TCP 服务通过远程中继暴露出去，默认加密传输，并内置一个带网络拓扑与流量可视化的 Web 控制台。

本项目最初从 [ekzhang/bore](https://github.com/ekzhang/bore) 独立 fork 并重写，现已完全独立演进：命令面、传输安全、控制台、分发都为简单易用重新设计，不再承诺与 Bore 客户端或服务端互操作（仅 relay 与客户端均为 ltr 时保证工作）。

## 安装

```sh
npm install -g @qinshower/ltr
# 或
bun add --global @qinshower/ltr
# 或直接运行
npx @qinshower/ltr
# 或
cargo install ltr-cli
```

独立二进制和 SHA-256 校验和见 [Releases](https://github.com/fishandsheep/ltr/releases)。预编译包覆盖 Linux x86_64（静态 musl，可运行于 glibc）、Linux ARM64（glibc ≥ 2.35）、macOS ARM64 与 Windows x86_64；其他目标可通过 `cargo install ltr-cli` 从源码安装。

## 快速开始

**零参数打开控制台**（这是最常见的使用方式）：

```sh
ltr
# LTR web console listening on http://127.0.0.1:7836
```

在浏览器里创建、启动、停止隧道，实时看到每个隧道的网络拓扑（本地服务 → ltr 客户端 → 中继 → 公网访客）与请求流向。控制台隧道配置持久化在 `~/.config/ltr/tunnels.toml`，重启不丢。

所有命令默认后台执行：打印启动信息与日志目录后脱离终端，日志追加在数据目录的 `logs/` 下；加 `--front`（或设 `LTR_FRONT=1`）可保持前台运行。Windows 上暂不支持后台，自动回退前台并提示。

在服务器上启动中继：

```sh
LTR_SECRET=change-me ltr server
```

不开控制台、直接命令行暴露本地端口（裸端口即 127.0.0.1）：

```sh
LTR_SECRET=change-me ltr 8000 -t your-server.example
ltr 192.168.1.5:8000 -t your-server.example -p 9000   # 指定本地地址与远程端口
```

## 默认加密与 TOFU 信任

从 0.1.0 起，加密不再需要任何参数：

- **服务端**默认生成并持久化 TLS 证书（`~/.local/share/ltr/`），启动时打印指纹。
- **客户端**默认走 TLS，首次连接记录服务器证书指纹（TOFU，类似 SSH 的
  `known_hosts`，存储在 `~/.config/ltr/known_hosts`）。之后指纹变化将硬失败并提示
  如何重置——没有跳过校验的选项。
- 服务端启用 TLS 后只接受 TLS 连接，明文客户端会被拒绝。需要明文时，两端都显式使用 `--no-tls`。

显式信任方式仍然可用：

```sh
# 客户端用 CA 验证服务端证书
ltr 8000 -t your-server.example --tls-ca ./ca.pem

# 或直接钉住指纹
ltr 8000 -t your-server.example --tls-fingerprint <sha256>

# 服务端使用已有证书 / 要求客户端证书（mTLS）
ltr server --tls-cert ./cert.pem --tls-key ./key.pem --tls-client-ca ./ca.pem

# 明确关闭加密（例如纯内网）
ltr server --no-tls
ltr 8000 -t your-server.example --no-tls
```

## 远程控制台与 SSH

分别暴露（同时运行两条命令即原来的组合模式）：

```sh
ltr web -t your-server.example    # HTTPS 控制台，远程默认 7836
ltr ssh -t your-server.example    # SSH 隧道（ssh user@your-server.example -p 2222），远程默认 2222
```

远程端口默认固定（`-p` 可改）。如果请求的端口正被中继上一条**已失联**的隧道占着——
例如机器断电重启后留下的旧连接——中继会先要求占用方应答，无人应答就把端口收回交给
新客户端，所以重启后依然拿回原端口。占用方若仍在线，新客户端改用随机端口并在启动信息
里提示；被其他程序占用的端口中继不会去抢。端口接管由中继完成，需要中继也升级到支持
该行为的版本（协议不变，旧客户端连接新中继同样受益）。`ltr -l` 与 Web 控制台始终显示
中继实际分配的端口。

远程模式会在本地终止 HTTPS（自动生成自签名证书与独立 Bearer Token，只打印文件
路径不打印秘密），浏览器登录后 Token 保存在 `sessionStorage`，每个 `/api/*` 请求
都需要携带。受管理的隧道目标保持在回环地址。

## Web 控制台

- **网络拓扑信号轨**：每个运行中的隧道展示四节点数据通路，光点沿轨道流动表示
  请求/响应方向，附实时速率、连接数与累计字节数；停止的隧道拓扑收起。
- **中英双语**：跟随浏览器语言，可手动切换。
- **移动端自适应**：窄屏下拓扑转为纵向信号轨，操作下沉。
- **尊重系统设置**：`prefers-reduced-motion` 时动画降级为静态方向箭头。
- **自动识别服务协议**：隧道启动后控制台自行探测本地服务说的是 http、https 还是 ssh
  等协议；http/https 的「本地服务」与「远程中继」地址可点击并在新标签页打开，ssh 等
  非 Web 协议只展示、不可点击。远程访问控制台时本地地址不可点击（它指向访问者自己的
  机器），请用远程中继地址。
- **外部实例**：本机其他 ltr 进程（如 `ltr ssh`、`ltr 8000`）的隧道同样列出，只读，
  由其所属进程管理。
- 前端零构建（Preact + htm 以 ES Module 内嵌于二进制），单文件分发。

## 配置与实例管理

常用默认值（如 `to`）可以保存到配置文件，之后 `ltr 8000` 即可直达：

```sh
ltr conf set to your-server.example
ltr conf get          # 查看全部参数、当前值与来源
ltr 8000              # 使用配置的 relay
```

配置文件为 `~/.config/ltr/config.toml`（0600）。参数优先级：**命令行 > 配置文件 >
`LTR_*` 环境变量 > 默认值**。`LTR_SECRET`、`LTR_SERVER`、`LTR_TLS_*`、
`LTR_LOG_LEVEL`、`LTR_LOG_JSON`、`LTR_WEB_*` 等环境变量仍然有效。

列出并停止正在运行的实例：

```sh
ltr -l          # 列出已暴露的端口（SVC 列显示本地服务是否在监听）
ltr -s 9000     # 按端口停止
ltr -s          # 交互式选择停止（a 全停，q 取消）
ltr update      # 从 GitHub Releases 自更新（npm/cargo 安装会提示走原渠道）
```

诊断默认人类可读；`--log-level debug` 或 `--log-json` 输出结构化日志。日志不含
Secret 与 Token。

## 与 Bore 的关系

LTR 最初 fork 自 [ekzhang/bore](https://github.com/ekzhang/bore)（见
ACKNOWLEDGMENTS）。0.1.0 起陆续移除了 `bore` 二进制、`BORE_*` 环境变量与
`@qinshower/bore*` npm 包；现在也不再保留 Bore v1 协议互操作承诺——LTR 服务端
只保证与 LTR 客户端工作。仍在使用 Bore 的用户请将两端都迁移到 ltr。

## 开发

```sh
cargo build --workspace
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
npm run npm:check
npm run npm:pack:dry-run
```

LTR 不收集遥测或分析数据。Docker 镜像不在本项目的分发范围内。

## 许可证与上游来源

LTR 使用 MIT 许可证发布。上游归属信息见 [NOTICE](NOTICE) 和
[ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md)。
