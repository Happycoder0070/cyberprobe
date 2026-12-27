# CyberProbe

面向 **Debian 11/12/13（512MB–1GB RAM 低配 VPS）** 的轻量级自托管主机探针与入侵监测平台。

- **纯 Go 单二进制（`CGO_ENABLED=0`）**：开箱交叉编译 `linux/amd64` 与 `linux/arm64`，零外部运行时依赖。
- **出向 WSS 长连**：Agent 主动出向连接控制面，控制面无需存放任何 SSH 私钥，也不主动 SSH 连接被控节点。
- **SQLite WAL 分层存储**：默认开启 `WAL`、`synchronous=NORMAL`、`busy_timeout=5000`，明细（7 天）与小时聚合（90 天）自动降采样与 TTL 清理。
- **科幻朋克内嵌面板**：单文件零构建 HTML 通过 Go `embed` 打包进 Server，高对比度等宽字体（`tabular-nums`），WebSocket 节流增量渲染，零外链 CDN、零遥测。
- **开源安全隔离**：真实配置、私有 IP/路径白名单与入侵检测规则全部外置，公共源码仓库零机密、零私有特征。
- **供应链安全一键升级**：强制 `SHA-256` + 离线 `Ed25519` 验签（无跳过开关），支持备用镜像回退、原子替换、健康检查与失败自动回滚。

---

## 功能总览

| 模块 | 能力 |
| :--- | :--- |
| **基础监控** | 纯 Go 解析 `/proc/*` 与 `syscall.Statfs`，采集 CPU、内存、磁盘、Load1、网卡实时 RX/TX 吞吐，以及按自然月上下行分桶累计流量（抗重启/跨月连续累加，支持配置 `traffic_timezone`，面板单机卡与顶部总览全节点月总流量实时展示） |
| **节点控制面** | PBKDF2 管理员登录与限流会话、热新增/删除/改备注、一次性节点 Token 签发（仅存 SHA-256 哈希）、吊销秒踢在线 Agent、Token 轮换 |
| **入侵检测** | 首次纳管静默建立 `ssh_key` / `process` / `service` 基线；监控 `authorized_keys` 变更（仅上报 `SHA256:` 指纹，不含原始公钥）、`/var/log/auth.log` + `journald` 双兼容游标审计、异常 root 登录、SSH 暴力破解、可疑进程与新增 systemd 服务 |
| **Telegram 告警** | 有界异步队列、分级阈值过滤（`info` / `warn` / `high` / `critical`）、冷却期去重合并、错误日志全脱敏 |
| **安全自升级** | 控制面下发签名升级任务、备用镜像 URL 回退、强制 `SHA-256` + `Ed25519` 验签、备份旧版、原子替换、健康检查与重启失败自动回滚并上报 `rolled_back` |

---

## 快速启动（本地体验）

```bash
# 1. 复制脱敏示例配置（真实配置已在 .gitignore 中忽略）
cp configs/server.example.yaml configs/server.yaml
cp configs/agent.example.yaml configs/agent.yaml
cp configs/rules.example.yaml configs/rules.yaml

# 2. （可选）生成管理员密码哈希，填入 configs/server.yaml 的 admin.password_hash
go run ./cmd/server -gen-password-hash

# 3. 启动控制面（若未配置密码，启动日志会打印一次性随机登录密码）
go run ./cmd/server -config configs/server.yaml
```

浏览器打开 `http://127.0.0.1:8080` 登录面板，点击 **`+ ADD NODE`** 即可热纳管节点并复制包含一次性 Token 的 `agent.yaml` 片段。

启动探针端：

```bash
go run ./cmd/agent -config configs/agent.yaml
```

---

## 生产部署（Debian 11/12/13）

> 完整分步生产部署指南见 **[docs/DEPLOY.md](docs/DEPLOY.md)**。

### 1. 构建多架构二进制

```bash
VERSION=0.6.0 ./scripts/release.sh
# 产物位于 dist/：cyberprobe-{server,agent}-linux-{amd64,arm64}、checksums.txt、release-manifest.json
```

### 2. 控制面反向代理（WSS 示例）

建议在 Server 前放置 Caddy 或 Nginx 终止 TLS（请将 `probe.example.com` 替换为您自己的域名）：

```caddyfile
probe.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### 3. 一键安装 / 卸载 Agent（systemd 托管）

```bash
# 远程安装（强制 SHA-256 校验，拒绝未校验下载）
sudo ./scripts/install-agent.sh install \
  --server-url "wss://probe.example.com/ws/agent" \
  --token "REPLACE_WITH_NODE_TOKEN" \
  --asset-url "https://github.com/owner/cyberprobe/releases/download/v0.6.0/cyberprobe-agent-linux-amd64" \
  --sha256 "REPLACE_WITH_64_HEX_SHA256" \
  --public-key "REPLACE_WITH_ED25519_PUBLIC_KEY_B64" \
  --rules-path "/etc/cyberprobe/rules.yaml"

# 卸载（加 --purge 会同时删除 /etc/cyberprobe）
sudo ./scripts/install-agent.sh uninstall
```

---

## 公共仓库与私有规则/配置隔离

推荐采用双仓模式，确保开源仓库零机密、零私有特征：

- **公共引擎仓（`cyberprobe`）**：仅包含通用源码、测试、`configs/*.example.yaml` 占位符示例与安装/发布脚本。
- **私有部署仓（如 `cyberprobe-private`）**：存放真实的 `server.yaml`、`agent.yaml`、`rules.yaml`（私有 IP/CIDR 白名单、进程黑名单、路径白名单）、部署清单等。

[.gitignore](.gitignore) 已默认屏蔽 `configs/*.yaml`（放行 `*.example.yaml`）、`data/`、`*.db`、`*.key`、`*.pem`、`*.minisign`、`dist/` 等敏感路径。

---

## 离线签名与一键升级流程

1. **离线生成发布签名密钥对**（私钥务必离线保存，切勿提交 Git）：
   ```bash
   cyberprobe-server -gen-release-key
   ```
   将 `public_key` 配置到各节点 `/etc/cyberprobe/agent.yaml` 的 `upgrade.public_key`。

2. **离线对发布包计算摘要与签名**：
   ```bash
   export CYBERPROBE_SIGNING_PRIVATE_KEY="REPLACE_WITH_OFFLINE_PRIVATE_KEY"
   cyberprobe-server -sign-file dist/cyberprobe-agent-linux-amd64
   ```
   或者在运行 `./scripts/release.sh` 时传入 `CYBERPROBE_SIGNING_PRIVATE_KEY`，自动填充 `dist/release-manifest.json`。也支持使用 `minisign` 对 `checksums.txt` 进行离线签名。

3. **面板一键推送**：在在线节点卡片点击 **`UPGRADE`**，填入目标版本、主下载地址、可选备用镜像 URL、`sha256` 与 `signature`。Agent 会自动完成下载、强制验签、备份旧版、原子替换、健康检查与失败自动回滚。

---

## 安全与开源自检

发布或同步 Public 仓库前，请逐项核对 [OPENSOURCE-CHECKLIST.md](OPENSOURCE-CHECKLIST.md)，并执行密钥扫描：

```bash
gitleaks detect --source . --redact
```

本项目默认零遥测、零外部数据回传、零硬编码密钥。

---

## License

[MIT](LICENSE)
