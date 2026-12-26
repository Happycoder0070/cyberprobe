# CyberProbe 生产部署指南

适用于 **Debian 11/12/13（512MB–1GB RAM 低配 VPS）**。以下命令中的域名、Token 与密钥均为占位符，部署时请替换为你的真实值。

---

## 一、前置准备

1. **构建或获取 Release 产物**：
   - 在仓库打上版本标签并推送（如 `git tag v0.5.0 && git push origin v0.5.0`），GitHub Actions 会自动编译 `linux/amd64` 与 `linux/arm64` 二进制并生成 `checksums.txt`。
2. **配置域名解析**：
   - 将控制面域名（如 `probe.example.com`）的 `A` 记录解析到控制面 VPS 公网 IP，并确保 80 / 443 端口可访问。

---

## 二、部署控制面（`cyberprobe-server`）

### 1. 下载二进制并赋权
```bash
curl -fsSL -o /usr/local/bin/cyberprobe-server \
  https://github.com/OWNER/cyberprobe/releases/download/v0.5.0/cyberprobe-server-linux-amd64

chmod 0755 /usr/local/bin/cyberprobe-server
/usr/local/bin/cyberprobe-server -version
```

### 2. 创建目录并生成管理员密码哈希
```bash
mkdir -p /etc/cyberprobe /var/lib/cyberprobe
cyberprobe-server -gen-password-hash
```
输入至少 8 位管理员密码并回车，复制输出的 `pbkdf2_sha256$...` 哈希串。

### 3. （可选）获取 Telegram 告警凭证
1. 在 Telegram 搜索 **`@BotFather`**，发送 `/newbot` 创建机器人，获取 `bot_token`。
2. 打开你新建的机器人对话，点击 **`Start`** 并发送任意一条消息。
3. 执行以下命令获取 `chat_id`（取返回 JSON 中 `"chat":{"id":...}` 的数字）：
   ```bash
   curl -s "https://api.telegram.org/bot<BOT_TOKEN>/getUpdates"
   ```

### 4. 写入控制面配置
```bash
cat > /etc/cyberprobe/server.yaml <<'EOF'
listen_addr: "127.0.0.1:8080"
public_ws_url: "wss://probe.example.com/ws/agent"
db_path: "/var/lib/cyberprobe/cyberprobe.db"

heartbeat_timeout_sec: 45
raw_retention_days: 7
hourly_retention_days: 90
cleanup_interval_min: 60
event_dedup_sec: 300

admin:
  username: "admin"
  password_hash: "REPLACE_WITH_PBKDF2_HASH"
  session_ttl_hours: 24

telegram:
  enabled: false
  bot_token: "REPLACE_WITH_BOT_TOKEN"
  chat_id: "REPLACE_WITH_CHAT_ID"
  min_severity: "warn"
  cooldown_sec: 300
  api_base_url: "https://api.telegram.org"
EOF

chmod 0600 /etc/cyberprobe/server.yaml
```

### 5. 配置 systemd 托管并启动
```bash
cat > /etc/systemd/system/cyberprobe-server.service <<'EOF'
[Unit]
Description=CyberProbe Control Plane
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cyberprobe-server -config /etc/cyberprobe/server.yaml
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now cyberprobe-server
systemctl status cyberprobe-server
```

---

## 三、配置 HTTPS / WSS 反向代理（Caddy）

### 1. 安装 Caddy
```bash
apt update
apt install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg

curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  | tee /etc/apt/sources.list.d/caddy-stable.list

apt update
apt install -y caddy
```

### 2. 配置域名反代并重载
```bash
cat > /etc/caddy/Caddyfile <<'EOF'
probe.example.com {
    reverse_proxy 127.0.0.1:8080
}
EOF

systemctl enable --now caddy
systemctl reload caddy
```

### 3. 验证端口与面板访问
```bash
ss -tulpn
```
确认 `cyberprobe-server` 监听 `127.0.0.1:8080` 且 `caddy` 监听 `:80` 与 `:443` 后，浏览器访问 `https://probe.example.com` 登录控制面面板。

---

## 四、纳管被控 Debian VPS（`cyberprobe-agent`）

### 1. 在面板签发节点 Token
登录控制面面板 → 点击 **`+ ADD NODE`** → 输入节点备注 → 复制弹窗中的 **`Node Token`**。

### 2. 一键安装 Agent（systemd 托管）
```bash
curl -fsSL -o install-agent.sh \
  https://raw.githubusercontent.com/OWNER/cyberprobe/main/scripts/install-agent.sh
chmod +x install-agent.sh

./install-agent.sh install \
  --server-url "wss://probe.example.com/ws/agent" \
  --token "REPLACE_WITH_NODE_TOKEN" \
  --asset-url "https://github.com/OWNER/cyberprobe/releases/download/v0.5.0/cyberprobe-agent-linux-amd64" \
  --sha256 "REPLACE_WITH_64_HEX_SHA256" \
  --public-key "REPLACE_WITH_ED25519_PUBLIC_KEY_B64"
```
如需加载外置私有入侵检测规则，将规则文件放到 `/etc/cyberprobe/rules.yaml` 并在安装命令末尾追加 `--rules-path "/etc/cyberprobe/rules.yaml"`。

卸载 Agent：
```bash
./install-agent.sh uninstall --purge
```

---

## 五、离线签名与一键升级

1. **离线生成发布签名密钥对**（私钥仅本地离线保管，公钥配置到各节点 `upgrade.public_key`）：
   ```bash
   cyberprobe-server -gen-release-key
   ```
2. **离线对新版本二进制计算摘要与签名**：
   ```bash
   export CYBERPROBE_SIGNING_PRIVATE_KEY="REPLACE_WITH_OFFLINE_PRIVATE_KEY"
   cyberprobe-server -sign-file dist/cyberprobe-agent-linux-amd64
   ```
3. **面板推送升级**：在在线节点卡片点击 **`UPGRADE`**，填入目标版本、下载地址（可选备用镜像）、`sha256` 与 `signature` 即可一键下发；Agent 会强制验签、备份旧版、原子替换并在健康检查或重启失败时自动回滚。
