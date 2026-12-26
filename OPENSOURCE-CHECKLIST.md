# 开源安全自检清单（发布 Public 仓库前必过）

## 1. 机密与隐私清零
- [ ] 仓库及 Git 全历史不含任何真实域名、公网/内网 IP、VPS 主机名、备注名
- [ ] 不含任何节点 Token、Telegram `bot_token` / `chat_id`、管理员密码或签名私钥
- [ ] 不含真实 `*.db`、`*-wal`、`*-shm`、`*.log`、导出报表或未打码截图
- [ ] 提交前执行过密钥扫描（如 `gitleaks detect --source .`）
- [ ] 若历史提交曾误交过敏感信息：**直接轮换对应密钥/Token**，必要时以全新初始提交开仓

## 2. 检测规则与防御边界
- [ ] 真实进程黑名单、路径白名单、IP 白名单已外置，不写死在公开源码中
- [ ] 默认配置与示例文件均使用占位符（如 `example.com`、`REPLACE_WITH_TOKEN`）
- [ ] 默认零遥测、零作者服务器回传

## 3. 升级供应链安全
- [ ] Release 产物附带 `checksums.txt` 与离线签名（Ed25519 / `minisign`）
- [ ] Agent 在替换二进制前强制校验 `SHA-256` 与签名，任一失败立即中止
- [ ] 支持备用镜像 URL 回退，防止单点拉包失败
- [ ] GitHub Actions 限制 `GITHUB_TOKEN` 为最小权限，外部 PR 不触发发布 Secret

## 4. `.gitignore` 推荐模板

```gitignore
# 二进制与构建产物
dist/
bin/
build/
cyberprobe-server
cyberprobe-agent
*.exe
*.tar.gz
*.zip

# 本地数据库与运行时数据
*.db
*.db-wal
*.db-shm
data/
logs/
*.log

# 真实配置与私有规则（仅提交 *.example.*）
configs/*.yaml
!configs/*.example.yaml
configs/*.json
!configs/*.example.json
rules/private/
*.env
.env.*

# 密钥与证书
*.pem
*.key
*.crt
*.pub
*.minisign
id_rsa*
id_ed25519*

# IDE 与系统临时文件
.vscode/
.idea/
.DS_Store
Thumbs.db
```