# DSH 自托管 24x7 Cloud Hub 部署套件

[English](README.md) | 中文

本目录提供一套安全硬化、开箱即用的 Docker Compose 部署栈，用于将 DeepSeek Harness（DSH）作为单主 24x7 Cloud Hub 运行在自动 TLS（Caddy）或私有 Tailnet（Tailscale）之后，并配套持续 SQLite WAL 复制（Litestream）与原子加密快照（`restic`）。

## 信任模型与架构

- **单主自托管 Cloud Hub 为信任根**：全部 43 个外部插件、DSH-FS（`~/.dsh/fs`）、会话事件日志与 LLM 凭据均集中在加固后的 Hub；配对 `dshd` 守护进程通过出站 WSS（`/api/daemon/ws`）以传输层 Noise_NK 与 Ed25519 双向公钥钉扎接入，绝不在 URL 或系统服务单元文件中嵌入令牌。
- **默认 fail-closed Web 认证**：`@deepseek-ai/dsh-host-authentication-session` 作为唯一的 Web `AuthenticationProvider`，并通过只读 [policy.overlay.yml](policy.overlay.yml) 锁定安全策略。在使用 `dsh auth set-user` 创建运维账号之前，所有登录尝试与受保护路由均返回 `HTTP 503`。从旧版 `?token=` 部署迁移见 [MIGRATION-AUTH-SESSION.md](MIGRATION-AUTH-SESSION.md)。
- **四卷状态分离**：`dsh_auth`（`/data/auth`，`0700` 权限凭据 + `auth.key` + `sessions.sqlite`）、`dsh_state`（`/data/dsh`，DSH-FS + JSONL/SQLite 会话 + storages + profiles）、`dsh_cache`（`/data/dsh/cache`，可随时重建的 FTS5 缓存，明确排除出备份）以及 `dsh_home`（`/data/home`）。
- **明确绑定地址**：`dsh --profile web` 拒绝通配监听地址（`0.0.0.0` / `::`）。[scripts/hub-entrypoint.sh](scripts/hub-entrypoint.sh) 自动解析私有桥接网络 `dsh_net` 上容器的非回环 IPv4，且绝不向宿主机直接暴露 `3080` 端口。

## VPS 规格建议

代码编译、测试与本地仓库工具均运行在配对的 `dshd` 节点上，Cloud Hub 稳态内存占用通常为 500 MB 至 1.2 GB（提前在构建机或 CI 推送私有容器镜像，避免在生产 VPS 上编译）。

| 档位 | 推荐配置 | 适用场景 |
|---|---|---|
| 起步档 | 2 vCPU / 4 GB RAM / 40 GB NVMe | 1 台 Cloud Hub + 3-8 台配对 `dshd`，使用预构建镜像 |
| 推荐主力档 | 4 vCPU / 8 GB RAM / 80 GB NVMe | 1 台 Cloud Hub + 10-20 台配对 `dshd` + 充裕 FTS5/页面缓存 + 可选备份伴生容器 |
| 异地备份存储 | S3 兼容对象存储（R2 / B2 / S3，10-50 GB） | Litestream 实时 SQLite WAL 复制 + 每小时 `restic` 快照 |

## 快速启动（一条命令拉起）

1. 将 `dsh.example.com` 的 `A` / `AAAA` 记录指向你的 VPS，并放行入站 TCP `80` 与 TCP/UDP `443`（若使用下方 Tailscale 纯私网模式，则保持公网端口关闭）。
2. 从 [.env.example](.env.example) 复制生成私有 `.env` 文件：

```bash
cd deploy/cloud-hub
cp .env.example .env
chmod 600 .env
```

3. 编辑 `.env`，填入 `DSH_HUB_IMAGE`、`DSH_DOMAIN`、`DSH_PUBLIC_URL`、`DSH_TRUSTED_HOSTS` 及所需的 LLM API Key（`DEEPSEEK_API_KEY`、`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GEMINI_API_KEY`）。
4. 校验 Compose 变量展开并启动栈：

```bash
docker compose --env-file .env config >/dev/null
docker compose up -d
```

5. 在创建账号前验证 fail-closed 启动状态（`GET /auth/login` 返回 `200`，`POST /auth/login` 返回 `503`）：

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://dsh.example.com/auth/login
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://dsh.example.com/auth/login -H 'content-type: application/json' -d '{}'
```

## 认证与 TOTP 引导初始化

在 `dsh-hub` 容器内创建初始运维账号（密码最少 12 位；避免通过 shell 历史或 `argv` 传入明文密码）：

```bash
# Interactive hidden password prompt:
docker compose exec -it dsh-hub node /app/apps/cli/lib/bin.js auth set-user admin

# Non-interactive stdin alternative (reads from a root-owned 0600 temp file, then removes it):
docker compose exec -T dsh-hub node /app/apps/cli/lib/bin.js auth set-user admin --password-stdin < ./admin.pass
```

检查账号状态并启用 RFC 6238 TOTP 双因素认证：

```bash
docker compose exec dsh-hub node /app/apps/cli/lib/bin.js auth status
```

1. 打开 `https://dsh.example.com/auth/login` 并使用运维账号登录。
2. 进入 **Settings -> Security**，绑定 TOTP 验证器应用，并将一次性恢复码妥善保存在离线密码管理器中。
3. 应急 CLI 控制命令（经由 `docker compose exec dsh-hub node /app/apps/cli/lib/bin.js auth ...` 执行）：`list-sessions`、`revoke-session <id>`、`revoke-all` 与 `disable-totp <username>`。

## 部署模式

### 模式 A：公网 Caddy 自动 TLS（默认）

执行 `docker compose up -d` 会启动 `dsh-hub` 与 `caddy`。[Caddyfile](Caddyfile) 强制执行严格 `Host` 白名单（不匹配的 Host 或 DNS 重绑定返回 `421 Misdirected Request`）、注入 HSTS 与防嵌入安全头，并以 `flush_interval -1` 与零空闲超时代理 `/api/remote.mux` 和未来 `/api/daemon/ws` 的 WebSocket 长连接，保障统一 10 秒心跳不断流。如需将 Web UI 与 `/api/*` 管理面限制为仅 Tailnet 客户端访问、同时保持 `/api/daemon/ws` 可达，请取消注释 [Caddyfile](Caddyfile) 中的 `@non_tailnet_admin` 规则块。

### 模式 B：纯 Tailscale 私网模式（零公网端口）

在宿主机防火墙关闭 `80` 与 `443` 端口，在 `.env` 中填入 `TS_AUTHKEY`，并将 `DSH_PUBLIC_URL=https://dsh-cloud-hub.<your-tailnet>.ts.net` 与 `DSH_TRUSTED_HOSTS=dsh-cloud-hub.<your-tailnet>.ts.net` 写入配置，仅启动 `dsh-hub` 与 `tailscale` 伴生容器：

```bash
docker compose --profile tailscale up -d dsh-hub tailscale
```

[tailscale-serve.json](tailscale-serve.json) 会通过 Tailscale MagicDNS 自动签发 HTTPS 证书并反向代理至 `http://dsh-hub:3080`，同时显式禁用 Tailscale Funnel（`AllowFunnel: false`）。

### 模式 C：混合模式（公网 Caddy 入口 + Tailscale 伴生容器）

在 `DSH_TRUSTED_HOSTS` 中同时列出两个域名（例如 `dsh.example.com,dsh-cloud-hub.<your-tailnet>.ts.net`），配置 `TS_AUTHKEY` 后同时启动公网 Caddy 与 Tailscale 伴生容器（可按需叠加 `--profile backup`）：

```bash
docker compose --profile tailscale --profile backup up -d
```

## 备份与恢复演练

- **持续 SQLite WAL 复制（Litestream）**：在 `.env` 中配置 `LITESTREAM_*` 变量并启用 `--profile backup`。[litestream.yml](litestream.yml) 每 5 秒将 `/data/auth/sessions.sqlite` 与可选的 `/data/dsh/sessions/sessions.sqlite` 同步至 S3/R2（保留 7 天 `168h`），并排除 `/data/dsh/cache`。
- **每小时原子加密快照（`restic`）**：在 `.env` 中配置 `RESTIC_REPOSITORY`、`RESTIC_PASSWORD` 与 S3 凭据，通过 cron 或 systemd timer 调度 `scripts/backup-restic.sh`（保留策略 `24h / 14d / 8w`，使用 SQLite `VACUUM INTO` / `.backup` 原子快照与 `SHA256SUMS` 校验清单，排除 `dsh/cache`）：

```bash
# Dry-run atomic staging and SHA256SUMS verification:
./scripts/backup-restic.sh --dry-run

# Live backup with 5% data-subset integrity verification:
./scripts/backup-restic.sh --verify

# Local directory test mode (no remote S3 required):
./scripts/backup-restic.sh --mode local --data-root ./test-data --local-dir /tmp/dsh-backup-test
./scripts/restore-drill.sh --local-dir /tmp/dsh-backup-test
```

- **每月非破坏性恢复演练**：执行 `./scripts/restore-drill.sh`，将快照恢复到独立 `0700` 临时目录而不触碰线上数据卷，自动验证 `SHA256SUMS`、SQLite `PRAGMA integrity_check`、`credentials.json`、32 字节 `auth.key`、JSONL 会话语法以及 `dsh/cache` 排除规则。

## 72 小时稳定性烤机与恢复演练清单

在将日常工作流迁往新的 Cloud Hub 前，逐项确认以下检查：

- [ ] `docker compose ps` 连续 72 小时显示 `dsh-hub` 为 `healthy`，且无 OOM 杀死或非预期重启（`docker inspect --format '{{.RestartCount}} {{.State.OOMKilled}}'`）。
- [ ] 未认证访问 `GET /` 返回 `401`，向 Caddy 发送错误 `Host` 头返回 `421`，`POST /auth/login` 连续失败 5 次后触发限流锁定。
- [ ] 运维账号已启用 TOTP 双因素认证，且一次性恢复码已在离线存储中核对无误。
- [ ] WebSocket 多路复用（`/api/remote.mux`）在浏览器刷新及移动/笔记本网络切换场景下保持稳定，无代理超时断连。
- [ ] Litestream 日志显示 `/data/auth/sessions.sqlite` 的 WAL 快照持续成功写入 S3/R2。
- [ ] `scripts/backup-restic.sh --verify` 按计划成功，`scripts/restore-drill.sh` 以退出码 `0` 通过并记录实测 RTO。
- [ ] 已演练回滚至上一个固定的 `DSH_HUB_IMAGE` 镜像摘要并验证服务正常恢复。

## 回滚步骤

1. **固定上一版本镜像标签或摘要**：将 `.env` 中的 `DSH_HUB_IMAGE` 改回上一个已验证的不可变标签或 `@sha256:...` 摘要，并仅重建 `dsh-hub`：

```bash
docker compose up -d --no-deps dsh-hub
docker compose ps dsh-hub
```

2. **发生数据损坏或异常迁移时的状态恢复**：停止 `dsh-hub` 与 `litestream`，使用 `./scripts/restore-drill.sh --snapshot <id> --keep-dir /tmp/dsh-restore` 校验目标快照，将通过校验的 `auth/`、`dsh/` 与 `home/` 回写至对应数据卷（保持 `DSH_UID:DSH_GID` 属主与 `/data/auth` 的 `0700` 权限），如需按时间点恢复可叠加 Litestream WAL 重放（`litestream restore -config /etc/litestream.yml -timestamp <RFC3339> /data/auth/sessions.sqlite`）。
3. **重启与核验**：执行 `docker compose up -d` 重新拉起服务，确认 `dsh-hub` 达到 `healthy` 状态，执行 `dsh auth status` 核对账号，最后清理 `/tmp/dsh-restore`。
