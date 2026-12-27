---
kind: package-reference
description: "面向 DSH Web 的服务端权威登录、可选 TOTP 二步验证、注销与 SQLite 会话管理插件。"
---

# @deepseek-ai/dsh-host-authentication-session

[English](README.md) | 中文

## 概述

为 DSH Web 提供基于本机用户名与强密码（scrypt 派生摘要）、可选 RFC 6238 TOTP 二步验证（含一次性恢复码）以及独立 SQLite 不透明会话存储的唯一服务端权威鉴权方案，不限制并行会话数量，并在注销或终止会话时即时失效并断开实时连接。

## 目录

- [使用此包](#use-this-package)
- [了解实现](#understand-the-implementation)
- [深入探索](#further-exploration)
- [模型体验](#model-experience)
- [已知限制与延后事项](#known-limitations-and-deferred-work)
- [开发备忘](#dev-note)

-----

<a id="use-this-package"></a>
## 使用此包

在 `packages/bundle/web-app/cordis.patch.yml` 中作为 Web 唯一 `AuthenticationProvider` 挂载。首次使用前请通过 `dsh auth set-user <username>` 初始化本机账号；未初始化任何账号时服务保持 Fail-Closed，拒绝所有登录与受保护访问。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `dataDir` | `$DSH_AUTH_DIR` 或 `~/.dsh/auth` | 存放 `credentials.json`、`auth.key` 与 `sessions.sqlite` 的目录（`0700` / `0600`） |
| `idleTimeoutHours` | `24` | 空闲滑动过期时长（小时） |
| `maxAgeDays` | `7` | 会话绝对最大有效期（天） |
| `minPasswordLength` | `12` | 设置或修改密码时的最小长度要求 |
| `rateLimitMaxFailures` | `5` | 触发锁定的失败次数阈值 |
| `rateLimitWindowMinutes` | `15` | 失败计数滑动窗口（分钟） |
| `rateLimitLockoutMinutes` | `15` | 触发锁定后的冷却时长（分钟） |
| `rateLimitMaxBuckets` | `10000` | IP 与用户名各自保留的最大限流桶数量上限 |
| `maxConcurrentPasswordChecks` | `4` | 允许同时进行的 `scrypt` 密码派生并发数上限（单次约 32 MiB 堆内存） |
| `maxQueuedPasswordChecks` | `16` | 密码校验最大等待队列长度，超出立即返回 HTTP 503 `AUTH_BUSY` |
| `totpIssuer` | `DeepSeek Harness` | `otpauth://` URI 中展示的发行方名称 |
| `secureCookie` | `auto` | 控制 `Secure` 与 `__Host-dsh-session` 策略（`auto` 跟随 TLS、`always`、`never`） |
| `logoutCloseTimeoutMs` | `3000` | 撤销会话后等待 Peer 优雅清理的超时毫秒数 |

-----

<a id="understand-the-implementation"></a>
## 了解实现

<details>
<summary>实现细节 — 点击展开</summary>

服务端在 `connection:authentication` 上注册唯一 Web 凭据校验器，在 `/`（未登录返回 HTTP 401）与 `/auth/login` 渲染带每次随机 Nonce CSP 的自包含登录页，在 `/auth/login` 与 `/auth/login/totp` 处理登录及二步验证，并将当前用户信息、注销、会话查询/终止、改密与 TOTP 管理全部收敛在 `auth: 'required'` 的 `/api/auth/*` 路由下。SQLite（`node:sqlite`）仅持久化 256-bit 会话令牌的 `SHA-256` 摘要；撤销时先原子删库，再立即销毁活跃 WebSocket 并释放 `PeerScope`。

客户端注册 `security-sessions` 设置页，并在会话失效返回 HTTP 401 时立即跳转登录页。

</details>

-----

<a id="further-exploration"></a>
## 深入探索

- [Connection](../../client/connection/README.zh.md) — `ConnectionAuthentication` 注册与 Peer 生命周期。
- [Desktop 鉴权](../authentication-desktop/README.zh.md) — 仅限 Electron Desktop 使用的私有 IPC 鉴权。

<a id="model-experience"></a>
## 模型体验

无，鉴权不引入任何模型可见输入。

#### KV 缓存影响

无，鉴权不修改模型请求。

## 已知限制与延后事项

<a id="known-limitations-and-deferred-work"></a>

- 登录失败限流计数存于进程内存，服务重启后会清空冷却状态；SQLite 会话与 TOTP 防重放记录不受重启影响。

<a id="dev-note"></a>
### 开发备忘

<details>
<summary>维护者上下文 — 点击展开</summary>

无。

</details>
