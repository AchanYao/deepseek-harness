---
kind: upgrade-guide
description: "ACP 会话在默认的 `write` mode 下会先询问文件变更与命令执行，并公布 `full`/`write`/`ask` 三种 mode、支持 `session/load`、接受 `_meta.appendSystemPrompt`、在提示词响应中回报 token 用量。"
---

# ACP 自动化会话在 `write` mode 下先询问写入

[English](guide.md) | 中文

## 变更

`dsh --profile acp` 现在会公布 ACP 会话 mode、响应 `session/load`、在 `session/new`、`session/load` 与 `session/resume` 上接受 `_meta.appendSystemPrompt`，并在成功的提示词响应中回报累计 token `usage`。会话的组合权限决定其初始 mode：`workspace-write` 组合——即随附默认值——解析为 `write`，它会在文件变更、命令执行与没有只读约定的工具之前询问。此前这些调用在 workspace 沙箱内无需授权即可执行。

这些 mode 同样覆盖委派到 ACP 会话下面的 Agent：子会话的调用遵循根会话的 mode，其授权询问会送到驱动根会话的客户端。委派此前会把子会话的授权策略固定为 `never`，使子会话的每次询问都自动被拒；本服务器现在为自己的子会话记录 `ask`，因为 ACP 客户端是程序化回答方。子会话的调用不会作为 `session/update` 流出，因此其请求在 `toolCall.title` 中带上工具名。

影响范围：在默认组合下运行且从不回答 `session/request_permission` 的 ACP 客户端，其工具调用现在会以授权错误失败；会委派工作并因此观察到新的子会话询问的客户端；比对 `initialize` 能力对象或提示词响应完整内容的客户端；以及录制型 ACP 会话夹具。

## 迁移

1. 无法回答授权的客户端应在 `full` 中创建会话，该 mode 选择 danger-full-access 权限 preset：
   ```ts
   const { sessionId } = await client.newSession({ cwd, mcpServers: [] })
   await client.setSessionMode({ sessionId, modeId: 'full' })
   ```
   以 `DSH_PERMISSION_MODE=danger-full-access` 启动子进程会让每个新会话获得同一 mode。
2. 若客户端需要这些询问，就回答 `session/request_permission`；`write` 会话对每次文件变更与命令都会询问，客户端选择的选项是唯一授权。
3. 放宽精确比对：`initialize` 能力包含 `loadSession: true`，会话响应包含 `modes`，提示词响应在提供方回报时包含 `usage`。
4. 迁移验证：对一个会写入一个文件的 `write` 会话发起提示词，文件变更会以 `session/request_permission` 到达；同一提示词在 `full` 下无需该请求即可完成。
5. 同样要回答委派产生的询问：会委派的 `write` 或 `ask` 会话现在会为每次子会话调用单独发出请求，且使用根会话 id。只处理自身工具调用 id 的客户端必须按 `toolCall.title` 或 `toolCall.toolCallId` 区分它们，因为此前没有对应的 `tool_call` 更新。