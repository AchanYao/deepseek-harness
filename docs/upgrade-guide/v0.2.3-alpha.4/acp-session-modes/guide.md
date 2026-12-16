---
kind: upgrade-guide
description: "ACP sessions now ask before file changes and command execution in the default `write` mode, publish `full`/`write`/`ask` modes, support `session/load`, accept `_meta.appendSystemPrompt`, and report prompt token usage."
---

# ACP automation sessions ask before writes in `write` mode

English | [中文](guide.zh.md)

## Change

`dsh --profile acp` now publishes ACP session modes, answers `session/load`, accepts `_meta.appendSystemPrompt` on `session/new`, `session/load`, and `session/resume`, and reports cumulative token `usage` in a successful prompt response. A session's composed permission decides its initial mode: a `workspace-write` composition — the shipped default — resolves to `write`, which asks before file changes, command execution, and tools without a read-only contract. Previously those calls ran without an approval inside the workspace sandbox.

The modes also cover Agents delegated below an ACP session: a child's calls obey the root session's mode, and its permission questions reach the client driving the root session. Delegation used to pin a child's approval policy to `never`, which made every child question auto-reject; this server now records `ask` on its own children, because the ACP client answers programmatically. A child's calls are never streamed as `session/update`, so its request carries the tool name in `toolCall.title`.

Affected: ACP clients that run under the default composition and never answer `session/request_permission`, whose tool calls now fail with an approval error; clients that delegate work and observe the new child questions; clients that compare the exact `initialize` capability object or the exact prompt response body; and recorded ACP session fixtures.

## Migration

1. For a client that cannot answer approvals, create its sessions in `full`, which selects the danger-full-access permission preset:
   ```ts
   const { sessionId } = await client.newSession({ cwd, mcpServers: [] })
   await client.setSessionMode({ sessionId, modeId: 'full' })
   ```
   Launching the child with `DSH_PERMISSION_MODE=danger-full-access` gives every new session the same mode.
2. Answer `session/request_permission` if the client wants the prompts; a `write` session asks for each file change and command, and the client's option selection is the only grant.
3. Relax exact-match assertions: `initialize` capabilities include `loadSession: true`, session responses include `modes`, and prompt responses include `usage` when a provider reported it.
4. Confirm the migration by prompting a `write` session that writes one file: the file change arrives as `session/request_permission`, and the same prompt in `full` finishes without that request.
5. Answer delegated questions too: a `write` or `ask` session that delegates now raises a separate request per child call, on the root session id. A client that only handles its own tool-call ids must key these by `toolCall.title` or `toolCall.toolCallId`, because no matching `tool_call` update preceded them.