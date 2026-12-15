---
kind: upgrade-guide
description: "ACP sessions now ask before file changes and command execution in the default `write` mode, publish `full`/`write`/`ask` modes, support `session/load`, accept `_meta.appendSystemPrompt`, and report prompt token usage."
---

# ACP automation sessions ask before writes in `write` mode

English | [中文](guide.zh.md)

## Change

`dsh --profile acp` now publishes ACP session modes, answers `session/load`, accepts `_meta.appendSystemPrompt` on `session/new`, `session/load`, and `session/resume`, and reports cumulative token `usage` in a successful prompt response. A session's composed permission decides its initial mode: a `workspace-write` composition — the shipped default — resolves to `write`, which asks before file changes, command execution, and tools without a read-only contract. Previously those calls ran without an approval inside the workspace sandbox.

Affected: ACP clients that run under the default composition and never answer `session/request_permission`, whose tool calls now fail with an approval error; clients that compare the exact `initialize` capability object or the exact prompt response body; and recorded ACP session fixtures.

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