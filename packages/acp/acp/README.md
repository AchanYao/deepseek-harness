---
description: "Automation-only ACP (Agent Client Protocol) server for programmatic clients and maintainers driving DeepSeek Harness agents over JSON-RPC stdio."
kind: "package-reference"
---

# @deepseek-ai/dsh-acp

English | [中文](README.zh.md)

## Summary

`dsh-acp` lets trusted programs automate persistent DeepSeek Harness agents through the standard [ACP](https://agentclientprotocol.com): create, load, or resume sessions, append deployment rules, select a model, reasoning effort, and permission mode, attach MCP servers, submit or cancel work, receive semantic updates, and close sessions independently. Choose it for out-of-process subagents, test runners, and scripted controllers; it intentionally omits DSH-specific presentation data and interactive UI features. Persistence supports listing, loading, resuming, and closing sessions across process restarts, but deletion, forks, and additional directories are unsupported. Run `pnpm dsh --profile acp` to start the server; use `dsh-subagent-acp` as the repository client.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

Use this package when a script, test runner, or another harness needs to run agent work end to end through a standard automation protocol. The common path is: start the server, create or resume a session, optionally mount MCP servers and select model options, send a prompt, consume semantic updates, and close the session.

### When to choose it

Choose it when automation should own the interaction: an out-of-process subagent, test runner, or scripted controller that manages persistent sessions, tools, model selection, and permissions. Avoid it when a human needs DSH-specific presentation cards, plans, titles, todos, terminal views, or elicitation; this server intentionally exposes only the standard ACP v1 surface.

### Minimal configuration

Every session the server creates uses the provider and model configured here. Both fields are optional so another agent or request listener can supply them; the runnable demo composition sets both. Stdout carries only protocol traffic, so keep logging off it.

```yaml
- name: '@deepseek-ai/dsh-acp'
  config:
    provider: deepseek-official
    model: deepseek-v4-pro
```

| Field | Default | Meaning |
|---|---|---|
| `provider` | — | Provider route for every session's agent |
| `model` | — | Model for every session's agent |
| `sessionListPageSize` | `100` | Maximum summaries returned in one `session/list` page |

The generated [configuration catalog](../../../docs/config-catalog.md#deepseek-aidsh-acp) is the exhaustive source for every accepted field and its JSDoc.

### Start a server

`pnpm dsh --profile acp` starts the shipped stdio server. The `acp` profile mounts session persistence, so clients can list, resume, and close persistent sessions. [`@deepseek-ai/dsh-subagent-acp`](../../subagent/subagent-acp/README.md) starts the same profile for out-of-process delegation.

<a id="protocol-contract"></a><a id="standard-acp-v1-surface"></a>
### Protocol contract

One connection can run several sessions at once, each independent. The calls a client makes:

| Call | What you get |
|---|---|
| `initialize` | Stable ACP v1 plus `session/list`, `session/resume`, `session/close`, Streamable HTTP MCP support, and `agentCapabilities._meta.dsh.steer` (`{ version: 1, method: "_dsh/session/steer" }`); image prompts only when the durable attachment store and configured exact route support them. |
| `authenticate` | Immediate success; the server requires no authentication. |
| `session/new` | A fresh persistent agent whose absolute workspace, recorded by its canonical path, and stdio or HTTP MCP servers are validated before publication, plus its complete configuration-option state. |
| `session/list` | Deterministic newest-first pages of persisted, resumable root sessions; an optional absolute `cwd` filter uses physical-directory identity where possible. |
| `session/resume` | A persisted inactive session whose canonical workspace is verified before composition; its log is restored without replaying old updates. |
| `session/load` | The same verified restoration plus ACP history replay: committed prompts, assistant thinking and text, and each tool lifecycle arrive as `session/update` notifications before the response, and nothing re-executes. |
| `session/close` | Quiescent cancellation, update draining, descendant disposal, persistence flush, and disposal of only the addressed Agent scope. |
| `session/set_config_option` | A serialized update to the advertised `model` or `reasoning_effort`, returning the complete resulting state. |
| `session/set_mode` | A switch to one advertised `full`, `write`, or `ask` mode, recorded as that session's durable permission preset and announced with `current_mode_update`. |
| `session/prompt` | Ordered text, resource links, and supported images, one prompt at a time per session; settlement follows root and descendant completion plus ordered update delivery. |
| `_dsh/session/steer` | Fast-ack mid-turn input (`{ accepted: true, messageId }`) injected into the active claimed turn's `next-step` inbox without lifting `session/prompt` single-flight semantics; rejects unavailable turns with `-32010` (`data: { code: "STEER_UNAVAILABLE", reason }`). |
| `session/cancel` / `$/cancel_request` | The prompt-owned cancellation path; without an ACP prompt in flight it cancels autonomous work, while unknown session ids are no-ops. |
| `session/update` | Assistant messages and thoughts (committed by default), generic tool lifecycle, configuration changes, and context usage, serialized per session. |
| `session/request_permission` | A permission prompt with one-shot allow/reject choices; your client can answer automatically. |

Session listing, resume, and load admit ordinary forks, including historical logs with `parentSession`; `origin: subagent` remains excluded.

`session/new`, `session/load`, and `session/resume` accept `_meta.appendSystemPrompt`. A non-blank string appends a deployment rule after the base prompt sections under the stable section name `paseo:append-system-prompt`; it never replaces the harness identity or the deployment persona. The same text on a later restore re-admits nothing, while changed text arrives as the ordinary system-prompt delta a model switch would produce. A blank or absent value appends nothing, and any other type is rejected as invalid parameters.

Set `_meta.streamAssistantChunks: true` on `session/new`, `session/load`, or `session/resume` to receive assistant thoughts and replies on the same stdio connection as the model generates them. Set it on each activation: `false`, `null`, and omission keep committed-only delivery, and other values are invalid parameters. Chunks follow block order, including images. Adjacent text chunks of the same type and message may be combined when writes fall behind.

Set `_meta.promptSteer: true` on `session/new`, `session/load`, or `session/resume` when the client delivers external mid-turn notifications via `_dsh/session/steer`. Set it on each activation: `false`, `null`, and omission default to `false`, and other values are invalid parameters. `_dsh/session/steer` itself accepts `{ sessionId, prompt, _meta? }` regardless of `_meta.promptSteer`, validates blocks strictly (returning `-32602` on malformed or unsupported content), returns `{ accepted: true, messageId }` immediately after queueing into `next-step`, emits no live `user_message_chunk` (replayed on `session/load`), and never cancels pending `session/request_permission` calls server-side; clients that want to clear pending approvals must do so after receiving `{ accepted: true }`. Valid requests arriving while the session is `closing`, `idle`, `admitting` (including before the current prompt's turn is claimed), `cancelling`, or `ending` (after `turn/end` or a turn-end append failure, or when the agent cannot steer) fail with `-32010` (`data: { code: "STEER_UNAVAILABLE", reason }`); bridge disposal, external agent disposal, or persistence failures fail with `-32603`. Cancellation and close clear un-claimed steer input without starting an orphan turn.

When `wait_agent` is available on an ACP root session, the bridge adds the stable section `acp:wait-agent-boundary` explaining that `wait_agent` only watches DSH's in-process `next-step` inbox rather than external MCP or host-orchestrated subagents. The text does not depend on `_meta.promptSteer`, keeping the prompt prefix stable across reconnects. While `_meta.promptSteer` is `false`, a root-only `tools/pre-execute` guard immediately denies `wait_agent` with `WAIT_NO_LOCAL_WAKE_SOURCE` (without triggering approval prompts) unless an unreported `next-step` message, an active local DSH subagent, or an active detached background job owned by the session exists. Attached foreground jobs do not unlock `wait_agent`, and delegated local subagents are unaffected.

Live output is provisional. Each model attempt, including a retry, has a fresh opaque UUID `messageId`; `session/load` replays only committed messages under their persisted IDs, not the live IDs. An incompatible revision of an already streamed prefix or an unreadable image retained in the committed message fails output delivery. Images discarded on interruption and uncommitted attempts do not fail delivery of retained content or a successful retry. The protocol cannot retract provisional content that has already reached the client.

Every successful `session/prompt` reports cumulative token usage for the session as the standard `usage` object, whose four buckets are disjoint: `inputTokens` excludes cache reads and writes, and `totalTokens` is their sum. Because DSH projects these counts from provider reports, a session in which no attempt reported usage omits `usage` rather than publishing zeros. The existing `usage_update` notification keeps reporting context occupancy separately.

The three modes are permission presets: `full` selects `danger-full-access`, `write` selects `workspace-write`, and `ask` selects the profile's approval-only full-access bundle. A session's composed permission decides its initial mode, and the mode gate only raises already-allowed calls to approval questions: `full` asks for nothing, `write` asks for file changes, command execution, and tools without a read-only contract, and `ask` asks for every call. A mode covers every call made on the session's authority, including the calls of Agents delegated below it, whose questions reach the client driving the root session. Delegation pins a child's approval policy to `never` so an unattended child cannot reach a human answerer; this server replaces that pin with `ask` for its own children, because the ACP client answers programmatically. A child call is never streamed as a session update, so its permission request carries the tool name in `toolCall.title`. A client that cannot answer approvals should create its sessions in `full`.

A prompt remains in flight while managed descendants run, while their results trigger later root turns, and while committed output drains. Root work accepted during that output drain joins the same activity interval before completion. Its completion includes the latest root stop reason and any assistant output delivery failure; only the original prompt turn pins the model selection captured at admission. After cancellation stops the active root work, the bridge sends `cancelled` after the updates already queued at the cancellation checkpoint and before later queued updates from that session. The shared connection writer can still be blocked by an independent write. The session remains available for later prompts. Idle descendants with parked inbox messages remain resident but do not delay prompt completion. Closing the session also drains its descendants; if no updates remain, release of the local Agent does not wait for the cancellation response to be written.

A failure to append `turn/start` or `turn/end` rejects the prompt even when a preceding turn completed.

A `session/prompt` request can fail while its input remains queued. That input may run on a later wake, including one triggered by another prompt.

Session configuration offers opaque provider/model choices from the live LLM service catalog and a `reasoning_effort` selector when the exact model declares one. An option change records the Session selection and takes effect at the next model step, including a continuation in the current turn; already prepared step and its retries keep their captured selection. Image admission checks the selection current when admission begins. Resume restores a recorded selection even when no request has used it yet. ACP clients are trusted controllers: stdio MCP entries authorize their absolute commands and environment, HTTP entries authorize their absolute HTTP(S) URLs and headers, and any initial connection or discovery failure rolls back the unpublished Agent. Unsupported surfaces are omitted or rejected: deletion, fork, additional directories, SSE or ACP-transport MCP, commands, plans, terminals, client filesystem operations, and elicitation.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

This section explains how the server realizes the behavior above and points at the code that implements it; the observable behavior is fully covered in [Use this package](#use-this-package).

### Design philosophy

The server is an automation transport with an intentionally standard public protocol. Three commitments shape it:

- **Standard semantic updates only.** The wire carries messages and thoughts, generic tool lifecycle, configuration, and context usage. Opt-in live output uses the same ACP chunk types; raw provider frames and DSH presentation data stay off the wire.
- **Truthful capability and configuration state.** `initialize` advertises only mounted support, topology changes publish complete configuration options, and a prompt pins the exact route it admitted.
- **Quiescence before settlement.** Prompt and close operations settle only after their owned admission, Agent activity, ordered updates, descendants, persistence, and disposal have reached the required terminal state.

### Source map

| File | Role |
|---|---|
| [`src/index.ts`](src/index.ts) | Plugin entry: `Config` schema, `AgentSideConnection` wiring, per-session records, admission and settlement, teardown |
| [`src/content.ts`](src/content.ts) | Wire-content admission and projection: image validation, route recheck, prompt reconstruction, assistant block conversion |
| [`src/codec.ts`](src/codec.ts) | Pure turn-ending to ACP `stopReason` mapping |

### Admission and prompt settlement

Each session permits one in-flight prompt. Admission validates the whole prompt batch, snapshots the selected route, rechecks the exact Agent identity and image capability, persists image attachments, and only then queues the user message — a cancellation that wins admission never enqueues a late turn. Once queued, the session module associates the snapshot with the inbox message until claim and pins the same provider, model, and reasoning effort across prompt variables and every model step in that turn. Per-session update delivery is serialized; committed images are re-read and integrity-verified, so a missing or corrupt image fails the correlated prompt instead of emitting a placeholder. Settlement precedence is explicit cancellation, committed-output failure, interval-wide Agent failure, then the correlated turn ending.

### Teardown and connection ownership

Each session module owns its Agent handle, MCP mounts, future and turn-pinned model selections, prompt slot, update chain, and memoized close operation. Explicit close, client disconnect, and Cordis disposal use the same quiescent teardown: stop new work, cancel prompt admission and Agent activity, drain committed updates, dispose continuable descendants child-first, flush persistence, and release the owned Agent scope. A session close leaves persisted state available for list and resume, and other sessions or frontends sharing the Context remain untouched.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

Read these pages when the package-level contract is not enough: the matching client and the extension-author worked example.

- [dsh-subagent-acp](../../subagent/subagent-acp/README.md) — the out-of-process ACP client that spawns and drives this server.
- [Extension cookbook](../../../docs/cookbook/extension-cookbook.md) — this package as the automation-only worked example for extension authors.

-----

<a id="model-experience"></a>
## Model Experience

### Prompt content

#### What the model sees

`session/prompt` preserves text and image order in one user message: adjacent text concatenates, and a resource link appears as a bracketed `[resource_link name=… uri=…]` reference the model may open with its own tools. Inline image base64 is discarded after batch admission, so the durable message contains only verified attachment references. Protocol metadata, client capabilities, permission choices, and session ids never enter the model request; only the `_meta.appendSystemPrompt` text does, as a persistent system-prompt section of that session.

#### Token effect

Prompt content, tool calls/results, and durable image references remain in that session until compaction. Concurrent sessions retain independent contexts.

#### KV Cache effect

Append-only while the selected route and assembled prefix stay unchanged. A model change starts the next ACP turn on the new route.

### Permission decisions

#### What the model sees

Nothing directly. The owning tool records its allowed, rejected, cancelled, or unavailable outcome through the normal tool-result path.

#### Token effect

Only the owning tool result contributes tokens.

#### KV Cache effect

Append-only through the owning tool result.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>


These limits define when this package is a poor fit or needs special operational care. They are current package constraints, not a protocol comparison or a task backlog.

- **One primary workspace** — additional directories remain unsupported.
- **Raster prompt images only** — PNG, JPEG, WebP, and GIF require a durable attachment store and an exact image-capable route.
- **MCP tools only** — MCP resources and prompts have no DSH consumer.
- **No interactive extensions** — session deletion, fork, commands, plans, terminals, client filesystem operations, and elicitation remain outside this automation surface.
- **Modes only add questions** — a mode raises already-allowed calls to approval questions and never weakens a sandbox or approval denial, so one operation can still need its own escalation approval after the mode question.
- **Delegated children ask through their root** — a child's calls obey the root session's mode; its questions appear as permission requests on the root session and its calls are never streamed as session updates.

<a id="dev-note"></a>
### Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

None.

</details>
