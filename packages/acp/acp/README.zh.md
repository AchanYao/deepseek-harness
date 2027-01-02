---
description: "面向程序化客户端与维护者的仅自动化 ACP（Agent Client Protocol）服务器，用于通过 JSON-RPC stdio 驱动 DeepSeek Harness agent（智能体）。"
kind: "package-reference"
---

# @deepseek-ai/dsh-acp

[English](README.md) | 中文

## 概述

`dsh-acp` 让受信程序通过标准 [ACP](https://agentclientprotocol.com) 自动操作持久 DeepSeek Harness agent：创建、加载或恢复会话、追加部署规则、选择模型、推理强度与权限 mode、挂载 MCP 服务器、提交或取消工作、接收语义更新，并独立关闭会话。进程外 subagent、测试运行器与脚本化控制器适合选择它；它刻意不提供 DSH 专用呈现数据与交互式 UI 功能。持久化支持跨进程重启列出、加载、恢复与关闭会话，但不支持删除、fork 与附加目录。运行 `pnpm dsh --profile acp` 可启动服务器；仓库客户端使用 `dsh-subagent-acp`。

## 目录

- [使用本包](#use-this-package)
- [理解实现](#understand-the-implementation)
- [进一步探索](#further-exploration)
- [模型体验](#model-experience)
- [已知限制与延期工作](#known-limitations-and-deferred-work)
- [开发备注](#dev-note)

-----

<a id="use-this-package"></a>
## 使用本包

当脚本、测试运行器或另一个 harness 需要通过标准自动化协议端到端运行 agent 工作时，使用本包。常用路径是：启动服务器、创建或恢复会话、按需挂载 MCP 服务器并选择模型选项、发送提示词、消费语义更新，再关闭会话。

### 何时选择

当自动化应拥有交互时选择它：管理持久会话、工具、模型选择与权限的进程外 subagent、测试运行器或脚本化控制器。当人类需要 DSH 专用呈现卡片、计划、标题、todo、终端视图或 elicitation 时请避开；本服务器刻意只提供标准 ACP v1 界面。

### 最小配置

服务器创建的每个会话都使用此处配置的提供方与模型。两个字段都是可选的，以便由另一个 agent/request 监听器提供；可运行的演示组合会同时设置两者。Stdout 只承载协议流量，因此请让日志远离它。

```yaml
- name: '@deepseek-ai/dsh-acp'
  config:
    provider: deepseek-official
    model: deepseek-v4-pro
```

| 字段 | 默认值 | 含义 |
|---|---|---|
| `provider` | — | 每个会话 agent 的提供方路由 |
| `model` | — | 每个会话 agent 的模型 |
| `sessionListPageSize` | `100` | 单页 `session/list` 返回的最大摘要数量 |

生成的[配置目录](../../../docs/config-catalog.zh.md#deepseek-aidsh-acp)是每个受支持字段及其 JSDoc 的穷尽式真源。

### 启动服务器

`pnpm dsh --profile acp` 会启动随附的 stdio 服务器。`acp` profile 会挂载会话持久化，因此客户端可以列出、恢复和关闭持久会话。[`@deepseek-ai/dsh-subagent-acp`](../../subagent/subagent-acp/README.zh.md) 会启动同一 profile 来执行进程外委派。

<a id="protocol-contract"></a><a id="standard-acp-v1-surface"></a>
### 协议约定

一个连接可以同时运行多个会话，彼此独立。客户端发出的调用如下：

| 调用 | 你会得到什么 |
|---|---|
| `initialize` | 稳定 ACP v1，以及 `session/list`、`session/resume`、`session/close`、Streamable HTTP MCP 支持与 `agentCapabilities._meta.dsh.steer`（`{ version: 1, method: "_dsh/session/steer" }`）；图片提示词只在持久附件存储和配置的确切路由支持时公布。 |
| `authenticate` | 立即成功；服务器不需要身份验证。 |
| `session/new` | 全新持久 agent；其绝对工作区（以规范路径记录）与 stdio 或 HTTP MCP 服务器会在发布前通过校验，并返回完整配置选项状态。 |
| `session/list` | 按确定的新到旧顺序分页返回已持久化、可恢复的根会话；可选绝对 `cwd` 筛选会尽可能使用物理目录标识。 |
| `session/resume` | 恢复一个已持久化且非活跃的会话；组合前校验其规范工作区，并恢复日志但不回放旧更新。 |
| `session/load` | 在同样的校验后恢复会话，并按 ACP 约定回放历史：已提交的提示词、assistant 思考与文本、每次工具生命周期都在响应前以 `session/update` 通知送达，且不会重新执行任何工具。 |
| `session/close` | 停稳式取消、更新 drain、后代释放、持久化 flush，并且只释放指定 Agent 作用域。 |
| `session/set_config_option` | 串行更新公布的 `model` 或 `reasoning_effort`，并返回完整结果状态。 |
| `session/set_mode` | 切换到公布的 `full`、`write` 或 `ask` mode，记录为该会话持久的权限 preset，并以 `current_mode_update` 通知公布。 |
| `session/prompt` | 有序文本、资源链接与受支持图片，每个会话一次一个提示词；根 Agent 与后代完成且有序更新交付后才结算。 |
| `_dsh/session/steer` | 快速确认的轮次中注入（`{ accepted: true, messageId }`），在不打破 `session/prompt` 单飞语义的前提下写入活跃且已认领轮次的 `next-step` 收件箱；当前轮次不可安全接入时以 `-32010`（`data: { code: "STEER_UNAVAILABLE", reason }`）拒绝。 |
| `session/cancel` / `$/cancel_request` | 提示词所拥有的取消路径；没有进行中的 ACP 提示词时取消自主工作，未知会话 id 则为空操作。 |
| `session/update` | assistant 消息与 thought（默认仅发送已提交内容）、通用工具生命周期、配置变化与上下文用量，按会话串行交付。 |
| `session/request_permission` | 带一次性允许／拒绝选项的权限提示；你的客户端可以自动回答。 |

会话列表、恢复与加载允许普通 fork，包括含有 `parentSession` 的历史日志；`origin: subagent` 仍被排除。

`session/new`、`session/load` 与 `session/resume` 接受 `_meta.appendSystemPrompt`。非空字符串会在基础 system prompt 之后、以固定 section 名 `paseo:append-system-prompt` 追加一条部署规则；它绝不替换 harness 身份或部署 persona。恢复时传入同一文本不会重复注入，变更文本则以普通 system prompt 增量到达。空白或缺失表示不追加，其他类型按无效参数拒绝。

在 `session/new`、`session/load` 或 `session/resume` 设置 `_meta.streamAssistantChunks: true`，即可在同一 stdio 连接上接收模型实时生成的思考与回复。每次激活都要设置：`false`、`null` 或省略该字段均只交付已提交输出，其他值按无效参数拒绝。分片按内容块顺序交付，包括图片。写入跟不上时，同一消息中相邻且同类的文本分片可以合并。

当客户端会通过 `_dsh/session/steer` 投递外部轮次中通知时，在 `session/new`、`session/load` 或 `session/resume` 设置 `_meta.promptSteer: true`。每次激活都要设置：`false`、`null` 或省略默认为 `false`，其他值按无效参数拒绝。`_dsh/session/steer` 本身接受 `{ sessionId, prompt, _meta? }` 且不要求先传 `_meta.promptSteer`，严格校验内容块（非法或不支持内容返回 `-32602`），入队 `next-step` 后立即返回 `{ accepted: true, messageId }`，运行中不发出实时 `user_message_chunk`（由 `session/load` 回放），也不在服务端截断待决 `session/request_permission`；需清理审批的客户端应在收到 `{ accepted: true }` 后自行处理。合法请求在会话处于 `closing`、`idle`、`admitting`（含当前提示词尚未认领轮次）、`cancelling` 或 `ending`（`turn/end` 后、`turn/end` 追加失败后或 agent 不可 steer）时以 `-32010`（`data: { code: "STEER_UNAVAILABLE", reason }`）拒绝；桥接关闭、外部释放 agent 或持久化写入失败返回 `-32603`。取消与关闭会清空未认领 steer 输入，不会启动孤儿轮次。

当 ACP 根会话挂载了 `wait_agent` 时，桥接层会注入稳定的 `acp:wait-agent-boundary` section，说明 `wait_agent` 仅监听本 DSH 进程内的 `next-step` 收件箱，不观测外部 MCP 或宿主编排的子智能体；该文本不随 `_meta.promptSteer` 变化以保持重连时的前缀稳定。当 `_meta.promptSteer` 为 `false` 时，仅作用域为根会话的 `tools/pre-execute` 护栏会在无未报告 `next-step` 输入、无活跃本地 DSH 子智能体且无活跃后台任务（排除 `attached: true` 前台任务）时立即以 `WAIT_NO_LOCAL_WAKE_SOURCE` 拒绝 `wait_agent` 且不触发审批询问；委派的本地子智能体不受影响。

实时输出是暂定内容。每次模型尝试（含重试）都使用新的不透明 UUID `messageId`；`session/load` 仅回放已提交消息，使用落盘 ID 而非实时 ID。已流出前缀出现不兼容修订，或者已提交消息保留的图片不可读取时，输出交付会失败。中断时丢弃的图片和未提交的尝试不会影响保留内容或成功重试的交付。协议无法撤回已经送达客户端的暂定内容。

每次成功的 `session/prompt` 以标准 `usage` 对象回报该会话累计 token 用量，四个桶互斥：`inputTokens` 不含缓存读写，`totalTokens` 为四者之和。由于 DSH 从提供方回报投影这些数字，若会话中没有任何一次尝试回报用量，则省略 `usage` 而不是上报零值。既有的 `usage_update` 通知继续单独回报上下文占用。

三个 mode 就是权限 preset：`full` 选择 `danger-full-access`，`write` 选择 `workspace-write`，`ask` 选择该 profile 只靠授权的 full-access 组合。会话的组合权限决定初始 mode，而 mode 门槛只把已经允许的调用升级为授权询问：`full` 什么都不问，`write` 对文件变更、命令执行与没有只读约定的工具询问，`ask` 对每次调用都询问。mode 覆盖该会话权限范围内的每个调用，也包括委派到它下面的 Agent 的调用，这些子会话的询问会送到驱动根会话的客户端。委派会把子会话的授权策略固定为 `never`，使无人值守的子会话无法触达人类回答方；本服务器把这一定值改成本会话子代理的 `ask`，因为 ACP 客户端是程序化回答方。子会话的调用不会作为 session update 流出，因此其授权请求在 `toolCall.title` 中带上工具名。无法回答授权的客户端应当在 `full` 中创建会话。

受管理后代运行期间、它们的结果触发根 Agent 后续轮次期间，以及已提交输出仍在交付期间，提示词保持进行中。输出交付期间接受的根 Agent 工作会加入同一活动区间，并在该区间完成后结算。最终结果包含最新根轮次的停止原因与所有助手输出交付错误；只有原始提示词轮次固定使用接受时捕获的模型选择。取消停止当前根 Agent 工作后，桥接层先发完取消检查点之前已排队的更新，再发送 `cancelled`，随后发送同会话后来排队的更新。其他独立写入仍可能占用共享连接的写端。会话仍可接受后续提示词。收件箱消息处于停放状态的空闲后代继续驻留，但不延迟提示词完成。关闭会话还会释放其后代；没有待发更新时，释放本地 Agent 无须等待取消响应写出。

即使前一轮已经完成，追加 `turn/start` 或 `turn/end` 失败仍会使提示词请求失败。

`session/prompt` 返回失败时，对应输入仍可能留在队列里。后续唤醒可能执行该输入，新提示词也可以触发唤醒。

会话配置从实时 LLM（大语言模型）服务目录提供不透明的提供方／模型选项，并在确切模型声明推理选项时提供 `reasoning_effort`。选项变更记录 Session 选择，从下一个模型步骤开始生效，包括当前轮次的后续步骤；已准备的步骤及其重试保留捕获的选择。图片准入检查准入开始时的当前选择。恢复会还原记录中的选择，即使尚未有请求使用它。ACP 客户端是受信控制器：stdio MCP 条目授权其绝对命令与环境，HTTP 条目授权其绝对 HTTP(S) URL 与 header；初始连接或发现失败会回滚尚未发布的 Agent。不支持的界面会被省略或拒绝：删除、fork、附加目录、SSE（Server-Sent Events）或 ACP 传输 MCP、命令、计划、终端、客户端文件系统操作与 elicitation。

-----

<a id="understand-the-implementation"></a>
## 理解实现

<details>
<summary>实现细节——点击展开</summary>

本节解释服务器如何实现上述行为，并指出实现它的代码位置；可观察行为已在[使用本包](#use-this-package)中完整说明。

### 设计理念

服务器是刻意采用标准公开协议的自动化传输。三项承诺塑造了它：

- **只发送标准语义更新。** 协议承载消息与 thought、通用工具生命周期、配置与上下文用量。显式开启的实时输出使用相同的 ACP 分片类型；原始提供方帧和 DSH 呈现数据不会进入协议。
- **诚实的能力与配置状态。** `initialize` 只公布已挂载支持，拓扑变化会发布完整配置选项，提示词则固定其准入时的确切路由。
- **停稳后才结算。** 提示词与关闭操作只在其拥有的准入、Agent 活动、有序更新、后代、持久化与释放达到所需终态后才结算。

### 源码地图

| 文件 | 职责 |
|---|---|
| [`src/index.ts`](src/index.ts) | 插件入口：`Config` schema、`AgentSideConnection` 接线、按会话记录、准入与结算、清理 |
| [`src/content.ts`](src/content.ts) | 协议内容准入与投影：图片校验、路由重查、提示词重建、assistant 块转换 |
| [`src/codec.ts`](src/codec.ts) | 轮次结束到 ACP `stopReason` 的纯映射 |

### 准入与提示词结算

每个会话只允许一个正在处理的提示词。准入先校验整个提示词批次、快照所选路由、重新检查 Agent 是否为同一对象与图片能力、持久化图片附件，然后才把用户消息入队——先于准入完成的取消绝不会让迟到的轮次入队。入队后，会话模块会将该快照与 inbox 消息关联起来，直至该消息被认领，并在提示词变量与该轮次的每个模型步骤中固定相同的提供方、模型与推理强度。按会话更新会串行交付；已提交图片会重新读取并验证完整性，因此图片缺失或损坏会让关联提示词失败，而不是发出占位符。结算优先级依次为显式取消、已提交输出失败、区间内 Agent 失败、关联轮次结束。

### 清理与连接归属

每个会话模块拥有其 Agent 句柄、MCP 挂载、未来与轮次固定的模型选择、提示词槽位、更新链和记忆化关闭操作。显式关闭、客户端断开与 Cordis 释放使用同一停稳式清理流程：停止新工作、取消提示词准入与 Agent 活动、drain 已提交更新、按子优先顺序释放可继续后代、flush 持久化并释放所拥有的 Agent 作用域。会话关闭后，已持久化的状态仍可供列出与恢复；共享上下文的其他会话或前端不受影响。

</details>

-----

<a id="further-exploration"></a>
## 进一步探索

当包级约定不够用时阅读以下页面：匹配的客户端与扩展作者的完整示例。

- [dsh-subagent-acp](../../subagent/subagent-acp/README.zh.md)——spawn 并驱动本服务器的进程外 ACP 客户端。
- [扩展实操手册](../../../docs/cookbook/extension-cookbook.zh.md)——本包作为扩展作者的仅自动化完整示例。

-----

<a id="model-experience"></a>
## 模型体验

### 提示词内容

#### 模型看到什么

`session/prompt` 会在一条用户消息中保留文本与图片顺序：相邻文本会拼接，资源链接则表示为带方括号的 `[resource_link name=… uri=…]` 引用，模型可以使用自身工具打开它。内联图片 base64 在批量准入后即被丢弃，因此持久消息只包含经过校验的附件引用。协议元数据、客户端能力、权限选择与会话 id 绝不进入模型请求；只有 `_meta.appendSystemPrompt` 的文本会作为该会话持久的 system prompt section 进入。

#### Token 影响

提示词内容、工具调用／结果和持久图片引用会保留在该会话中直到上下文压缩（context compaction）。并发会话保留独立上下文。

#### KV Cache 影响

只要所选路由与组装后的前缀保持不变，就仅追加。模型变更会使下一个 ACP 轮次改用新路由。

### 权限决策

#### 模型看到什么

不会直接看到任何内容。所属工具通过常规工具结果路径记录其结果：允许、拒绝、取消或不可用。

#### Token 影响

只有所属工具的结果会贡献 token。

#### KV Cache 影响

仅通过所属工具的结果追加。

## 已知限制与延期工作

<a id="known-limitations-and-deferred-work"></a>


这些限制说明本包何时不合适，或何时需要特别的运维注意。它们是当前包约束，不是协议对比或任务积压。

- **仅一个主 workspace**——附加目录仍不支持。
- **仅光栅提示词图片**——PNG、JPEG、WebP 与 GIF 要求持久附件存储及确切的图片能力路由。
- **仅 MCP 工具**——MCP resource 与 prompt 没有 DSH 消费方。
- **没有交互式扩展**——会话删除、fork、命令、计划、终端、客户端文件系统操作与 elicitation 仍不属于此自动化界面。
- **mode 只增加询问**——mode 把已允许的调用升级为授权询问，绝不削弱沙箱或授权层面的拒绝，因此同一次操作在 mode 询问后仍可能需要它自己的升权授权。
- **委派子会话通过根会话询问**——子会话的调用遵循根会话的 mode；它的询问以根会话的权限请求形式出现，其调用本身不会作为 session update 流出。

<a id="dev-note"></a>
### 开发备注

<details>
<summary>维护者的工作上下文——点击展开</summary>

无。

</details>
