---
description: "记录持久化类型更改及其兼容性确认。"
kind: persistence-change
---

# 2026-12-16-session-metadata-and-retired-writers

[English](2026-12-16-session-metadata-and-retired-writers.md) | 中文

## 概述

记录可选的调度标题、操作卡片显示锚点和按轮统计的输出用量。不再写入三种反馈事件和会话日志投递回执。

## 目录

- [声明](#declaration)
- [兼容性](#compatibility)
- [验证](#verification)
- [开发备注](#dev-note)

<a id="declaration"></a>
## 声明

```yaml persistence-change
schemaVersion: 1
id: 2026-12-16-session-metadata-and-retired-writers
baseline: false
changes:
  - root: "event:agent/inbox/spliced"
    previous: "2026-11-25-latest-reminder-source"
    after: "037594727a365fbcff6b51479e735e7c3c282d546e25046e234e76894a1617a4"
    decision: same-version
  - root: "event:assistant/attempt"
    previous: "2026-09-16-session-format-v4"
    after: "04aefa5d4a92a409b7d9567fe8ff19377f291466371ba5a1aaed5a40378f9117"
    decision: same-version
  - root: "event:assistant/message"
    previous: "2026-09-16-session-format-v4"
    after: "46f998ffcad1e1bbf778e61132ec8506ad0123d2e6c17a98eeb9770f772fb27a"
    decision: same-version
  - root: "event:compaction/summary"
    previous: "2026-09-16-session-format-v4"
    after: "7cbbdc4875437db0c7814d5c97b872ff2b1390ae2e121f43fff9f5c2a3779798"
    decision: same-version
  - root: "event:developer/message"
    previous: "2026-11-25-latest-reminder-source"
    after: "f2ce81f8615a3ce427ca9155ca0c9d809afaca0838e2655e79cd212eca4ba42b"
    decision: same-version
  - root: "event:feedback/message-delete"
    previous: "2026-09-11-initial"
    after: null
    decision: same-version
  - root: "event:feedback/message-put"
    previous: "2026-09-11-initial"
    after: null
    decision: same-version
  - root: "event:feedback/record"
    previous: "2026-09-11-initial"
    after: null
    decision: same-version
  - root: "event:session-log-deepseek/delivery-accepted"
    previous: "2026-09-11-initial"
    after: null
    decision: same-version
  - root: "event:session/title-llm-request"
    previous: "2026-11-25-latest-reminder-source"
    after: "7408fa983413508cf0b8dfaa491680e943fdba0e880ca685128a16cd7c8e057b"
    decision: same-version
  - root: "event:user/message"
    previous: "2026-11-25-latest-reminder-source"
    after: "aa5f9e63f006c89c6b67b599f543fc93129aaed96319f32ab72c6f8230f1c8c6"
    decision: same-version
```

<a id="compatibility"></a>
## 兼容性

V4 头部和事件外层结构不变。旧读取器无需新增字段就能使用已记录的消息正文、卡片决策游标和 token 数。字段缺失时，当前读取器仍使用原有正文和基于提供商的用量规则。停止写入的事件不需要替代事件。生成的 `known-event-types.ts` 仍接受已有日志中的 `feedback/record`、`feedback/message-put`、`feedback/message-delete` 和 `session-log-deepseek/delivery-accepted`。V3 迁移和 V4 读取器保留旧回执的校验。读取这些记录不会注册反馈或上传服务。

<a id="verification"></a>
## 验证

Vitest 验证通过了 `session-format-v3-to-v4` 的 `open-vocabulary.spec.ts`，以及 `session-persistence-jsonl` 的 `catalog-migration.spec.ts` 和 `migration-refusal.spec.ts`（228 项通过，1 项跳过）。`schedule` 的来源投递、`action-cards` 的状态和投影、`llm` 的助手流测试也已通过。

<a id="dev-note"></a>
## 开发备注

无。
