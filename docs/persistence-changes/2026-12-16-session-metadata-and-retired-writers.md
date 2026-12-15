---
description: "Records a persistence type transition and its compatibility acknowledgement."
kind: persistence-change
---

# 2026-12-16-session-metadata-and-retired-writers

English | [中文](2026-12-16-session-metadata-and-retired-writers.zh.md)

## Summary

Record optional schedule titles, action-card display anchors and turn-level output usage. Retire the three feedback event writers and the Session log delivery receipt writer.

## Table of Contents

- [Declaration](#declaration)
- [Compatibility](#compatibility)
- [Verification](#verification)
- [Dev Note](#dev-note)

<a id="declaration"></a>
## Declaration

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
## Compatibility

The V4 header and event envelopes are unchanged. Older readers can use the recorded message text, card decision cursor and token counts without the extra fields. In their absence, the current reader uses the existing text and provider-based usage rules. No replacement event is required for the removed writers. The generated `known-event-types.ts` still admits `feedback/record`, `feedback/message-put`, `feedback/message-delete` and `session-log-deepseek/delivery-accepted` from existing logs. The V3 migration and V4 reader retain the historical delivery checks. Reading these records does not register feedback or upload services.

<a id="verification"></a>
## Verification

Vitest passed `open-vocabulary.spec.ts` in `session-format-v3-to-v4`, `catalog-migration.spec.ts` and `migration-refusal.spec.ts` in `session-persistence-jsonl` (228 passed, one skipped). The `schedule` source delivery, `action-cards` status and projection, and `llm` assistant stream suites also passed.

<a id="dev-note"></a>
## Dev Note

None.
