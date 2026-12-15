# Message Feedback

English | [中文](feedback.zh.md)

This fork provides no in-app feedback controls or Cordis services for recording message or Session feedback.

The [Session reader](../../packages/core/session/src/known-event-types.ts) recognizes `feedback/message-put`, `feedback/message-delete`, and `feedback/record` in existing local logs. See [Session format compatibility](../session-format-status.md) for supported versions.
