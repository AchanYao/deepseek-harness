# 消息反馈

[English](feedback.md) | 中文

本分支不提供应用内反馈入口，也不提供记录消息反馈或 Session 反馈的 Cordis 服务。

[Session 读取器](../../packages/core/session/src/known-event-types.ts)能识别已有本地日志中的 `feedback/message-put`、`feedback/message-delete` 和 `feedback/record`。支持的版本见 [Session 格式兼容性](../session-format-status.zh.md)。
