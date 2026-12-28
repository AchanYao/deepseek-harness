---
description: "跨访问地址浏览器 UI 偏好的 Host 侧持久化与首屏注入。"
kind: "package-reference"
---

# @deepseek-ai/dsh-host-client-preferences

[English](README.md) | 中文

## 概述

通过 Host 侧 `storageDomain` 持久化浏览器 UI 偏好（侧边栏插件置顶、工作区分组与排序、面板宽度、快捷键及扩展插件视图偏好），避免切换访问地址、浏览器或升级版本后配置丢失。每次已认证 owner 页面渲染时，本插件在脚本执行前通过 `globalThis.__DSH_CLIENT_PREFS__` 注入实时快照，并在 `/api/client-prefs` 提供需要认证的读写接口。

## 目录

- [使用本包](#use-this-package)
- [了解实现](#understand-the-implementation)
- [模型体验](#model-experience)
- [已知限制与延后工作](#known-limitations-and-deferred-work)
- [开发备注](#dev-note)

-----

<a id="use-this-package"></a>
## 使用本包

在 Web 组合包中与 `@deepseek-ai/dsh-host-webserver` 和 `@deepseek-ai/dsh-storage-domain` 一同挂载 `@deepseek-ai/dsh-host-client-preferences`，无需额外配置项。

<a id="understand-the-implementation"></a>
## 了解实现

<details>
<summary>实现细节——点击展开</summary>

本插件打开单文件 `client_preferences` storage domain（版本 1，紧凑 JSON），在 `entries` 表中以 `{ value: string | null, updatedAt: number }` 保存偏好。显式删除会写入 `value: null` 墓碑，防止仍残留旧 `localStorage` 的浏览器重新带回已清除项。`webserver/index-inject` 仅向 owner peer 注入 `globalThis.__DSH_CLIENT_PREFS__`；`/api/client-prefs` 强制要求 `auth: 'required'`、owner 身份校验、`application/json` 媒体类型以及键格式、单值大小、单批变更数与总条目上限。

</details>

<a id="model-experience"></a>
## 模型体验

无，UI 偏好持久化不注册任何工具、提示词或会话事件。

#### KV 缓存影响

无，浏览器 UI 偏好不会进入模型请求。

## 已知限制与延后工作

<a id="known-limitations-and-deferred-work"></a>

- 偏好写入按单个 Host 进程串行化并限定于 Host owner，非 owner peer 无法读写 owner 偏好。

<a id="dev-note"></a>
### 开发备注

<details>
<summary>维护者上下文——点击展开</summary>

无。

</details>
