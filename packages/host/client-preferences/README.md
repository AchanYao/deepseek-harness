---
description: "Host persistence and first-paint bootstrap injection for cross-origin browser UI preferences."
kind: "package-reference"
---

# @deepseek-ai/dsh-host-client-preferences

English | [中文](README.zh.md)

## Summary

Persists browser UI preferences (pinned sidebar plugins, workspace grouping and ordering, panel layout widths, keybindings, and plugin view preferences) in a Host-owned `storageDomain` so settings stay intact across URL changes, reverse proxies, browsers, and upgrades. On each authenticated owner page render, the plugin injects the live snapshot into `globalThis.__DSH_CLIENT_PREFS__` before scripts run and serves authenticated updates at `/api/client-prefs`.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

Mount `@deepseek-ai/dsh-host-client-preferences` in a Web bundle alongside `@deepseek-ai/dsh-host-webserver` and `@deepseek-ai/dsh-storage-domain`. It requires no configuration keys.

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

The plugin opens the single-file `client_preferences` storage domain (version 1, compact JSON) with one `entries` table storing `{ value: string | null, updatedAt: number }`. Explicit removals write `value: null` tombstones so browsers that still carry legacy `localStorage` entries do not resurrect cleared preferences. `webserver/index-inject` emits `globalThis.__DSH_CLIENT_PREFS__` exclusively for owner peers, and `/api/client-prefs` enforces `auth: 'required'`, owner principal admission, `application/json` media type, key syntax, value length, batch size, and total entry limits.

</details>

<a id="model-experience"></a>
## Model Experience

None, as UI preference storage registers no tools, prompts, or session events.

#### KV Cache effect

None; browser UI preferences never enter model requests.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>

- Preference updates are serialized per Host process and scoped to the Host owner; non-owner peers never read or write owner preferences.

<a id="dev-note"></a>
### Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

None.

</details>
