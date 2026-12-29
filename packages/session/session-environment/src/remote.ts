/**
 * Remote-aware `daemon_dir` and `ephemeral_sandbox` environment resource helpers for
 * `@deepseek-ai/dsh-session-environment`.
 *
 * Remote resources never invoke Hub-local `fs.stat` / `fs.mkdir` and never create fake local
 * placeholder directories; when `ctx.daemonRegistry` is mounted they resolve machine online state
 * and optionally validate the remote path via `fs.stat` over encrypted daemon RPC.
 *
 * @module @deepseek-ai/dsh-session-environment/remote
 */

import type { Context } from '@deepseek-ai/cordis'

/** Remote directory hosted on a persistent paired `dshd` machine. */
export interface RemoteDaemonDirResource {
  /** Resource kind discriminator. */
  readonly kind: 'daemon_dir'
  /** Target paired machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Remote absolute working directory path on `machineId`. */
  readonly path: string
  /** Optional display label. */
  readonly label?: string
}

/** Remote directory hosted inside an ephemeral cloud sandbox joining via `dshd --ephemeral`. */
export interface RemoteEphemeralSandboxResource {
  /** Resource kind discriminator. */
  readonly kind: 'ephemeral_sandbox'
  /** Preallocated ephemeral machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Sandbox provider identifier (e.g. `e2b`, `modal`, `docker`). */
  readonly providerId: string
  /** Remote absolute working directory path inside the sandbox. */
  readonly path: string
  /** Monotonic destroy fence epoch preventing post-destroy late joins. */
  readonly destroyEpoch: number
  /** Optional display label. */
  readonly label?: string
}

/** Union of all remote daemon environment directory resource shapes. */
export type RemoteDaemonEnvironmentResource = RemoteDaemonDirResource | RemoteEphemeralSandboxResource

/** Resolved remote daemon binding attached to a live Session without touching local disk. */
export interface RemoteDaemonBinding {
  /** Underlying remote resource kind. */
  readonly kind: 'daemon_dir' | 'ephemeral_sandbox'
  /** Target paired machine identifier. */
  readonly machineId: string
  /** Remote working directory path on the paired daemon. */
  readonly cwd: string
  /** Optional human-friendly resource label. */
  readonly label?: string
  /** Sandbox provider identifier when `kind === 'ephemeral_sandbox'`. */
  readonly providerId?: string
  /** Monotonic destroy epoch when `kind === 'ephemeral_sandbox'`. */
  readonly destroyEpoch?: number
  /** Whether `ctx.daemonRegistry` currently reports the target machine online. */
  readonly online: boolean
  /** Whether the remote path was verified as an existing directory over daemon RPC. */
  readonly verified: boolean
}

/** Minimal structural view of optional `ctx.daemonRegistry` consumed without hard package coupling. */
export interface OptionalDaemonRegistry {
  /** Look up one registered machine snapshot by identifier. */
  getMachine(machineId: string): { readonly status: string } | undefined
  /** Optional Execution World RPC invoker for remote `fs.stat` directory validation. */
  invoke?(
    machineId: string,
    method: string,
    params: Readonly<Record<string, unknown>>,
    opts?: { readonly signal?: AbortSignal; readonly timeoutMs?: number },
  ): Promise<unknown>
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Type guard recognizing remote `daemon_dir` and `ephemeral_sandbox` environment resources.
 * @param value - Candidate environment resource record.
 * @returns `true` when `value` describes a remote daemon directory resource.
 */
export function isRemoteDaemonResource(value: unknown): value is RemoteDaemonEnvironmentResource {
  if (!isObjectRecord(value)) return false
  if (typeof value['machineId'] !== 'string' || value['machineId'].length === 0) return false
  if (typeof value['path'] !== 'string' || value['path'].length === 0) return false
  if (value['kind'] === 'daemon_dir') return true
  if (value['kind'] === 'ephemeral_sandbox') {
    return typeof value['providerId'] === 'string'
      && typeof value['destroyEpoch'] === 'number'
      && Number.isSafeInteger(value['destroyEpoch'])
      && value['destroyEpoch'] >= 1
  }
  return false
}

function isOptionalDaemonRegistry(value: unknown): value is OptionalDaemonRegistry {
  return isObjectRecord(value) && typeof value['getMachine'] === 'function'
}

/**
 * Safely look up optional `ctx.daemonRegistry` from a Cordis context without requiring a hard dependency.
 * @param ctx - Cordis context to inspect.
 * @returns Minimal {@link OptionalDaemonRegistry} view when mounted, or `undefined`.
 */
export function getOptionalDaemonRegistry(ctx: Context): OptionalDaemonRegistry | undefined {
  const candidate: unknown = ctx.get('daemonRegistry')
  return isOptionalDaemonRegistry(candidate) ? candidate : undefined
}

/**
 * Resolve and optionally validate a remote `daemon_dir` or `ephemeral_sandbox` binding via
 * `ctx.daemonRegistry` WITHOUT ever calling Hub-local `fs.stat`, `fs.mkdir`, or creating local placeholders.
 * @param registry - Optional `ctx.daemonRegistry` lookup surface.
 * @param resource - Remote environment resource descriptor.
 * @param signal - Optional cancellation signal for remote `fs.stat` probe.
 * @returns Resolved {@link RemoteDaemonBinding}.
 */
export async function resolveRemoteDaemonBinding(
  registry: OptionalDaemonRegistry | undefined,
  resource: RemoteDaemonEnvironmentResource,
  signal?: AbortSignal,
): Promise<RemoteDaemonBinding> {
  const machine = registry?.getMachine(resource.machineId)
  const online = machine?.status === 'online'
  let verified = false

  if (online && registry?.invoke !== undefined && signal?.aborted !== true) {
    try {
      const statResult = await registry.invoke(
        resource.machineId,
        'fs.stat',
        { path: resource.path },
        { ...(signal !== undefined ? { signal } : {}), timeoutMs: 5_000 },
      )
      if (isObjectRecord(statResult)) {
        verified = statResult['type'] === 'directory' || statResult['exists'] === true
      }
    } catch (_error) {
      // Remote validation failure degrades cleanly to an unverified remote binding without local FS fallback.
      verified = false
    }
  }

  return {
    kind: resource.kind,
    machineId: resource.machineId,
    cwd: resource.path,
    ...(resource.label !== undefined ? { label: resource.label } : {}),
    ...(resource.kind === 'ephemeral_sandbox'
      ? { providerId: resource.providerId, destroyEpoch: resource.destroyEpoch }
      : {}),
    online,
    verified,
  }
}
