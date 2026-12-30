/**
 * Thin ComputeSDK HTTP/API {@link SandboxProviderAdapter}.
 *
 * Injects ONLY `EphemeralJoinEnv` (`DSH_JOIN_TOKEN` + `DSH_HUB_URL`) and launches
 * the uniform `dshd-lite` entrypoint so ComputeSDK sandboxes become standard paired
 * `dshd` nodes with zero provider-specific tool RPC glue.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/adapters/computesdk
 */

import type {
  DestroyEpoch,
  SandboxCreateSpec,
  SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SANDBOX_PROVIDER_ERROR_CODES, SandboxProviderError } from '../errors.ts'
import { buildEphemeralEnvMap, type SandboxProviderAdapter } from '../types.ts'

/** Default ComputeSDK control-plane API base URL. */
export const DEFAULT_COMPUTESDK_API_URL = 'https://api.computesdk.com' as const

/** Default `dshd-lite` container entrypoint invoked inside ComputeSDK sandboxes. */
export const DEFAULT_DSHD_LITE_ENTRYPOINT = ['/usr/local/bin/dshd-lite-entrypoint.sh'] as const

/** Configuration options for {@link ComputeSdkSandboxAdapter}. */
export interface ComputeSdkSandboxAdapterOptions {
  /** ComputeSDK API base URL (default `https://api.computesdk.com`). */
  readonly apiBaseUrl?: string
  /** Optional explicit ComputeSDK API key (prefer `apiKeyEnv` in production). */
  readonly apiKey?: string
  /** Environment variable holding the ComputeSDK API key (default `'COMPUTESDK_API_KEY'`). */
  readonly apiKeyEnv?: string
  /** Default template/image reference carrying `dshd-lite` (default `'dsh-dshd-lite'`). */
  readonly defaultTemplate?: string
  /** Standard `dshd-lite` entrypoint command invoked on boot. */
  readonly entrypointCommand?: readonly string[]
  /** Whether to start `dshd-lite` inline in create payload (`'inline'`) or via follow-up `/exec` (`'exec'`). */
  readonly startMode?: 'inline' | 'exec'
  /** Optional default cloud region hint. */
  readonly region?: string
  /** HTTP request timeout in milliseconds (default `30_000`). */
  readonly requestTimeoutMs?: number
  /** Optional `fetch` implementation override for unit/integration testing. */
  readonly fetchFn?: typeof fetch
}

function normalizeBaseUrl(rawUrl: string): string {
  return rawUrl.replace(/\/+$/u, '')
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function extractInstanceId(payload: unknown): string | null {
  const rec = asRecord(payload)
  if (rec === null) return null
  const candidates = [rec['sandboxId'], rec['sandbox_id'], rec['id']]
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate.trim()
    }
  }
  const nested = asRecord(rec['sandbox'])
  if (nested !== null) {
    const nestedId = nested['sandboxId'] ?? nested['id']
    if (typeof nestedId === 'string' && nestedId.trim().length > 0) {
      return nestedId.trim()
    }
  }
  return null
}

/**
 * Thin ComputeSDK HTTP {@link SandboxProviderAdapter} booting uniform `dshd-lite` ephemeral nodes.
 */
export class ComputeSdkSandboxAdapter implements SandboxProviderAdapter {
  /** Stable provider identifier (`'computesdk'`). */
  readonly providerId: string = 'computesdk'
  /** Supports ComputeSDK pause/resume for `idleSleep`. */
  readonly supportsPauseResume: boolean = true

  readonly #apiBaseUrl: string
  readonly #apiKey: string | undefined
  readonly #apiKeyEnv: string
  readonly #defaultTemplate: string
  readonly #entrypointCommand: readonly string[]
  readonly #startMode: 'inline' | 'exec'
  readonly #region: string | undefined
  readonly #requestTimeoutMs: number
  readonly #fetchFn: typeof fetch

  /**
   * Construct a {@link ComputeSdkSandboxAdapter}.
   * @param options - ComputeSDK API endpoint, credentials source, and `dshd-lite` entrypoint config.
   */
  constructor(options: ComputeSdkSandboxAdapterOptions = {}) {
    this.#apiBaseUrl = normalizeBaseUrl(options.apiBaseUrl ?? DEFAULT_COMPUTESDK_API_URL)
    this.#apiKey = options.apiKey
    this.#apiKeyEnv = options.apiKeyEnv ?? 'COMPUTESDK_API_KEY'
    this.#defaultTemplate = options.defaultTemplate ?? 'dsh-dshd-lite'
    this.#entrypointCommand = [...(options.entrypointCommand ?? DEFAULT_DSHD_LITE_ENTRYPOINT)]
    this.#startMode = options.startMode ?? 'inline'
    this.#region = options.region
    this.#requestTimeoutMs = options.requestTimeoutMs ?? 30_000
    this.#fetchFn = options.fetchFn ?? fetch
  }

  #resolveApiKey(): string | undefined {
    const direct = this.#apiKey?.trim()
    if (direct !== undefined && direct.length > 0) return direct
    const fromEnv = process.env[this.#apiKeyEnv]?.trim()
    return fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : undefined
  }

  #requireApiKey(): string {
    const key = this.#resolveApiKey()
    if (key === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_UNAVAILABLE,
        `ComputeSDK API key is not configured (expected env ${this.#apiKeyEnv}).`,
      )
    }
    return key
  }

  async #requestJson(
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    body?: Readonly<Record<string, unknown>>,
    extraHeaders?: Readonly<Record<string, string>>,
  ): Promise<{ readonly status: number; readonly data: unknown }> {
    const apiKey = this.#requireApiKey()
    const controller = new AbortController()
    const timer = setTimeout(() => { controller.abort() }, this.#requestTimeoutMs)
    try {
      const response = await this.#fetchFn(`${this.#apiBaseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${apiKey}`,
          'content-type': 'application/json',
          ...(extraHeaders ?? {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: controller.signal,
      })
      const rawText = await response.text()
      let data: unknown = null
      if (rawText.trim().length > 0) {
        try {
          data = JSON.parse(rawText)
        } catch (_parseErr) {
          data = { raw: rawText }
        }
      }
      return { status: response.status, data }
    } catch (error) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `ComputeSDK ${method} ${path} failed: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      )
    } finally {
      clearTimeout(timer)
    }
  }

  /**
   * Check whether a ComputeSDK API key is configured.
   * @returns `true` when credentials are present.
   */
  isAvailable(): Promise<boolean> {
    return Promise.resolve(this.#resolveApiKey() !== undefined)
  }

  /**
   * Provision a ComputeSDK sandbox injecting ONLY `EphemeralJoinEnv` and invoking `dshd-lite`.
   * @param spec - Sandbox creation specification.
   * @returns Provider reference containing the ComputeSDK sandbox instance ID.
   */
  async create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    const template = spec.imageRef.trim().length > 0 ? spec.imageRef.trim() : this.#defaultTemplate
    const overrideHubUrl = spec.labels?.['dsh.hub_url']
    const env = buildEphemeralEnvMap(spec.joinEnv, overrideHubUrl)
    const timeoutSec = Math.max(60, Math.ceil(spec.ttlMs / 1_000))

    const createPayload: Record<string, unknown> = {
      template,
      timeoutSeconds: timeoutSec,
      env: {
        ...env,
        MALLOC_ARENA_MAX: '2',
      },
      metadata: {
        ...(spec.labels ?? {}),
        dshMachineId: spec.machineId,
        dshDestroyEpoch: String(spec.destroyEpoch),
      },
      ...(this.#region !== undefined ? { region: this.#region } : {}),
      ...(spec.cpuMillis !== undefined ? { cpuMillis: spec.cpuMillis } : {}),
      ...(spec.memoryMiB !== undefined ? { memoryMiB: spec.memoryMiB } : {}),
      ...(this.#startMode === 'inline' ? { command: this.#entrypointCommand } : {}),
    }

    const created = await this.#requestJson('POST', '/v1/sandboxes', createPayload)
    if (created.status < 200 || created.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `ComputeSDK create sandbox failed with HTTP ${created.status}.`,
      )
    }

    const instanceId = extractInstanceId(created.data)
    if (instanceId === null) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        'ComputeSDK create response did not contain a sandbox identifier.',
      )
    }

    if (this.#startMode === 'exec') {
      const execRes = await this.#requestJson(
        'POST',
        `/v1/sandboxes/${encodeURIComponent(instanceId)}/exec`,
        {
          command: this.#entrypointCommand,
          detached: true,
          env,
        },
      )
      if (execRes.status < 200 || execRes.status >= 300) {
        throw new SandboxProviderError(
          SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
          `ComputeSDK dshd-lite bootstrap exec failed with HTTP ${execRes.status}.`,
        )
      }
    }

    const rec = asRecord(created.data)
    const responseRegion = typeof rec?.['region'] === 'string' ? rec['region'] : this.#region
    return {
      providerId: this.providerId,
      instanceId,
      ...(responseRegion !== undefined ? { region: responseRegion } : {}),
    }
  }

  /**
   * Pause a running ComputeSDK sandbox for `idleSleep`.
   * @param ref - Provider reference.
   * @param destroyEpoch - Current destroy fence epoch.
   */
  async pause(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    await this.sleep(ref.instanceId, destroyEpoch)
  }

  /**
   * Pause a running ComputeSDK sandbox by instance ID.
   * @param providerInstanceId - ComputeSDK sandbox ID.
   * @param destroyEpoch - Optional destroy fence epoch.
   */
  async sleep(providerInstanceId: string, destroyEpoch?: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson(
      'POST',
      `/v1/sandboxes/${encodeURIComponent(providerInstanceId)}/pause`,
      {},
      destroyEpoch !== undefined ? { 'x-dsh-destroy-epoch': String(destroyEpoch) } : undefined,
    )
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `ComputeSDK pause failed for ${providerInstanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Resume a paused ComputeSDK sandbox.
   * @param ref - Provider reference.
   * @param destroyEpoch - Current destroy fence epoch.
   */
  async resume(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    await this.wake(ref.instanceId, destroyEpoch)
  }

  /**
   * Resume a paused ComputeSDK sandbox by instance ID.
   * @param providerInstanceId - ComputeSDK sandbox ID.
   * @param destroyEpoch - Optional destroy fence epoch.
   */
  async wake(providerInstanceId: string, destroyEpoch?: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson(
      'POST',
      `/v1/sandboxes/${encodeURIComponent(providerInstanceId)}/resume`,
      {},
      destroyEpoch !== undefined ? { 'x-dsh-destroy-epoch': String(destroyEpoch) } : undefined,
    )
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `ComputeSDK resume failed for ${providerInstanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Unconditionally destroy a ComputeSDK sandbox (treats HTTP 404 as idempotent success).
   * @param ref - Provider reference.
   * @param destroyEpoch - Monotonic destroy fence epoch.
   */
  async destroy(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson(
      'DELETE',
      `/v1/sandboxes/${encodeURIComponent(ref.instanceId)}`,
      undefined,
      { 'x-dsh-destroy-epoch': String(destroyEpoch) },
    )
    if (res.status === 404) return
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `ComputeSDK destroy failed for ${ref.instanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Inspect the running / paused state of a ComputeSDK sandbox.
   * @param ref - Provider reference.
   * @returns Running and paused status booleans.
   */
  async inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    const res = await this.#requestJson('GET', `/v1/sandboxes/${encodeURIComponent(ref.instanceId)}`)
    if (res.status === 404 || res.status >= 400) {
      return { running: false, paused: false }
    }
    const rec = asRecord(res.data)
    const status = typeof rec?.['status'] === 'string'
      ? rec['status'].toLowerCase()
      : (typeof rec?.['state'] === 'string' ? rec['state'].toLowerCase() : '')
    return {
      running: status === 'running' || status === 'active' || status === 'started',
      paused: status === 'paused' || status === 'sleeping' || status === 'hibernated',
    }
  }
}
