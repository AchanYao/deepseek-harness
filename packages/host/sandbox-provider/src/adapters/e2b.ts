/**
 * Thin E2B Sandbox REST {@link SandboxProviderAdapter}.
 *
 * Uses the exact same uniform `DSH_JOIN_TOKEN` + `dshd-lite` join contract as Docker
 * and ComputeSDK so E2B Firecracker microVMs enroll into Cloud Hub as standard `dshd` nodes.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/adapters/e2b
 */

import type {
  DestroyEpoch,
  SandboxCreateSpec,
  SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SANDBOX_PROVIDER_ERROR_CODES, SandboxProviderError } from '../errors.ts'
import { buildEphemeralEnvMap, type SandboxProviderAdapter } from '../types.ts'

/** Default E2B API origin. */
export const DEFAULT_E2B_API_URL = 'https://api.e2b.dev' as const

/** Configuration options for {@link E2bSandboxAdapter}. */
export interface E2bSandboxAdapterOptions {
  /** E2B API origin (default `https://api.e2b.dev`). */
  readonly apiBaseUrl?: string
  /** Optional explicit E2B API key (prefer `apiKeyEnv` in production). */
  readonly apiKey?: string
  /** Environment variable holding the E2B API key (default `'E2B_API_KEY'`). */
  readonly apiKeyEnv?: string
  /** Default E2B template ID containing preinstalled `dshd-lite` (default `'dsh-dshd-lite'`). */
  readonly defaultTemplateId?: string
  /** HTTP request timeout in milliseconds (default `30_000`). */
  readonly requestTimeoutMs?: number
  /** Optional `fetch` override for deterministic testing. */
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

/**
 * Thin E2B REST {@link SandboxProviderAdapter} booting uniform `dshd-lite` sandboxes.
 */
export class E2bSandboxAdapter implements SandboxProviderAdapter {
  /** Stable provider identifier (`'e2b'`). */
  readonly providerId: string = 'e2b'
  /** Supports E2B sandbox pause/resume for `idleSleep`. */
  readonly supportsPauseResume: boolean = true

  readonly #apiBaseUrl: string
  readonly #apiKey: string | undefined
  readonly #apiKeyEnv: string
  readonly #defaultTemplateId: string
  readonly #requestTimeoutMs: number
  readonly #fetchFn: typeof fetch

  /**
   * Construct an {@link E2bSandboxAdapter}.
   * @param options - E2B API endpoint, API key settings, and template configuration.
   */
  constructor(options: E2bSandboxAdapterOptions = {}) {
    this.#apiBaseUrl = normalizeBaseUrl(options.apiBaseUrl ?? DEFAULT_E2B_API_URL)
    this.#apiKey = options.apiKey
    this.#apiKeyEnv = options.apiKeyEnv ?? 'E2B_API_KEY'
    this.#defaultTemplateId = options.defaultTemplateId ?? 'dsh-dshd-lite'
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
        `E2B API key is not configured (expected env ${this.#apiKeyEnv}).`,
      )
    }
    return key
  }

  async #requestJson(
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    body?: Readonly<Record<string, unknown>>,
  ): Promise<{ readonly status: number; readonly data: unknown }> {
    const apiKey = this.#requireApiKey()
    const controller = new AbortController()
    const timer = setTimeout(() => { controller.abort() }, this.#requestTimeoutMs)
    try {
      const response = await this.#fetchFn(`${this.#apiBaseUrl}${path}`, {
        method,
        headers: {
          'x-api-key': apiKey,
          'content-type': 'application/json',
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
        `E2B ${method} ${path} failed: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      )
    } finally {
      clearTimeout(timer)
    }
  }

  /**
   * Check whether an E2B API key is configured.
   * @returns `true` when credentials are present.
   */
  isAvailable(): Promise<boolean> {
    return Promise.resolve(this.#resolveApiKey() !== undefined)
  }

  /**
   * Create an E2B sandbox from the `dshd-lite` template, injecting ONLY `EphemeralJoinEnv`.
   * @param spec - Sandbox creation specification.
   * @returns Provider reference containing the E2B `sandboxID`.
   */
  async create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    const templateID = spec.imageRef.trim().length > 0 ? spec.imageRef.trim() : this.#defaultTemplateId
    const overrideHubUrl = spec.labels?.['dsh.hub_url']
    const envVars = buildEphemeralEnvMap(spec.joinEnv, overrideHubUrl)
    const timeoutSeconds = Math.max(60, Math.ceil(spec.ttlMs / 1_000))

    const res = await this.#requestJson('POST', '/sandboxes', {
      templateID,
      timeout: timeoutSeconds,
      envVars: {
        ...envVars,
        MALLOC_ARENA_MAX: '2',
      },
      metadata: {
        ...(spec.labels ?? {}),
        dshMachineId: spec.machineId,
        dshDestroyEpoch: String(spec.destroyEpoch),
      },
    })
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `E2B create sandbox failed with HTTP ${res.status}.`,
      )
    }

    const rec = asRecord(res.data)
    const rawId = rec?.['sandboxID'] ?? rec?.['sandboxId'] ?? rec?.['id']
    if (typeof rawId !== 'string' || rawId.trim().length === 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        'E2B create response did not contain a sandboxID.',
      )
    }
    const region = typeof rec?.['region'] === 'string' ? rec['region'] : undefined
    return {
      providerId: this.providerId,
      instanceId: rawId.trim(),
      ...(region !== undefined ? { region } : {}),
    }
  }

  /**
   * Pause a running E2B sandbox for `idleSleep`.
   * @param ref - Provider reference.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async pause(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.sleep(ref.instanceId, _destroyEpoch)
  }

  /**
   * Pause a running E2B sandbox by instance ID.
   * @param providerInstanceId - E2B sandbox ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  async sleep(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson('POST', `/sandboxes/${encodeURIComponent(providerInstanceId)}/pause`, {})
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `E2B pause failed for ${providerInstanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Resume a paused E2B sandbox.
   * @param ref - Provider reference.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async resume(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.wake(ref.instanceId, _destroyEpoch)
  }

  /**
   * Resume a paused E2B sandbox by instance ID.
   * @param providerInstanceId - E2B sandbox ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  async wake(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson('POST', `/sandboxes/${encodeURIComponent(providerInstanceId)}/resume`, {})
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `E2B resume failed for ${providerInstanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Destroy an E2B sandbox unconditionally (HTTP 404 treated as idempotent success).
   * @param ref - Provider reference.
   * @param _destroyEpoch - Monotonic destroy fence epoch.
   */
  async destroy(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    const res = await this.#requestJson('DELETE', `/sandboxes/${encodeURIComponent(ref.instanceId)}`)
    if (res.status === 404) return
    if (res.status < 200 || res.status >= 300) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `E2B destroy failed for ${ref.instanceId} with HTTP ${res.status}.`,
      )
    }
  }

  /**
   * Inspect running/paused status of an E2B sandbox.
   * @param ref - Provider reference.
   * @returns Running and paused status booleans.
   */
  async inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    const res = await this.#requestJson('GET', `/sandboxes/${encodeURIComponent(ref.instanceId)}`)
    if (res.status === 404 || res.status >= 400) {
      return { running: false, paused: false }
    }
    const rec = asRecord(res.data)
    const state = typeof rec?.['state'] === 'string'
      ? rec['state'].toLowerCase()
      : (typeof rec?.['status'] === 'string' ? rec['status'].toLowerCase() : 'running')
    return {
      running: state === 'running' || state === 'active',
      paused: state === 'paused' || state === 'sleeping',
    }
  }
}
