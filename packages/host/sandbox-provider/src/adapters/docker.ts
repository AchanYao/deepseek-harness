/**
 * Thin Docker CLI {@link SandboxProviderAdapter} (`docker run -d --rm`,
 * `docker pause` / `docker unpause` for `idleSleep`, `docker rm -f` for teardown).
 *
 * Uses `execFile` with explicit argv arrays (zero shell interpolation) and
 * never logs `DSH_JOIN_TOKEN`.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/adapters/docker
 */

import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import type {
  DestroyEpoch,
  SandboxCreateSpec,
  SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SANDBOX_PROVIDER_ERROR_CODES, SandboxProviderError } from '../errors.ts'
import { buildEphemeralEnvMap, type SandboxProviderAdapter } from '../types.ts'

const execFileAsync = promisify(execFile)

/** Default container image carrying preinstalled `dshd-lite`. */
export const DEFAULT_DOCKER_DSHD_LITE_IMAGE = 'dsh-dshd-lite:latest' as const

/** Result of running a Docker CLI command. */
export interface DockerCommandResult {
  /** Standard output text. */
  readonly stdout: string
  /** Standard error text. */
  readonly stderr: string
  /** Process exit code. */
  readonly exitCode: number
}

/** Injectable command executor for {@link DockerSandboxAdapter}. */
export type DockerCommandRunner = (
  binary: string,
  args: readonly string[],
  timeoutMs: number,
) => Promise<DockerCommandResult>

/** Configuration options for {@link DockerSandboxAdapter}. */
export interface DockerSandboxAdapterOptions {
  /** Docker CLI binary path (default `'docker'`). */
  readonly dockerBinary?: string
  /** Default image reference when `spec.imageRef` is empty. */
  readonly defaultImageRef?: string
  /** Optional Docker network to attach spawned containers to (e.g. `'dsh_net'`). */
  readonly network?: string
  /** Optional additional static `docker run` flags (e.g. `['--pids-limit', '256']`). */
  readonly extraRunArgs?: readonly string[]
  /** Whether to apply hardened container flags (`--cap-drop=ALL`, `--security-opt=no-new-privileges`). Default `true`. */
  readonly hardened?: boolean
  /** Command execution timeout in milliseconds (default `30_000`). */
  readonly commandTimeoutMs?: number
  /** Optional custom command runner for deterministic testing without a Docker daemon. */
  readonly runCommand?: DockerCommandRunner
}

const VALID_INSTANCE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u

function assertValidContainerId(instanceId: string): void {
  if (!VALID_INSTANCE_ID_RE.test(instanceId)) {
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
      'Invalid Docker container identifier.',
    )
  }
}

function sanitizeErrorText(text: string): string {
  return text.replace(/dshj_v1_[A-Za-z0-9._-]+/gu, '<redacted-join-token>').trim()
}

async function defaultRunDockerCommand(
  binary: string,
  args: readonly string[],
  timeoutMs: number,
): Promise<DockerCommandResult> {
  try {
    const res = await execFileAsync(binary, [...args], {
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      encoding: 'utf8',
    })
    return {
      stdout: res.stdout,
      stderr: res.stderr,
      exitCode: 0,
    }
  } catch (error) {
    const err = error as NodeJS.ErrnoException & {
      readonly stdout?: string
      readonly stderr?: string
      readonly code?: number | string
    }
    const exitCode = typeof err.code === 'number' ? err.code : 1
    return {
      stdout: typeof err.stdout === 'string' ? err.stdout : '',
      stderr: typeof err.stderr === 'string' ? err.stderr : (error instanceof Error ? error.message : String(error)),
      exitCode,
    }
  }
}

/**
 * Real Docker CLI {@link SandboxProviderAdapter} spawning ephemeral `dshd-lite` containers.
 */
export class DockerSandboxAdapter implements SandboxProviderAdapter {
  /** Stable provider identifier (`'docker'`). */
  readonly providerId: string = 'docker'
  /** Supports `docker pause` / `docker unpause` for `idleSleep`. */
  readonly supportsPauseResume: boolean = true

  readonly #dockerBinary: string
  readonly #defaultImageRef: string
  readonly #network: string | undefined
  readonly #extraRunArgs: readonly string[]
  readonly #hardened: boolean
  readonly #commandTimeoutMs: number
  readonly #runCommand: DockerCommandRunner

  /**
   * Construct a {@link DockerSandboxAdapter}.
   * @param options - Optional binary path, network, security defaults, and command runner override.
   */
  constructor(options: DockerSandboxAdapterOptions = {}) {
    this.#dockerBinary = options.dockerBinary ?? 'docker'
    this.#defaultImageRef = options.defaultImageRef ?? DEFAULT_DOCKER_DSHD_LITE_IMAGE
    this.#network = options.network
    this.#extraRunArgs = [...(options.extraRunArgs ?? [])]
    this.#hardened = options.hardened ?? true
    this.#commandTimeoutMs = options.commandTimeoutMs ?? 30_000
    this.#runCommand = options.runCommand ?? defaultRunDockerCommand
  }

  /**
   * Probe whether the local Docker daemon is reachable (`docker info`).
   * @returns `true` when Docker CLI responds with exit code 0.
   */
  async isAvailable(): Promise<boolean> {
    const res = await this.#runCommand(
      this.#dockerBinary,
      ['info', '--format', '{{.ServerVersion}}'],
      Math.min(this.#commandTimeoutMs, 5_000),
    )
    return res.exitCode === 0 && res.stdout.trim().length > 0
  }

  /**
   * Spawn an ephemeral Docker container running `dshd-lite` with ONLY `EphemeralJoinEnv` variables injected.
   * @param spec - Sandbox creation specification.
   * @returns Provider reference containing the created Docker container ID.
   */
  async create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    const imageRef = spec.imageRef.trim().length > 0 ? spec.imageRef.trim() : this.#defaultImageRef
    const overrideHubUrl = spec.labels?.['dsh.hub_url']
    const envMap = buildEphemeralEnvMap(spec.joinEnv, overrideHubUrl)

    const args: string[] = ['run', '-d', '--rm']
    if (this.#hardened) {
      args.push('--init', '--cap-drop=ALL', '--security-opt=no-new-privileges:true')
    }
    if (this.#network !== undefined && this.#network.length > 0) {
      args.push('--network', this.#network)
    }
    if (spec.cpuMillis !== undefined && spec.cpuMillis > 0) {
      args.push('--cpus', (spec.cpuMillis / 1_000).toFixed(3))
    }
    if (spec.memoryMiB !== undefined && spec.memoryMiB > 0) {
      args.push('--memory', `${Math.floor(spec.memoryMiB)}m`)
    }

    args.push(
      '--label',
      'dsh.sandbox=true',
      '--label',
      `dsh.machine_id=${spec.machineId}`,
      '--label',
      `dsh.destroy_epoch=${spec.destroyEpoch}`,
    )
    if (spec.labels !== undefined) {
      for (const [key, value] of Object.entries(spec.labels)) {
        if (key === 'dsh.hub_url') continue
        args.push('--label', `${key}=${value}`)
      }
    }

    // Inject ONLY ephemeral join env vars (never long-lived Hub secrets).
    for (const [key, value] of Object.entries(envMap)) {
      args.push('-e', `${key}=${value}`)
    }
    args.push('-e', 'MALLOC_ARENA_MAX=2')

    if (this.#extraRunArgs.length > 0) {
      args.push(...this.#extraRunArgs)
    }
    args.push(imageRef)

    const res = await this.#runCommand(this.#dockerBinary, args, this.#commandTimeoutMs)
    if (res.exitCode !== 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `Docker run failed (exit ${res.exitCode}): ${sanitizeErrorText(res.stderr)}`,
      )
    }

    const containerId = res.stdout.trim().split(/\r?\n/u)[0]?.trim() ?? ''
    if (containerId.length === 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        'Docker run succeeded but returned an empty container ID.',
      )
    }
    assertValidContainerId(containerId)
    return {
      providerId: this.providerId,
      instanceId: containerId,
    }
  }

  /**
   * Pause a running Docker sandbox container (`docker pause`).
   * @param ref - Provider reference for the container.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async pause(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.sleep(ref.instanceId, _destroyEpoch)
  }

  /**
   * Pause a running Docker sandbox container by instance ID (`docker pause`).
   * @param providerInstanceId - Docker container ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  async sleep(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    assertValidContainerId(providerInstanceId)
    const res = await this.#runCommand(this.#dockerBinary, ['pause', providerInstanceId], this.#commandTimeoutMs)
    if (res.exitCode !== 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `Docker pause failed for ${providerInstanceId}: ${sanitizeErrorText(res.stderr)}`,
      )
    }
  }

  /**
   * Resume a paused Docker sandbox container (`docker unpause`).
   * @param ref - Provider reference for the container.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async resume(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.wake(ref.instanceId, _destroyEpoch)
  }

  /**
   * Resume a paused Docker sandbox container by instance ID (`docker unpause`).
   * @param providerInstanceId - Docker container ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  async wake(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    assertValidContainerId(providerInstanceId)
    const res = await this.#runCommand(this.#dockerBinary, ['unpause', providerInstanceId], this.#commandTimeoutMs)
    if (res.exitCode !== 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `Docker unpause failed for ${providerInstanceId}: ${sanitizeErrorText(res.stderr)}`,
      )
    }
  }

  /**
   * Force-remove a Docker sandbox container (`docker rm -f`), treating missing containers as idempotent success.
   * @param ref - Provider reference for the container.
   * @param _destroyEpoch - Monotonic destroy fence epoch.
   */
  async destroy(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    assertValidContainerId(ref.instanceId)
    const res = await this.#runCommand(this.#dockerBinary, ['rm', '-f', ref.instanceId], this.#commandTimeoutMs)
    if (res.exitCode !== 0) {
      const stderrLower = res.stderr.toLowerCase()
      if (stderrLower.includes('no such container') || stderrLower.includes('already in progress')) {
        return
      }
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
        `Docker rm -f failed for ${ref.instanceId}: ${sanitizeErrorText(res.stderr)}`,
      )
    }
  }

  /**
   * Inspect whether a Docker sandbox container is running or paused.
   * @param ref - Provider reference for the container.
   * @returns Running and paused status flags.
   */
  async inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    assertValidContainerId(ref.instanceId)
    const res = await this.#runCommand(
      this.#dockerBinary,
      ['inspect', '--format', '{{.State.Running}} {{.State.Paused}}', ref.instanceId],
      this.#commandTimeoutMs,
    )
    if (res.exitCode !== 0) {
      return { running: false, paused: false }
    }
    const parts = res.stdout.trim().split(/\s+/u)
    return {
      running: parts[0] === 'true',
      paused: parts[1] === 'true',
    }
  }
}
