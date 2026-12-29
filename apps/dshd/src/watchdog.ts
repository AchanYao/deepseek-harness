/**
 * Fixed watchdog shell and signed immutable capsule manager for `dshd`.
 * Verifies capsule SHA-256 + Ed25519 manifest signatures before launch, enforces
 * `when-idle` drain, strictly rejects version downgrades (`rollback-stop`), applies
 * `MALLOC_ARENA_MAX=2` on Linux, and restarts crashed workers with backoff WITHOUT
 * ever terminating the detached `dshd-pty` v10 process pool.
 *
 * @module @deepseek-ai/dsh-dshd/watchdog
 */

import { spawn, type ChildProcess } from 'node:child_process'
import { readFile, stat } from 'node:fs/promises'
import {
  canonicalJson,
  computeReconnectDelayMs,
  DAEMON_GLIBC_MALLOC_ARENA_MAX,
  ed25519PublicKeyB64ToHex,
  ed25519Verify,
  evaluateCapsuleUpgradeEligibility,
  sha256Hex,
  type DaemonCapsuleManifest,
  type DaemonUpgradeState,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  ensureSecureDir,
  publishOwnedFile,
  resolveProfilePaths,
  type RotatingLogger,
} from './storage.ts'

/** Result of offline SHA-256 + Ed25519 capsule verification and downgrade check. */
export type CapsuleVerificationResult =
  | { readonly ok: true; readonly version: string; readonly sha256Hex: string }
  | {
    readonly ok: false
    readonly reason:
      | 'downgrade_forbidden'
      | 'same_version'
      | 'invalid_semver'
      | 'signer_mismatch'
      | 'invalid_signature'
      | 'size_mismatch'
      | 'sha256_mismatch'
      | 'io_error'
    readonly message: string
  }

/**
 * Build the canonical signing payload for a {@link DaemonCapsuleManifest}
 * (all fields except `releaseSignatureB64Url`).
 * @param manifest - Capsule release manifest.
 * @returns Canonical sorted-key JSON string covered by `releaseSignatureB64Url`.
 */
export function buildCapsuleManifestSigningPayload(manifest: DaemonCapsuleManifest): string {
  const { releaseSignatureB64Url: _sig, ...signable } = manifest
  return canonicalJson(signable)
}

/**
 * Verify an immutable worker capsule artifact against its Ed25519-signed {@link DaemonCapsuleManifest},
 * checking semver upgrade eligibility (no silent downgrade), pinned signer public key,
 * Ed25519 signature validity, exact byte length, and SHA-256 digest.
 * @param currentVersion - Currently running `dshd` semantic version.
 * @param manifest - Candidate capsule manifest.
 * @param capsuleFilePath - Local filesystem path to the downloaded capsule artifact.
 * @param pinnedReleaseSignerPubHex - Optional pinned Ed25519 release signing public key (64 hex chars).
 * @returns Structured {@link CapsuleVerificationResult}.
 */
export async function verifyCapsuleManifestAndArtifact(
  currentVersion: string,
  manifest: DaemonCapsuleManifest,
  capsuleFilePath: string,
  pinnedReleaseSignerPubHex?: string,
): Promise<CapsuleVerificationResult> {
  const eligibility = evaluateCapsuleUpgradeEligibility(currentVersion, manifest)
  if (!eligibility.allowed) {
    return {
      ok: false,
      reason: eligibility.reason,
      message: `Capsule upgrade ${currentVersion} -> ${manifest.version} rejected (${eligibility.reason}).`,
    }
  }

  let signerHex: string
  try {
    signerHex = ed25519PublicKeyB64ToHex(manifest.releaseSignerPubB64)
  } catch (err: unknown) {
    return {
      ok: false,
      reason: 'invalid_signature',
      message: err instanceof Error ? err.message : 'Invalid releaseSignerPubB64.',
    }
  }

  if (
    pinnedReleaseSignerPubHex !== undefined
    && signerHex.toLowerCase() !== pinnedReleaseSignerPubHex.toLowerCase()
  ) {
    return {
      ok: false,
      reason: 'signer_mismatch',
      message: 'Capsule manifest signer public key does not match pinned release key.',
    }
  }

  const signingPayload = buildCapsuleManifestSigningPayload(manifest)
  if (!ed25519Verify(signerHex, signingPayload, manifest.releaseSignatureB64Url)) {
    return {
      ok: false,
      reason: 'invalid_signature',
      message: 'Capsule manifest Ed25519 release signature verification failed.',
    }
  }

  try {
    const fileStat = await stat(capsuleFilePath)
    if (fileStat.size !== manifest.capsuleSizeBytes) {
      return {
        ok: false,
        reason: 'size_mismatch',
        message: `Capsule size mismatch: expected ${manifest.capsuleSizeBytes}, got ${fileStat.size}.`,
      }
    }
    const bytes = await readFile(capsuleFilePath)
    const digest = sha256Hex(bytes)
    if (digest !== manifest.capsuleSha256Hex.toLowerCase()) {
      return {
        ok: false,
        reason: 'sha256_mismatch',
        message: `Capsule SHA-256 mismatch: expected ${manifest.capsuleSha256Hex}, got ${digest}.`,
      }
    }
    return { ok: true, version: manifest.version, sha256Hex: digest }
  } catch (error: unknown) {
    return {
      ok: false,
      reason: 'io_error',
      message: error instanceof Error ? error.message : String(error),
    }
  }
}

/**
 * Construct a child environment for the supervised `dshd-core` worker with
 * Linux glibc `MALLOC_ARENA_MAX=2` cap and `ELECTRON_RUN_AS_NODE` scrubbed.
 * @param baseEnv - Parent process environment snapshot.
 * @param profileDir - Profile directory passed to the worker.
 * @returns Sanitized worker environment record.
 */
export function buildWatchdogWorkerEnv(
  baseEnv: Readonly<Record<string, string | undefined>>,
  profileDir: string,
): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined || k === 'ELECTRON_RUN_AS_NODE') continue
    env[k] = v
  }
  env['DSH_DAEMON_HOME'] = profileDir
  env['MALLOC_ARENA_MAX'] = String(DAEMON_GLIBC_MALLOC_ARENA_MAX)
  return env
}

/** Persisted watchdog state written to `<profileDir>/watchdog-state.json`. */
export interface WatchdogStateRecord {
  /** Currently active worker capsule version. */
  readonly activeVersion: string
  /** Active worker entrypoint path. */
  readonly activeEntryPath: string
  /** Current upgrade state machine snapshot. */
  readonly upgradeState: DaemonUpgradeState
  /** Last state update timestamp in Unix ms. */
  readonly updatedAtMs: number
}

/** Options configuring {@link DaemonWatchdog}. */
export interface DaemonWatchdogOptions {
  /** Profile directory managed by this watchdog. */
  readonly profileDir: string
  /** Initial active worker version. */
  readonly initialVersion: string
  /** Command + args launching the active `dshd-core` worker capsule. */
  readonly workerCommand: { readonly command: string; readonly args: readonly string[] }
  /** Optional probe returning active turns/jobs count for `when-idle` upgrade draining. */
  readonly probeDrainStatus?: () => Promise<{ readonly activeTurns: number; readonly activeJobs: number }>
  /** Startup health stability window in ms before a candidate capsule is committed (defaults to 3000ms). */
  readonly candidateHealthWindowMs?: number
  /** Optional pinned Ed25519 release signing public key (64 hex chars). */
  readonly pinnedReleaseSignerPubHex?: string
  /** Optional logger. */
  readonly logger?: RotatingLogger
}

/**
 * Fixed watchdog supervisor shell for `dshd-core`.
 * Supervises worker restarts with backoff, orchestrates signed `when-idle` capsule upgrades
 * with `rollback-stop`, and NEVER terminates the detached `dshd-pty` process pool.
 */
export class DaemonWatchdog {
  readonly #options: DaemonWatchdogOptions
  readonly #statePath: string
  #activeVersion: string
  #activeCommand: { readonly command: string; readonly args: readonly string[] }
  #upgradeState: DaemonUpgradeState
  #worker: ChildProcess | null = null
  #stopping = false
  #restartAttempt = 0
  #restartTimer: ReturnType<typeof setTimeout> | null = null

  /**
   * Create a new {@link DaemonWatchdog}.
   * @param options - Profile, active worker spec, and upgrade policy configuration.
   */
  constructor(options: DaemonWatchdogOptions) {
    const paths = resolveProfilePaths(options.profileDir)
    this.#options = options
    this.#statePath = paths.watchdogStatePath
    this.#activeVersion = options.initialVersion
    this.#activeCommand = options.workerCommand
    this.#upgradeState = { phase: 'idle', activeVersion: options.initialVersion }
  }

  /** Current upgrade state machine snapshot. */
  get upgradeState(): DaemonUpgradeState {
    return this.#upgradeState
  }

  /** Active supervised worker PID, or `null` if not running. */
  get workerPid(): number | null {
    return this.#worker?.pid ?? null
  }

  /**
   * Start supervising the active `dshd-core` worker process.
   * @returns Promise resolving once the worker is spawned and watchdog state persisted.
   */
  async start(): Promise<void> {
    this.#stopping = false
    await ensureSecureDir(this.#options.profileDir, 0o700)
    await this.#persistState()
    this.#spawnWorker(this.#activeCommand)
  }

  /**
   * Verify, wait for idle drain (`when-idle`), and atomically switch to a signed candidate capsule.
   * If the candidate crashes during the health window, automatically rolls back to the previous
   * stable worker and halts in `rolled_back_stopped` (`rollback-stop`).
   * @param manifest - Signed candidate {@link DaemonCapsuleManifest}.
   * @param capsuleArtifactPath - Local path to the downloaded capsule artifact.
   * @param candidateCommand - Command + args to launch the verified candidate worker.
   * @param options - Optional max idle drain wait timeout.
   * @returns Final {@link DaemonUpgradeState} after upgrade or rollback.
   */
  async applySignedCapsuleUpgrade(
    manifest: DaemonCapsuleManifest,
    capsuleArtifactPath: string,
    candidateCommand: { readonly command: string; readonly args: readonly string[] },
    options: { readonly maxDrainWaitMs?: number } = {},
  ): Promise<DaemonUpgradeState> {
    this.#upgradeState = {
      phase: 'verifying',
      activeVersion: this.#activeVersion,
      targetVersion: manifest.version,
    }
    await this.#persistState()

    const verify = await verifyCapsuleManifestAndArtifact(
      this.#activeVersion,
      manifest,
      capsuleArtifactPath,
      this.#options.pinnedReleaseSignerPubHex,
    )
    if (!verify.ok) {
      this.#upgradeState = { phase: 'idle', activeVersion: this.#activeVersion }
      await this.#persistState()
      throw new Error(verify.message)
    }

    if (manifest.upgradePolicy === 'when-idle' && this.#options.probeDrainStatus !== undefined) {
      const deadline = Date.now() + (options.maxDrainWaitMs ?? 60_000)
      while (Date.now() < deadline) {
        const drain = await this.#options.probeDrainStatus()
        this.#upgradeState = {
          phase: 'waiting_idle',
          activeVersion: this.#activeVersion,
          stagedVersion: manifest.version,
          activeTurns: drain.activeTurns,
          activeJobs: drain.activeJobs,
        }
        await this.#persistState()
        if (drain.activeTurns === 0 && drain.activeJobs === 0) break
        await new Promise<void>((r) => {
          setTimeout(r, 200)
        })
      }
    }

    const previousVersion = this.#activeVersion
    const previousCommand = this.#activeCommand
    this.#upgradeState = {
      phase: 'switching',
      fromVersion: previousVersion,
      toVersion: manifest.version,
      startedAtMs: Date.now(),
    }
    await this.#persistState()

    // Stop current worker gracefully (NEVER kills detached dshd-pty).
    await this.#stopCurrentWorker()

    const healthy = await this.#launchAndVerifyCandidate(
      candidateCommand,
      this.#options.candidateHealthWindowMs ?? 3_000,
    )
    if (healthy) {
      this.#activeVersion = manifest.version
      this.#activeCommand = candidateCommand
      this.#upgradeState = { phase: 'idle', activeVersion: this.#activeVersion }
      await this.#persistState()
      void this.#options.logger?.info('watchdog', `Upgraded dshd-core capsule ${previousVersion} -> ${manifest.version}`)
      return this.#upgradeState
    }

    // Rollback-stop: restore previous stable worker and halt automated upgrade retries.
    this.#activeVersion = previousVersion
    this.#activeCommand = previousCommand
    this.#spawnWorker(previousCommand)
    this.#upgradeState = {
      phase: 'rolled_back_stopped',
      restoredVersion: previousVersion,
      failedVersion: manifest.version,
      reason: 'Candidate worker exited before completing startup health window.',
      rolledBackAtMs: Date.now(),
    }
    await this.#persistState()
    void this.#options.logger?.error('watchdog', `Capsule ${manifest.version} failed health probe; rolled back to ${previousVersion}`)
    return this.#upgradeState
  }

  /**
   * Stop the watchdog and its supervised `dshd-core` worker without killing detached `dshd-pty`.
   * @returns Promise resolving once the worker has exited.
   */
  async stop(): Promise<void> {
    this.#stopping = true
    if (this.#restartTimer !== null) {
      clearTimeout(this.#restartTimer)
      this.#restartTimer = null
    }
    await this.#stopCurrentWorker()
  }

  #spawnWorker(spec: { readonly command: string; readonly args: readonly string[] }): ChildProcess {
    const env = buildWatchdogWorkerEnv(process.env, this.#options.profileDir)
    const child = spawn(spec.command, [...spec.args], {
      env,
      stdio: 'inherit',
    })
    this.#worker = child

    child.once('exit', (code, signal) => {
      if (this.#worker === child) {
        this.#worker = null
      }
      if (this.#stopping || this.#upgradeState.phase === 'switching') return
      void this.#options.logger?.warn('watchdog', 'dshd-core worker exited unexpectedly; scheduling restart', {
        exitCode: code,
        signal,
      })
      const delayMs = computeReconnectDelayMs(this.#restartAttempt, Math.random())
      this.#restartAttempt += 1
      this.#restartTimer = setTimeout(() => {
        this.#restartTimer = null
        if (!this.#stopping) {
          this.#spawnWorker(this.#activeCommand)
        }
      }, delayMs)
      this.#restartTimer.unref()
    })

    return child
  }

  async #launchAndVerifyCandidate(
    spec: { readonly command: string; readonly args: readonly string[] },
    windowMs: number,
  ): Promise<boolean> {
    return new Promise<boolean>((resolvePromise) => {
      const child = this.#spawnWorker(spec)
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        this.#restartAttempt = 0
        resolvePromise(true)
      }, Math.max(200, windowMs))
      timer.unref()

      child.once('exit', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolvePromise(false)
      })
    })
  }

  async #stopCurrentWorker(): Promise<void> {
    const child = this.#worker
    if (child === null) return
    this.#worker = null
    await new Promise<void>((resolveExit) => {
      let done = false
      const finish = (): void => {
        if (done) return
        done = true
        resolveExit()
      }
      const killTimer = setTimeout(() => {
        child.kill('SIGKILL')
        finish()
      }, 3_000)
      killTimer.unref()
      child.once('exit', () => {
        clearTimeout(killTimer)
        finish()
      })
      child.kill('SIGTERM')
    })
  }

  async #persistState(): Promise<void> {
    const record: WatchdogStateRecord = {
      activeVersion: this.#activeVersion,
      activeEntryPath: this.#activeCommand.args[0] ?? this.#activeCommand.command,
      upgradeState: this.#upgradeState,
      updatedAtMs: Date.now(),
    }
    await publishOwnedFile(this.#statePath, `${JSON.stringify(record, null, 2)}\n`, 0o600)
  }
}
