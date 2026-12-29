/**
 * Unified Execution World RPC router dispatching `fs.*`, `subprocess.*`, `sandbox.*`,
 * `git.*`, `worktree.*`, `pty.*`, `jobs.*`, `spill.*`, `ptc.*`, and `lsp.*` requests
 * with Hub Ed25519 policy envelope verification and structured error mapping.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world
 */

import type {
  ExecutionPolicyEnvelope,
  GitLanePriority,
  MachineId,
  StepCredentialLease,
  WireRpcError,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  verifyRpcPolicyEnvelope,
  type PolicyGuardContext,
} from '../policy.ts'
import type { PtyClient } from '../pty-client.ts'
import {
  AcpRunnerManager,
  type AcpTurnWalRecord,
  type DaemonRuntimeProfile,
  type ReverseMcpHubHandler,
} from '../runner/index.ts'
import { resolveProfilePaths } from '../storage.ts'
import {
  ExecutionWorldError,
  toWireRpcError,
  type ExecutionCallContext,
} from './errors.ts'
import {
  handleFsMkdir,
  handleFsReaddir,
  handleFsReadFile,
  handleFsRename,
  handleFsRm,
  handleFsStat,
  handleFsWriteFile,
  type ExpectedFsVersion,
} from './fs.ts'
import {
  GitLaneScheduler,
  handleGitBranches,
  handleGitCheckout,
  handleGitDiff,
  handleGitExec,
  handleGitProbeFact,
  handleGitStatus,
} from './git.ts'
import { DaemonJobManager } from './jobs.ts'
import { LspBridgeManager } from './lsp.ts'
import { handlePtcBatch, type PtcBatchParams } from './ptc.ts'
import { SpillStore } from './spill.ts'
import {
  handleSandboxExec,
  handleSubprocessExec,
  probeSandboxCapability,
  type SubprocessExecParams,
} from './subprocess.ts'
import {
  handleWorktreeCreate,
  handleWorktreeDiffPatch,
  handleWorktreeList,
  handleWorktreePrune,
  handleWorktreeRemove,
} from './worktree.ts'

export * from './errors.ts'
export * from './fs.ts'
export * from './subprocess.ts'
export * from './git.ts'
export * from './worktree.ts'
export * from './jobs.ts'
export * from './spill.ts'
export * from './lsp.ts'
export * from './ptc.ts'

/** Capabilities summary advertised by an {@link ExecutionWorldRouter}. */
export interface RouterCapabilitiesSummary {
  /** Active runtime profile (`worker` = exec only, `runner` = exec + ACP). */
  readonly profile: DaemonRuntimeProfile
  /** Whether `acp.*` execution methods are enabled (`true` when `profile === 'runner'`). */
  readonly acp: boolean
  /** Supported execution tiers advertised to Cloud Hub. */
  readonly executionTiers: readonly ('exec' | 'runner')[]
}

/** Options for constructing an {@link ExecutionWorldRouter}. */
export interface ExecutionWorldRouterOptions {
  /** Absolute profile directory for protected-path and spill storage bounds. */
  readonly profileDir: string
  /** Hosting daemon machine identifier. */
  readonly machineId: MachineId
  /** Optional pinned Hub Ed25519 public key (64 hex chars) for policy verification. */
  readonly hubEd25519PubHex?: string
  /** Whether every incoming RPC must carry a valid Hub-signed `ExecutionPolicyEnvelope`. */
  readonly enforcePolicyEnvelope?: boolean
  /** Optional fallback workspace root when running locally without an envelope. */
  readonly defaultWorkspaceRoot?: string
  /** Detached PTY client shared with `dshd-core`. */
  readonly ptyClient?: PtyClient
  /** Runtime profile (`'worker'` default, `'runner'` activates `capabilities.acp = true`). */
  readonly profile?: DaemonRuntimeProfile
  /** Optional preconfigured {@link AcpRunnerManager} instance. */
  readonly acpRunner?: AcpRunnerManager
  /** Optional Turn WAL callback receiving `(sessionId, leaseEpoch, seq)` records from `acp.*`. */
  readonly onWalEntry?: (record: AcpTurnWalRecord) => Promise<void> | void
  /** Optional Hub bridge callback servicing loopback Reverse MCP Proxy JSON-RPC calls. */
  readonly onReverseMcpCall?: ReverseMcpHubHandler
}

/** Envelope accepted by {@link ExecutionWorldRouter.dispatchRpc}. */
export interface RpcDispatchEnvelope {
  /** RPC method name (`fs.readFile`, `git.probeFact`, `pty.create`, etc.). */
  readonly method: string
  /** JSON parameter map. */
  readonly params: Readonly<Record<string, unknown>>
  /** Optional Hub Ed25519-signed execution policy envelope. */
  readonly policyEnvelope?: ExecutionPolicyEnvelope
  /** Optional step-scoped in-memory credential lease. */
  readonly stepLease?: StepCredentialLease
  /** Optional ephemeral secret value for `stepLease`. */
  readonly stepSecretValue?: string
}

/** Result returned by {@link ExecutionWorldRouter.dispatchRpc}. */
export type RpcDispatchOutcome =
  | { readonly ok: true; readonly result: unknown }
  | { readonly ok: false; readonly error: WireRpcError }

function requireString(params: Readonly<Record<string, unknown>>, key: string): string {
  const val = params[key]
  if (typeof val !== 'string') {
    throw new ExecutionWorldError('POLICY_DENIED', `Parameter "${key}" must be a string.`)
  }
  return val
}

function optionalString(params: Readonly<Record<string, unknown>>, key: string): string | undefined {
  const val = params[key]
  return typeof val === 'string' ? val : undefined
}

function optionalNumber(params: Readonly<Record<string, unknown>>, key: string): number | undefined {
  const val = params[key]
  return typeof val === 'number' && Number.isFinite(val) ? val : undefined
}

function optionalBoolean(params: Readonly<Record<string, unknown>>, key: string): boolean | undefined {
  const val = params[key]
  return typeof val === 'boolean' ? val : undefined
}

function optionalStringArray(params: Readonly<Record<string, unknown>>, key: string): readonly string[] | undefined {
  const val = params[key]
  if (!Array.isArray(val)) return undefined
  return val.filter((entry: unknown): entry is string => typeof entry === 'string')
}

function optionalStringRecord(
  params: Readonly<Record<string, unknown>>,
  key: string,
): Readonly<Record<string, string>> | undefined {
  const val = params[key]
  if (typeof val !== 'object' || val === null || Array.isArray(val)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v
  }
  return out
}

function optionalPriority(params: Readonly<Record<string, unknown>>): GitLanePriority | undefined {
  const val = params['priority']
  if (val === 'high' || val === 'normal' || val === 'background') return val
  return undefined
}

/**
 * Central Execution World RPC dispatcher owning the Git 3-lane scheduler, background job manager,
 * spill store, stdio LSP bridge, and detached PTY v10 client integration.
 */
export class ExecutionWorldRouter {
  readonly #policyCtx: PolicyGuardContext
  readonly #profile: DaemonRuntimeProfile
  readonly #gitScheduler = new GitLaneScheduler()
  readonly #jobManager = new DaemonJobManager()
  readonly #spillStore: SpillStore
  readonly #lspManager = new LspBridgeManager()
  readonly #acpRunner: AcpRunnerManager
  readonly #ptyClient: PtyClient | undefined
  #inFlightRpcs = 0

  /**
   * Create a new {@link ExecutionWorldRouter}.
   * @param options - Profile, policy verification, and PTY client configuration.
   */
  constructor(options: ExecutionWorldRouterOptions) {
    const paths = resolveProfilePaths(options.profileDir)
    this.#profile = options.profile ?? 'worker'
    this.#policyCtx = {
      profileDir: paths.profileDir,
      machineId: options.machineId,
      ...(options.hubEd25519PubHex !== undefined ? { hubEd25519PubHex: options.hubEd25519PubHex } : {}),
      ...(options.enforcePolicyEnvelope !== undefined ? { enforcePolicyEnvelope: options.enforcePolicyEnvelope } : {}),
      ...(options.defaultWorkspaceRoot !== undefined ? { defaultWorkspaceRoot: options.defaultWorkspaceRoot } : {}),
    }
    this.#spillStore = new SpillStore(paths.spillDir, options.machineId)
    this.#acpRunner = options.acpRunner ?? new AcpRunnerManager({
      profile: this.#profile,
      ...(options.onWalEntry !== undefined ? { onWalEntry: options.onWalEntry } : {}),
      ...(options.onReverseMcpCall !== undefined ? { onReverseMcpCall: options.onReverseMcpCall } : {}),
    })
    this.#ptyClient = options.ptyClient
  }

  /** Configured daemon runtime profile (`worker` or `runner`). */
  get profile(): DaemonRuntimeProfile {
    return this.#profile
  }

  /** Capabilities summary reflecting `capabilities.acp = true` when profile is `'runner'`. */
  get capabilities(): RouterCapabilitiesSummary {
    return {
      profile: this.#profile,
      acp: this.#profile === 'runner',
      executionTiers: this.#profile === 'runner' ? ['exec', 'runner'] : ['exec'],
    }
  }

  /** Managed ACP runner subsystem (`acp.*`). */
  get acpRunner(): AcpRunnerManager {
    return this.#acpRunner
  }

  /** Number of currently executing RPCs (used by graceful shutdown and `when-idle` drain). */
  get inFlightCount(): number {
    return this.#inFlightRpcs
  }

  /** Number of currently running background jobs. */
  get activeJobCount(): number {
    return this.#jobManager.activeCount
  }

  /** Shared 3-lane Git scheduler instance. */
  get gitScheduler(): GitLaneScheduler {
    return this.#gitScheduler
  }

  /** Managed background job manager instance. */
  get jobManager(): DaemonJobManager {
    return this.#jobManager
  }

  /** Spill store instance. */
  get spillStore(): SpillStore {
    return this.#spillStore
  }

  /** Managed stdio LSP bridge instance. */
  get lspManager(): LspBridgeManager {
    return this.#lspManager
  }

  /**
   * Verify policy envelope (when active) and dispatch an Execution World RPC call.
   * Never throws; all errors are converted into structured {@link WireRpcError} outcomes.
   * @param req - Incoming RPC dispatch envelope.
   * @returns Structured {@link RpcDispatchOutcome}.
   */
  async dispatchRpc(req: RpcDispatchEnvelope): Promise<RpcDispatchOutcome> {
    this.#inFlightRpcs += 1
    try {
      const verifiedPolicy = verifyRpcPolicyEnvelope(req.policyEnvelope, this.#policyCtx)
      const callCtx: ExecutionCallContext = {
        profileDir: this.#policyCtx.profileDir,
        ...(verifiedPolicy !== undefined ? { policy: verifiedPolicy } : {}),
        ...(this.#policyCtx.defaultWorkspaceRoot !== undefined ? { fallbackRoot: this.#policyCtx.defaultWorkspaceRoot } : {}),
        ...(req.stepLease !== undefined ? { stepLease: req.stepLease } : {}),
        ...(req.stepSecretValue !== undefined ? { stepSecretValue: req.stepSecretValue } : {}),
      }
      const result = await this.#dispatchVerified(req.method, req.params, callCtx)
      return { ok: true, result }
    } catch (error: unknown) {
      return { ok: false, error: toWireRpcError(error) }
    } finally {
      this.#inFlightRpcs = Math.max(0, this.#inFlightRpcs - 1)
    }
  }

  /**
   * Gracefully clean up daemon-owned background jobs and LSP servers (never kills detached `dshd-pty`).
   * @returns Promise resolving once cleanup finishes.
   */
  async shutdown(): Promise<void> {
    await this.#acpRunner.disposeAll()
    this.#lspManager.stopAll()
    await this.#jobManager.killAll()
    await this.#spillStore.pruneExpired().catch(() => 0)
  }

  async #dispatchVerified(
    method: string,
    params: Readonly<Record<string, unknown>>,
    ctx: ExecutionCallContext,
  ): Promise<unknown> {
    switch (method) {
      // 1. Filesystem
      case 'fs.stat':
        return handleFsStat({ path: requireString(params, 'path') }, ctx)
      case 'fs.readFile':
      case 'fs.read': {
        const encoding = params['encoding'] === 'base64' ? 'base64' : 'utf8'
        const offsetLine = optionalNumber(params, 'offsetLine')
        const limitLines = optionalNumber(params, 'limitLines')
        return handleFsReadFile(
          {
            path: requireString(params, 'path'),
            encoding,
            ...(offsetLine !== undefined ? { offsetLine } : {}),
            ...(limitLines !== undefined ? { limitLines } : {}),
          },
          ctx,
        )
      }
      case 'fs.writeFile':
      case 'fs.write': {
        const encoding = params['encoding'] === 'base64' ? 'base64' : 'utf8'
        const expectedVersion = params['expectedVersion'] as ExpectedFsVersion | undefined
        const createParents = optionalBoolean(params, 'createParents')
        return handleFsWriteFile(
          {
            path: requireString(params, 'path'),
            content: requireString(params, 'content'),
            encoding,
            ...(expectedVersion !== undefined ? { expectedVersion } : {}),
            ...(createParents !== undefined ? { createParents } : {}),
          },
          ctx,
        )
      }
      case 'fs.mkdir': {
        const recursive = optionalBoolean(params, 'recursive')
        return handleFsMkdir(
          {
            path: requireString(params, 'path'),
            ...(recursive !== undefined ? { recursive } : {}),
          },
          ctx,
        )
      }
      case 'fs.readdir':
      case 'fs.listDir': {
        const limit = optionalNumber(params, 'limit')
        return handleFsReaddir(
          {
            path: requireString(params, 'path'),
            ...(limit !== undefined ? { limit } : {}),
          },
          ctx,
        )
      }
      case 'fs.rm': {
        const recursive = optionalBoolean(params, 'recursive')
        const force = optionalBoolean(params, 'force')
        const expectedVersion = params['expectedVersion'] as ExpectedFsVersion | undefined
        return handleFsRm(
          {
            path: requireString(params, 'path'),
            ...(recursive !== undefined ? { recursive } : {}),
            ...(force !== undefined ? { force } : {}),
            ...(expectedVersion !== undefined ? { expectedVersion } : {}),
          },
          ctx,
        )
      }
      case 'fs.rename':
        return handleFsRename(
          { from: requireString(params, 'from'), to: requireString(params, 'to') },
          ctx,
        )

      // 2. Subprocess & OS Sandbox
      case 'subprocess.exec':
        return handleSubprocessExec(this.#parseSubprocessParams(params), ctx)
      case 'sandbox.probeCapabilities':
        return { capability: await probeSandboxCapability() }
      case 'sandbox.exec':
      case 'sandbox.run':
        return handleSandboxExec(this.#parseSubprocessParams(params), ctx)

      // 3. Git (3-lane priority queue)
      case 'git.probeFact': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const priority = optionalPriority(params)
        return handleGitProbeFact(
          this.#gitScheduler,
          {
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(priority !== undefined ? { priority } : {}),
          },
          ctx,
        )
      }
      case 'git.status': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const priority = optionalPriority(params)
        return handleGitStatus(
          this.#gitScheduler,
          {
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(priority !== undefined ? { priority } : {}),
          },
          ctx,
        )
      }
      case 'git.diff': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const baseRef = optionalString(params, 'baseRef')
        const staged = optionalBoolean(params, 'staged')
        const priority = optionalPriority(params)
        return handleGitDiff(
          this.#gitScheduler,
          {
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(baseRef !== undefined ? { baseRef } : {}),
            ...(staged !== undefined ? { staged } : {}),
            ...(priority !== undefined ? { priority } : {}),
          },
          ctx,
        )
      }
      case 'git.branches': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const all = optionalBoolean(params, 'all')
        const priority = optionalPriority(params)
        return handleGitBranches(
          this.#gitScheduler,
          {
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(all !== undefined ? { all } : {}),
            ...(priority !== undefined ? { priority } : {}),
          },
          ctx,
        )
      }
      case 'git.checkout': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const create = optionalBoolean(params, 'create')
        const priority = optionalPriority(params)
        return handleGitCheckout(
          this.#gitScheduler,
          {
            ref: requireString(params, 'ref'),
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(create !== undefined ? { create } : {}),
            ...(priority !== undefined ? { priority } : {}),
          },
          ctx,
        )
      }
      case 'git.exec': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const write = optionalBoolean(params, 'write')
        const priority = optionalPriority(params)
        const timeoutMs = optionalNumber(params, 'timeoutMs')
        return handleGitExec(
          this.#gitScheduler,
          {
            args: optionalStringArray(params, 'args') ?? [],
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(write !== undefined ? { write } : {}),
            ...(priority !== undefined ? { priority } : {}),
            ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          },
          ctx,
        )
      }

      // 4. Worktree
      case 'worktree.list': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        return handleWorktreeList(
          this.#gitScheduler,
          { ...(cwd !== undefined ? { cwd } : {}), ...(repoPath !== undefined ? { repoPath } : {}) },
          ctx,
        )
      }
      case 'worktree.create': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const baseRef = optionalString(params, 'baseRef')
        const createBranch = optionalBoolean(params, 'createBranch')
        return handleWorktreeCreate(
          this.#gitScheduler,
          {
            branch: requireString(params, 'branch'),
            targetDir: requireString(params, 'targetDir'),
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(baseRef !== undefined ? { baseRef } : {}),
            ...(createBranch !== undefined ? { createBranch } : {}),
          },
          ctx,
        )
      }
      case 'worktree.remove': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        const force = optionalBoolean(params, 'force')
        return handleWorktreeRemove(
          this.#gitScheduler,
          {
            worktreePath: requireString(params, 'worktreePath'),
            ...(cwd !== undefined ? { cwd } : {}),
            ...(repoPath !== undefined ? { repoPath } : {}),
            ...(force !== undefined ? { force } : {}),
          },
          ctx,
        )
      }
      case 'worktree.prune':
      case 'worktree.gc': {
        const cwd = optionalString(params, 'cwd')
        const repoPath = optionalString(params, 'repoPath')
        return handleWorktreePrune(
          this.#gitScheduler,
          { ...(cwd !== undefined ? { cwd } : {}), ...(repoPath !== undefined ? { repoPath } : {}) },
          ctx,
        )
      }
      case 'worktree.diffPatch':
      case 'git.patchExport': {
        const cwd = optionalString(params, 'cwd')
        const worktreePath = optionalString(params, 'worktreePath') ?? optionalString(params, 'repoPath')
        const baseRef = optionalString(params, 'baseRef')
        return handleWorktreeDiffPatch(
          this.#gitScheduler,
          {
            ...(cwd !== undefined ? { cwd } : {}),
            ...(worktreePath !== undefined ? { worktreePath } : {}),
            ...(baseRef !== undefined ? { baseRef } : {}),
          },
          ctx,
        )
      }

      // 5. Detached PTY v10 pool
      case 'pty.create':
      case 'pty.spawn': {
        const pty = this.#requirePtyClient()
        const cwd = optionalString(params, 'cwd')
        const shell = optionalString(params, 'shell')
        const args = optionalStringArray(params, 'args')
        const cols = optionalNumber(params, 'cols')
        const rows = optionalNumber(params, 'rows')
        const env = optionalStringRecord(params, 'env')
        return pty.create({
          ...(cwd !== undefined ? { cwd } : {}),
          ...(shell !== undefined ? { shell } : {}),
          ...(args !== undefined ? { args } : {}),
          ...(cols !== undefined ? { cols } : {}),
          ...(rows !== undefined ? { rows } : {}),
          ...(env !== undefined ? { env } : {}),
        })
      }
      case 'pty.ping':
        return this.#requirePtyClient().ping()
      case 'pty.list':
        return { sessions: await this.#requirePtyClient().list() }
      case 'pty.write':
        return this.#requirePtyClient().write(
          requireString(params, 'ptyId'),
          requireString(params, 'data'),
        )
      case 'pty.resize':
        return this.#requirePtyClient().resize(
          requireString(params, 'ptyId'),
          optionalNumber(params, 'cols') ?? 80,
          optionalNumber(params, 'rows') ?? 24,
        )
      case 'pty.kill': {
        const sig = params['signal']
        const signal = sig === 'SIGHUP' || sig === 'SIGKILL' || sig === 'SIGTERM' ? sig : 'SIGTERM'
        return this.#requirePtyClient().kill(requireString(params, 'ptyId'), signal)
      }
      case 'pty.snapshot':
        return this.#requirePtyClient().snapshot(requireString(params, 'ptyId'))

      // 6. Jobs
      case 'jobs.spawn':
      case 'jobs.start': {
        const jobId = optionalString(params, 'jobId')
        const args = optionalStringArray(params, 'args')
        const cwd = optionalString(params, 'cwd')
        const env = optionalStringRecord(params, 'env')
        return this.#jobManager.spawnJob(
          {
            command: requireString(params, 'command'),
            ...(jobId !== undefined ? { jobId } : {}),
            ...(args !== undefined ? { args } : {}),
            ...(cwd !== undefined ? { cwd } : {}),
            ...(env !== undefined ? { env } : {}),
          },
          ctx,
        )
      }
      case 'jobs.list':
        return { jobs: this.#jobManager.listJobs() }
      case 'jobs.output':
      case 'jobs.readOutput': {
        const cursorOffset = optionalNumber(params, 'cursorOffset')
        const maxBytes = optionalNumber(params, 'maxBytes')
        return this.#jobManager.readOutput({
          jobId: requireString(params, 'jobId'),
          ...(cursorOffset !== undefined ? { cursorOffset } : {}),
          ...(maxBytes !== undefined ? { maxBytes } : {}),
        })
      }
      case 'jobs.kill': {
        const sig = params['signal']
        const signal = sig === 'SIGKILL' || sig === 'SIGINT' || sig === 'SIGTERM' ? sig : 'SIGTERM'
        return this.#jobManager.killJob({ jobId: requireString(params, 'jobId'), signal })
      }

      // 7. Spill
      case 'spill.write': {
        const encoding = params['encoding'] === 'base64' ? 'base64' : 'utf8'
        const ttlMs = optionalNumber(params, 'ttlMs')
        return this.#spillStore.write({
          data: requireString(params, 'data'),
          encoding,
          ...(ttlMs !== undefined ? { ttlMs } : {}),
        })
      }
      case 'spill.read':
      case 'spill.readChunk': {
        const byteOffset = optionalNumber(params, 'byteOffset')
        const maxBytes = optionalNumber(params, 'maxBytes')
        const encoding = params['encoding'] === 'base64' ? 'base64' : 'utf8'
        return this.#spillStore.read({
          spillId: requireString(params, 'spillId'),
          encoding,
          ...(byteOffset !== undefined ? { byteOffset } : {}),
          ...(maxBytes !== undefined ? { maxBytes } : {}),
        })
      }
      case 'spill.stat':
        return this.#spillStore.stat(requireString(params, 'spillId'))
      case 'spill.delete':
      case 'spill.release':
        return this.#spillStore.delete(requireString(params, 'spillId'))

      // 8. PTC local batch
      case 'ptc.batch':
        return handlePtcBatch(
          params as unknown as PtcBatchParams,
          ctx,
          (subMethod, subParams, subCtx) => this.#dispatchVerified(subMethod, subParams, subCtx),
        )

      // 9. LSP bridge
      case 'lsp.status':
        return this.#lspManager.status(optionalString(params, 'serverId'))
      case 'lsp.start': {
        const command = optionalString(params, 'command')
        const args = optionalStringArray(params, 'args')
        return this.#lspManager.start(
          {
            serverId: requireString(params, 'serverId'),
            languageId: requireString(params, 'languageId'),
            workspaceRoot: requireString(params, 'workspaceRoot'),
            ...(command !== undefined ? { command } : {}),
            ...(args !== undefined ? { args } : {}),
          },
          ctx,
        )
      }
      case 'lsp.request': {
        const payloadJson = optionalString(params, 'payloadJson')
        const timeoutMs = optionalNumber(params, 'timeoutMs')
        return this.#lspManager.request({
          serverId: requireString(params, 'serverId'),
          lspMethod: requireString(params, 'lspMethod'),
          ...(payloadJson !== undefined ? { payloadJson } : {}),
          ...(params['params'] !== undefined ? { params: params['params'] } : {}),
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        })
      }
      case 'lsp.notify': {
        const payloadJson = optionalString(params, 'payloadJson')
        return this.#lspManager.notify({
          serverId: requireString(params, 'serverId'),
          lspMethod: requireString(params, 'lspMethod'),
          ...(payloadJson !== undefined ? { payloadJson } : {}),
          ...(params['params'] !== undefined ? { params: params['params'] } : {}),
        })
      }
      case 'lsp.stop':
        return this.#lspManager.stop(requireString(params, 'serverId'))

      // 10. Runner profile ACP execution (`acp.*`) + Reverse MCP Proxy
      case 'acp.listEngines':
        return this.#acpRunner.listEngines()
      case 'acp.probe':
      case 'acp.probeEngines':
        return this.#acpRunner.probe(optionalString(params, 'engineId'))
      case 'acp.spawn': {
        const agentInstanceId = optionalString(params, 'agentInstanceId')
        const sessionId = optionalString(params, 'sessionId')
        const engineId = optionalString(params, 'engineId')
        const cwd = optionalString(params, 'cwd')
        const leaseEpoch = optionalNumber(params, 'leaseEpoch')
        const prompt = optionalString(params, 'prompt')
        const llmProxyUrl = optionalString(params, 'llmProxyUrl')
        const llmLeaseToken = optionalString(params, 'llmLeaseToken')
        const command = optionalString(params, 'command')
        const args = optionalStringArray(params, 'args')
        const env = optionalStringRecord(params, 'env')
        const reverseMcpTools = optionalStringArray(params, 'reverseMcpTools')
        const enableReverseMcp = optionalBoolean(params, 'enableReverseMcp')
        return this.#acpRunner.spawn(
          {
            ...(agentInstanceId !== undefined ? { agentInstanceId } : {}),
            ...(sessionId !== undefined ? { sessionId } : {}),
            ...(engineId !== undefined ? { engineId } : {}),
            ...(cwd !== undefined ? { cwd } : {}),
            ...(leaseEpoch !== undefined ? { leaseEpoch } : {}),
            ...(prompt !== undefined ? { prompt } : {}),
            ...(llmProxyUrl !== undefined ? { llmProxyUrl } : {}),
            ...(llmLeaseToken !== undefined ? { llmLeaseToken } : {}),
            ...(command !== undefined ? { command } : {}),
            ...(args !== undefined ? { args } : {}),
            ...(env !== undefined ? { env } : {}),
            ...(reverseMcpTools !== undefined ? { reverseMcpTools } : {}),
            ...(enableReverseMcp !== undefined ? { enableReverseMcp } : {}),
          },
          ctx,
        )
      }
      case 'acp.prompt':
      case 'acp.sendMessage': {
        const promptText = optionalString(params, 'prompt') ?? requireString(params, 'message')
        const leaseEpoch = optionalNumber(params, 'leaseEpoch')
        const execCommand = optionalString(params, 'execCommand')
        const execArgs = optionalStringArray(params, 'execArgs')
        const timeoutMs = optionalNumber(params, 'timeoutMs')
        const rawMcp = params['reverseMcpCall']
        let reverseMcpCall: { readonly method: string; readonly params?: unknown } | undefined
        if (typeof rawMcp === 'object' && rawMcp !== null && !Array.isArray(rawMcp)) {
          const mcpObj = rawMcp as Record<string, unknown>
          if (typeof mcpObj['method'] === 'string') {
            reverseMcpCall = {
              method: mcpObj['method'],
              ...(mcpObj['params'] !== undefined ? { params: mcpObj['params'] } : {}),
            }
          }
        }
        return this.#acpRunner.prompt({
          agentInstanceId: requireString(params, 'agentInstanceId'),
          prompt: promptText,
          ...(leaseEpoch !== undefined ? { leaseEpoch } : {}),
          ...(execCommand !== undefined ? { execCommand } : {}),
          ...(execArgs !== undefined ? { execArgs } : {}),
          ...(reverseMcpCall !== undefined ? { reverseMcpCall } : {}),
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        })
      }
      case 'acp.cancel':
      case 'acp.interrupt':
        return this.#acpRunner.cancel(requireString(params, 'agentInstanceId'))
      case 'acp.dispose':
      case 'acp.close':
        return this.#acpRunner.dispose(requireString(params, 'agentInstanceId'))
      case 'acp.status':
        return this.#acpRunner.status(optionalString(params, 'agentInstanceId'))
      case 'acp.usage':
        return this.#acpRunner.usage(optionalString(params, 'agentInstanceId'))

      default:
        throw new ExecutionWorldError('UNSUPPORTED_CAPABILITY', `Unknown Execution World RPC method "${method}".`)
    }
  }

  #parseSubprocessParams(params: Readonly<Record<string, unknown>>): SubprocessExecParams {
    const args = optionalStringArray(params, 'args')
    const cwd = optionalString(params, 'cwd')
    const env = optionalStringRecord(params, 'env')
    const stdin = optionalString(params, 'stdin')
    const timeoutMs = optionalNumber(params, 'timeoutMs')
    const maxOutputBytes = optionalNumber(params, 'maxOutputBytes')
    const rawBackend = params['backend']
    const backend = rawBackend === 'seatbelt'
      || rawBackend === 'bwrap_landlock'
      || rawBackend === 'windows_acl'
      || rawBackend === 'none'
      ? rawBackend
      : undefined
    return {
      command: requireString(params, 'command'),
      ...(args !== undefined ? { args } : {}),
      ...(cwd !== undefined ? { cwd } : {}),
      ...(env !== undefined ? { env } : {}),
      ...(stdin !== undefined ? { stdin } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(maxOutputBytes !== undefined ? { maxOutputBytes } : {}),
      ...(backend !== undefined ? { backend } : {}),
    }
  }

  #requirePtyClient(): PtyClient {
    if (this.#ptyClient === undefined) {
      throw new ExecutionWorldError('UNSUPPORTED_CAPABILITY', 'PTY v10 client is not attached to this router.')
    }
    return this.#ptyClient
  }
}
