/**
 * Execution-world typed RPC contracts (`fs`, `subprocess`, `sandbox`, `git` + `probeFact`,
 * `worktree`, `pty` v10 framing, `lsp`, `mcp`, `ptc`, `spill`, `jobs`, `acp`),
 * Ed25519-signed `ExecutionPolicyEnvelope` (with Paseo-style `StepCredentialLease` and
 * Lody-style `NmemEnvScrub`), `RemoteDshFsRPC` (`dshfs://fs|ro|run`), `DirectAttachTicket`,
 * and pure deterministic policy path-scope guard helpers.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/execution-world
 */

import type { Branded } from '@deepseek-ai/dsh-brand'
import type { HubId } from './pairing.ts'
import type {
  DaemonSandboxCapability,
  Ed25519PublicKeyB64,
  Ed25519SignatureB64Url,
  MachineId,
  Sha256Hex,
} from './transport.ts'

/** Nominal identifier for a short-lived `DirectAttachTicket` (`dat_<id>`). */
export type DirectAttachTicketId = Branded<'DirectAttachTicketId'>

/** Nominal identifier for a step-scoped external credential lease (`scl_<id>`). */
export type StepCredentialLeaseId = Branded<'StepCredentialLeaseId'>

/** Nominal identifier for a daemon-local spilled output artifact. */
export type SpillId = Branded<'SpillId'>

/** Execution authorization tier enforced locally by `dshd` on every RPC. */
export type GrantTier = 'read_only' | 'workspace_write' | 'edit_verify' | 'full_access'

/** Three-lane Git command priority scheduler tiers on `dshd`. */
export type GitLanePriority = 'high' | 'normal' | 'background'

/** Detached `dshd-pty` v10 fixed binary header size in bytes (9 bytes). */
export const PTY_V10_HEADER_BYTES = 9 as const

/** Detached `dshd-pty` v10 protocol version number. */
export const PTY_V10_PROTOCOL_VERSION = 10 as const

/** Detached `dshd-pty` v10 initial per-stream flow-control credit window (256 KiB). */
export const PTY_V10_CREDIT_WINDOW_BYTES = 262_144 as const

/** Maximum permitted revocation latency for step-scoped external credential leases (10s). */
export const STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS = 10_000 as const

/** Default environment keys scrubbed before launching any Agent/ACP subprocess on `dshd`. */
export const DEFAULT_SCRUBBED_MEMORY_ENV_KEYS = ['NMEM_AGENT_ID'] as const

/** Protected daemon-home subpaths that execution-world `fs` and `sandbox` RPCs MUST always deny. */
export const DAEMON_PROTECTED_SUBPATHS = ['identity.json', 'hub-pin.json', 'pty'] as const

/**
 * Paseo-style step-scoped external credential lease.
 * Credentials are delivered strictly in-memory for a single step, never persisted to disk,
 * and revoked within `<= 10s` on step completion or cancellation.
 */
export interface StepCredentialLease {
  /** Unique lease identifier. */
  readonly leaseId: StepCredentialLeaseId
  /** External credential provider identifier (e.g. `github`, `npm`, `cloud`). */
  readonly provider: string
  /** Target subprocess environment variable name to populate in memory. */
  readonly envVarName: string
  /** Fine-grained scopes granted to this step. */
  readonly scopes: readonly string[]
  /** Step identifier this lease is bound to. */
  readonly stepId: string
  /** Issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
  /** Hard SLA bound on revocation latency (`<= 10_000ms`). */
  readonly maxRevokeLatencyMs: typeof STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS
  /** Structural invariant: leased credentials are never written to daemon disk. */
  readonly persistence: 'memory_only_no_disk'
}

/**
 * Lody-style external memory isolation directive.
 * `dshd` scrubs inherited `MEMORY_ENV_KEYS` (always including `NMEM_AGENT_ID`)
 * and injects `injectNmemAgentId` only when explicitly bound by Cloud Hub.
 */
export interface NmemEnvScrub {
  /** Environment variable keys stripped from inherited daemon env before child spawn. */
  readonly scrubKeys: readonly string[]
  /** Explicit `NMEM_AGENT_ID` to inject for this session/role; omitted leaves it unset. */
  readonly injectNmemAgentId?: string
}

/** Signed payload inside an {@link ExecutionPolicyEnvelope}. */
export interface ExecutionPolicyPayload {
  /** Schema version marker. */
  readonly v: 1
  /** Unique policy envelope identifier. */
  readonly policyId: string
  /** Issuing Cloud Hub identifier. */
  readonly hubId: HubId
  /** Target machine identifier. */
  readonly machineId: MachineId
  /** Session identifier owning this execution. */
  readonly sessionId: string
  /** Optional turn identifier narrowing policy lifetime. */
  readonly turnId?: string
  /** Authoritative grant tier (`read_only` hard-denies all writes). */
  readonly grantTier: GrantTier
  /** Workspace root path on the target `dshd` machine. */
  readonly workspaceRoot: string
  /** Allowed write path roots (relative to `workspaceRoot` or normalized absolute paths inside `workspaceRoot`). */
  readonly writePaths: readonly string[]
  /** Additional explicitly read-only path prefixes within the workspace. */
  readonly readOnlyPaths?: readonly string[]
  /** Whether child subprocesses may access the network. */
  readonly allowNetwork: boolean
  /** Step-scoped in-memory external credential leases (never written to disk). */
  readonly stepCredentialLeases: readonly StepCredentialLease[]
  /** Mandatory `NMEM_AGENT_ID` env-scrubbing and targeted injection policy. */
  readonly nmemEnvScrub: NmemEnvScrub
  /** Policy issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Policy expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
}

/** Ed25519-signed execution policy verified by `dshd` before executing any RPC. */
export interface ExecutionPolicyEnvelope {
  /** Policy rules bound to the session and machine. */
  readonly payload: ExecutionPolicyPayload
  /** Pinned Hub Ed25519 verification key. */
  readonly signerHubEd25519PubB64: Ed25519PublicKeyB64
  /** Ed25519 signature over canonical JSON of `payload`. */
  readonly signatureB64Url: Ed25519SignatureB64Url
}

/** Scoped target authorized by a {@link DirectAttachTicket}. */
export type DirectAttachScope =
  | {
    readonly kind: 'pty'
    readonly ptyId: string
  }
  | {
    readonly kind: 'workspace_files'
    readonly workspaceRoot: string
    readonly readOnly: boolean
  }

/** Signed payload inside a short-lived {@link DirectAttachTicket}. */
export interface DirectAttachTicketPayload {
  /** Schema version marker. */
  readonly v: 1
  /** Unique ticket identifier. */
  readonly ticketId: DirectAttachTicketId
  /** Issuing Cloud Hub identifier. */
  readonly hubId: HubId
  /** Target machine identifier. */
  readonly machineId: MachineId
  /** Hub `AuthSessionLifecycle` epoch; bumping `authEpoch` immediately invalidates the ticket. */
  readonly authEpoch: number
  /** Client session authorized to redeem this ticket. */
  readonly clientSessionId: string
  /** Strictly scoped PTY or workspace-file target. */
  readonly scope: DirectAttachScope
  /** Fast-path carrier kinds permitted for this ticket (never widens beyond local/direct). */
  readonly allowedEndpoints: readonly ('local_ipc' | 'tailscale_direct' | 'lan_direct')[]
  /** Ticket issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Ticket expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
}

/** Hub-signed short-lived ticket upgrading Client <-> `dshd` PTY or file preview to 0-1 hop direct transport. */
export interface DirectAttachTicket {
  /** Scoped authorization payload. */
  readonly payload: DirectAttachTicketPayload
  /** Hub Ed25519 signature over canonical JSON of `payload`. */
  readonly signatureB64Url: Ed25519SignatureB64Url
}

/** Logical DSH-FS mount areas reachable via `dshfs://`. */
export type DshFsArea = 'fs' | 'ro' | 'run'

/** Writable DSH-FS mount areas (`ro` is statically excluded from write requests). */
export type WritableDshFsArea = 'fs' | 'run'

/** Typed `dshfs://` URI template. */
export type DshFsUri = `dshfs://${DshFsArea}/${string}`

/** Typed writable `dshfs://` URI template (`dshfs://ro/*` is unrepresentable). */
export type WritableDshFsUri = `dshfs://${WritableDshFsArea}/${string}`

/** Structured error codes matching Hub `DSH_FS_ERROR` rejection semantics. */
export type RemoteDshFsErrorCode =
  | 'DSH_FS_READ_ONLY'
  | 'DSH_FS_VALIDATION_FAILED'
  | 'DSH_FS_CONFLICT'
  | 'DSH_FS_NOT_FOUND'
  | 'DSH_FS_FORBIDDEN'
  | 'DSH_FS_INVALID_URI'

/** Remote DSH-FS RPC request sent from `dshd` (or local PTC VM) back to Cloud Hub `ctx.dshFs`. */
export type RemoteDshFsRequest =
  | {
    readonly method: 'dshfs.read'
    readonly uri: DshFsUri
    readonly offset?: number
    readonly limit?: number
  }
  | {
    readonly method: 'dshfs.list'
    readonly uri: DshFsUri
  }
  | {
    readonly method: 'dshfs.stat'
    readonly uri: DshFsUri
  }
  | {
    readonly method: 'dshfs.write'
    readonly uri: WritableDshFsUri
    readonly content: string
    readonly expectedRev?: number
    readonly mode: 'create' | 'update' | 'patch'
  }

/** Directory entry metadata returned by `dshfs.list`. */
export interface RemoteDshFsEntry {
  /** Entry name without parent directory prefix. */
  readonly name: string
  /** Entry type. */
  readonly kind: 'file' | 'directory'
  /** File byte size when `kind === 'file'`. */
  readonly sizeBytes?: number
}

/** Discriminated response envelope returned by Cloud Hub `ctx.dshFs` for remote `dshfs://` RPCs. */
export type RemoteDshFsResponse =
  | {
    readonly ok: true
    readonly method: 'dshfs.read'
    readonly content: string
    readonly rev?: number
  }
  | {
    readonly ok: true
    readonly method: 'dshfs.list'
    readonly entries: readonly RemoteDshFsEntry[]
  }
  | {
    readonly ok: true
    readonly method: 'dshfs.stat'
    readonly exists: boolean
    readonly kind?: 'file' | 'directory'
    readonly sizeBytes?: number
    readonly rev?: number
    readonly writable: boolean
  }
  | {
    readonly ok: true
    readonly method: 'dshfs.write'
    readonly uri: WritableDshFsUri
    readonly committedRev: number
  }
  | {
    readonly ok: false
    readonly code: RemoteDshFsErrorCode
    readonly message: string
    readonly allowed?: readonly string[]
    readonly latestRev?: number
  }

/** Optimistic concurrency token attached to daemon filesystem writes. */
export interface FsVersion {
  /** Content SHA-256 hex digest at observation time. */
  readonly sha256Hex: Sha256Hex
  /** File modification timestamp in Unix milliseconds. */
  readonly mtimeMs: number
  /** Observed file size in bytes. */
  readonly sizeBytes: number
}

/** Locator returned when large execution output is spilled to daemon-local disk. */
export interface SpillLocator {
  /** Machine holding the spilled output file. */
  readonly machineId: MachineId
  /** Unique spill artifact identifier on that machine. */
  readonly spillId: SpillId
  /** Total byte length of the spilled payload. */
  readonly byteLength: number
  /** SHA-256 hex digest of the spilled payload. */
  readonly sha256Hex: Sha256Hex
  /** Expiration timestamp in Unix milliseconds for automatic GC. */
  readonly expiresAtMs: number
}

/** Structured repository fact snapshot returned by `git.probeFact`. */
export interface GitFactProbeResult {
  /** Repository root path. */
  readonly repoRoot: string
  /** Current branch name, or `null` when HEAD is detached. */
  readonly branch: string | null
  /** Full 40-character HEAD commit SHA, or `null` for an unborn branch. */
  readonly headSha: string | null
  /** Whether tracked files have unstaged or staged modifications. */
  readonly dirty: boolean
  /** Commits ahead of upstream tracking ref. */
  readonly ahead: number
  /** Commits behind upstream tracking ref. */
  readonly behind: number
  /** Whether untracked files exist. */
  readonly hasUntracked: boolean
  /** Whether a merge, rebase, or cherry-pick is in progress. */
  readonly mergeInProgress: boolean
}

/** Detached `dshd-pty` v10 9-byte binary frame opcodes. */
export type PtyV10FrameOpcode = 'data' | 'resize' | 'credit_grant' | 'exit' | 'ping' | 'pong'

/** Decoded 9-byte binary header for `dshd-pty` v10 stream framing. */
export interface PtyV10FrameHeader {
  /** Fixed protocol version (`10`). */
  readonly version: typeof PTY_V10_PROTOCOL_VERSION
  /** Frame opcode (1 byte on wire). */
  readonly opcode: PtyV10FrameOpcode
  /** Multiplexed PTY stream identifier (u32 on wire). */
  readonly streamId: number
  /** Payload length in bytes (u32 on wire, bounded by flow-control credit). */
  readonly payloadLength: number
}

/**
 * Discriminated union of all 12 Execution World RPC domains dispatched from Hub to `dshd`:
 * `fs`, `subprocess`, `sandbox`, `git` (+ `probeFact`), `worktree`, `pty` (v10),
 * `lsp`, `mcp`, `ptc`, `spill`, `jobs`, and `acp`.
 */
export type ExecutionWorldRpcCall =
  // 1. fs
  | {
    readonly domain: 'fs'
    readonly method: 'fs.read'
    readonly params: { readonly path: string; readonly offsetLine?: number; readonly limitLines?: number }
  }
  | {
    readonly domain: 'fs'
    readonly method: 'fs.write'
    readonly params: { readonly path: string; readonly content: string; readonly expectedVersion?: FsVersion }
  }
  | {
    readonly domain: 'fs'
    readonly method: 'fs.stat'
    readonly params: { readonly path: string }
  }
  | {
    readonly domain: 'fs'
    readonly method: 'fs.listDir'
    readonly params: { readonly path: string; readonly limit?: number }
  }
  | {
    readonly domain: 'fs'
    readonly method: 'fs.search'
    readonly params: { readonly rootPath: string; readonly pattern: string; readonly glob?: string; readonly maxMatches?: number }
  }
  | {
    readonly domain: 'fs'
    readonly method: 'fs.patch'
    readonly params: { readonly path: string; readonly unifiedDiff: string; readonly expectedVersion?: FsVersion }
  }
  // 2. subprocess
  | {
    readonly domain: 'subprocess'
    readonly method: 'subprocess.exec'
    readonly params: {
      readonly command: string
      readonly args: readonly string[]
      readonly cwd: string
      readonly env?: Readonly<Record<string, string>>
      readonly timeoutMs?: number
      readonly streamOutput: boolean
    }
  }
  | {
    readonly domain: 'subprocess'
    readonly method: 'subprocess.kill'
    readonly params: { readonly processId: string; readonly signal: 'SIGTERM' | 'SIGKILL' | 'SIGINT' }
  }
  // 3. sandbox
  | {
    readonly domain: 'sandbox'
    readonly method: 'sandbox.probeCapabilities'
    readonly params: Record<never, never>
  }
  | {
    readonly domain: 'sandbox'
    readonly method: 'sandbox.resolveRoots'
    readonly params: { readonly workspaceRoot: string; readonly extraPaths?: readonly string[] }
  }
  | {
    readonly domain: 'sandbox'
    readonly method: 'sandbox.run'
    readonly params: {
      readonly backend?: DaemonSandboxCapability
      readonly command: string
      readonly args: readonly string[]
      readonly cwd: string
      readonly timeoutMs?: number
    }
  }
  // 4. git + probeFact
  | {
    readonly domain: 'git'
    readonly method: 'git.status'
    readonly params: { readonly repoPath: string; readonly priority: GitLanePriority }
  }
  | {
    readonly domain: 'git'
    readonly method: 'git.diff'
    readonly params: { readonly repoPath: string; readonly baseRef?: string; readonly staged?: boolean; readonly priority: GitLanePriority }
  }
  | {
    readonly domain: 'git'
    readonly method: 'git.patchExport'
    readonly params: { readonly repoPath: string; readonly baseRef?: string; readonly priority: GitLanePriority }
  }
  | {
    readonly domain: 'git'
    readonly method: 'git.probeFact'
    readonly params: { readonly repoPath: string; readonly priority: GitLanePriority }
  }
  // 5. worktree
  | {
    readonly domain: 'worktree'
    readonly method: 'worktree.create'
    readonly params: { readonly repoPath: string; readonly branch: string; readonly baseRef?: string; readonly targetDir: string }
  }
  | {
    readonly domain: 'worktree'
    readonly method: 'worktree.list'
    readonly params: { readonly repoPath: string }
  }
  | {
    readonly domain: 'worktree'
    readonly method: 'worktree.remove'
    readonly params: { readonly repoPath: string; readonly worktreePath: string; readonly force?: boolean }
  }
  | {
    readonly domain: 'worktree'
    readonly method: 'worktree.gc'
    readonly params: { readonly repoPath: string; readonly olderThanMs?: number }
  }
  // 6. pty (v10 detached process pool)
  | {
    readonly domain: 'pty'
    readonly method: 'pty.spawn'
    readonly params: {
      readonly cwd: string
      readonly shell?: string
      readonly cols: number
      readonly rows: number
      readonly creditWindowBytes?: number
    }
  }
  | {
    readonly domain: 'pty'
    readonly method: 'pty.attach'
    readonly params: {
      readonly ptyId: string
      readonly protocolVersion: typeof PTY_V10_PROTOCOL_VERSION
      readonly initialCreditBytes: number
    }
  }
  | {
    readonly domain: 'pty'
    readonly method: 'pty.detach'
    readonly params: { readonly ptyId: string }
  }
  | {
    readonly domain: 'pty'
    readonly method: 'pty.resize'
    readonly params: { readonly ptyId: string; readonly cols: number; readonly rows: number }
  }
  | {
    readonly domain: 'pty'
    readonly method: 'pty.kill'
    readonly params: { readonly ptyId: string; readonly signal: 'SIGHUP' | 'SIGTERM' | 'SIGKILL' }
  }
  | {
    readonly domain: 'pty'
    readonly method: 'pty.list'
    readonly params: Record<never, never>
  }
  // 7. lsp
  | {
    readonly domain: 'lsp'
    readonly method: 'lsp.start'
    readonly params: { readonly serverId: string; readonly languageId: string; readonly workspaceRoot: string }
  }
  | {
    readonly domain: 'lsp'
    readonly method: 'lsp.request'
    readonly params: { readonly serverId: string; readonly lspMethod: string; readonly payloadJson: string }
  }
  | {
    readonly domain: 'lsp'
    readonly method: 'lsp.notify'
    readonly params: { readonly serverId: string; readonly lspMethod: string; readonly payloadJson: string }
  }
  | {
    readonly domain: 'lsp'
    readonly method: 'lsp.stop'
    readonly params: { readonly serverId: string }
  }
  // 8. mcp (daemon-local stdio MCP servers only)
  | {
    readonly domain: 'mcp'
    readonly method: 'mcp.stdioStart'
    readonly params: { readonly serverId: string; readonly command: string; readonly args: readonly string[]; readonly cwd: string }
  }
  | {
    readonly domain: 'mcp'
    readonly method: 'mcp.stdioCall'
    readonly params: { readonly serverId: string; readonly toolName: string; readonly argsJson: string }
  }
  | {
    readonly domain: 'mcp'
    readonly method: 'mcp.stdioStop'
    readonly params: { readonly serverId: string }
  }
  | {
    readonly domain: 'mcp'
    readonly method: 'mcp.listTools'
    readonly params: { readonly serverId: string }
  }
  // 9. ptc (local Node VM multi-step codemode batching)
  | {
    readonly domain: 'ptc'
    readonly method: 'ptc.evalBatch'
    readonly params: {
      readonly scriptSource: string
      readonly timeoutMs: number
      readonly maxOutputBytes: number
      readonly allowMasterCallback: boolean
    }
  }
  // 10. spill
  | {
    readonly domain: 'spill'
    readonly method: 'spill.readChunk'
    readonly params: { readonly spillId: SpillId; readonly byteOffset: number; readonly maxBytes: number }
  }
  | {
    readonly domain: 'spill'
    readonly method: 'spill.stat'
    readonly params: { readonly spillId: SpillId }
  }
  | {
    readonly domain: 'spill'
    readonly method: 'spill.release'
    readonly params: { readonly spillId: SpillId }
  }
  // 11. jobs
  | {
    readonly domain: 'jobs'
    readonly method: 'jobs.start'
    readonly params: { readonly jobId: string; readonly command: string; readonly args: readonly string[]; readonly cwd: string }
  }
  | {
    readonly domain: 'jobs'
    readonly method: 'jobs.list'
    readonly params: Record<never, never>
  }
  | {
    readonly domain: 'jobs'
    readonly method: 'jobs.readOutput'
    readonly params: { readonly jobId: string; readonly cursorOffset: number; readonly maxBytes: number }
  }
  | {
    readonly domain: 'jobs'
    readonly method: 'jobs.kill'
    readonly params: { readonly jobId: string; readonly signal: 'SIGTERM' | 'SIGKILL' }
  }
  // 12. acp (daemon-local ACP CLI runners with Reverse MCP Proxy)
  | {
    readonly domain: 'acp'
    readonly method: 'acp.probeEngines'
    readonly params: Record<never, never>
  }
  | {
    readonly domain: 'acp'
    readonly method: 'acp.spawn'
    readonly params: {
      readonly agentInstanceId: string
      readonly engineId: string
      readonly cwd: string
      readonly prompt: string
      readonly reverseMcpTools: readonly string[]
    }
  }
  | {
    readonly domain: 'acp'
    readonly method: 'acp.sendMessage'
    readonly params: { readonly agentInstanceId: string; readonly message: string }
  }
  | {
    readonly domain: 'acp'
    readonly method: 'acp.interrupt'
    readonly params: { readonly agentInstanceId: string }
  }
  | {
    readonly domain: 'acp'
    readonly method: 'acp.close'
    readonly params: { readonly agentInstanceId: string }
  }

/** Complete Hub -> `dshd` Execution World RPC request envelope. */
export type ExecutionWorldRpcRequest = ExecutionWorldRpcCall & {
  /** Unique correlation ID within the carrier stream. */
  readonly requestId: string
  /** Mandatory Ed25519-signed policy envelope enforced locally before execution. */
  readonly policyEnvelope: ExecutionPolicyEnvelope
}

/** Structured RPC failure codes returned by `dshd`. */
export type ExecutionWorldRpcErrorCode =
  | 'POLICY_SIGNATURE_INVALID'
  | 'POLICY_EXPIRED'
  | 'POLICY_DENIED'
  | 'NOT_FOUND'
  | 'VERSION_CONFLICT'
  | 'TIMEOUT'
  | 'CANCELLED'
  | 'UNSUPPORTED_CAPABILITY'
  | 'INTERNAL_ERROR'

/** Structured error payload for failed Execution World RPC calls. */
export interface ExecutionWorldRpcError {
  /** Machine-readable error classification. */
  readonly code: ExecutionWorldRpcErrorCode
  /** Human-readable diagnostic message (must be secret-scrubbed). */
  readonly message: string
  /** Whether the caller may safely retry the exact request. */
  readonly retryable: boolean
}

/** Union of typed Execution World RPC response payloads. */
export type ExecutionWorldRpcResult =
  | { readonly kind: 'json'; readonly payloadJson: string; readonly spill?: SpillLocator }
  | { readonly kind: 'fs_read'; readonly content: string; readonly version: FsVersion; readonly truncated: boolean }
  | { readonly kind: 'fs_write'; readonly version: FsVersion }
  | { readonly kind: 'git_probe_fact'; readonly fact: GitFactProbeResult }
  | { readonly kind: 'subprocess_exit'; readonly exitCode: number | null; readonly signal: string | null; readonly spill?: SpillLocator }
  | { readonly kind: 'pty_spawned'; readonly ptyId: string; readonly streamId: number; readonly protocolVersion: typeof PTY_V10_PROTOCOL_VERSION }
  | { readonly kind: 'ack' }

/** Complete `dshd` -> Hub Execution World RPC response envelope. */
export type ExecutionWorldRpcResponse =
  | {
    readonly ok: true
    readonly requestId: string
    readonly result: ExecutionWorldRpcResult
  }
  | {
    readonly ok: false
    readonly requestId: string
    readonly error: ExecutionWorldRpcError
  }

/** Streaming event emitted over an open Execution World RPC stream. */
export type ExecutionWorldRpcStreamEvent =
  | {
    readonly kind: 'subprocess_output'
    readonly requestId: string
    readonly channel: 'stdout' | 'stderr'
    readonly chunk: Uint8Array
    readonly seq: number
  }
  | {
    readonly kind: 'pty_v10_frame'
    readonly requestId: string
    readonly header: PtyV10FrameHeader
    readonly payload: Uint8Array
  }
  | {
    readonly kind: 'lsp_notification'
    readonly requestId: string
    readonly serverId: string
    readonly lspMethod: string
    readonly payloadJson: string
  }
  | {
    readonly kind: 'ptc_master_callback'
    readonly requestId: string
    readonly callbackId: string
    readonly dshFsRequest?: RemoteDshFsRequest
    readonly masterToolCall?: { readonly toolName: string; readonly argsJson: string }
  }
  | {
    readonly kind: 'job_output'
    readonly requestId: string
    readonly jobId: string
    readonly chunk: Uint8Array
    readonly nextOffset: number
  }
  | {
    readonly kind: 'acp_event'
    readonly requestId: string
    readonly agentInstanceId: string
    readonly eventJson: string
  }
  | {
    readonly kind: 'stream_end'
    readonly requestId: string
    readonly reason: 'completed' | 'cancelled' | 'error'
    readonly error?: ExecutionWorldRpcError
  }

/** Parsed representation of a valid `dshfs://` URI. */
export type ParsedDshFsUri =
  | {
    readonly ok: true
    readonly area: DshFsArea
    readonly relativePath: string
    readonly writable: boolean
    readonly normalizedUri: DshFsUri
  }
  | {
    readonly ok: false
    readonly code: 'DSH_FS_INVALID_URI'
    readonly message: string
  }

/** Result of deterministic local path-scope enforcement against an {@link ExecutionPolicyPayload}. */
export type PolicyPathDecision =
  | {
    readonly allowed: true
    readonly normalizedPath: string
    readonly matchedRoot: string
  }
  | {
    readonly allowed: false
    readonly reason:
      | 'null_byte'
      | 'path_traversal'
      | 'outside_workspace'
      | 'read_only_grant'
      | 'outside_write_paths'
      | 'protected_daemon_state'
      | 'remote_dshfs_ro_immutable'
    readonly normalizedPath?: string
  }

/**
 * Normalize a POSIX-style path without touching the host filesystem.
 * Rejects NUL bytes and tracks whether leading parent traversal escaped root.
 */
function normalizePosixPath(rawPath: string): { readonly normalized: string; readonly escapedRoot: boolean } | null {
  if (rawPath.includes('\0')) return null
  const unified = rawPath.replaceAll('\\', '/')
  const isAbsolute = unified.startsWith('/')
  const parts = unified.split('/')
  const stack: string[] = []
  let escapedRoot = false
  for (const part of parts) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      if (stack.length > 0) {
        stack.pop()
      } else {
        escapedRoot = true
      }
      continue
    }
    stack.push(part)
  }
  const joined = stack.join('/')
  const normalized = isAbsolute ? `/${joined}` : joined
  return { normalized, escapedRoot }
}

function isPathWithinRoot(candidatePath: string, rootPath: string): boolean {
  if (rootPath === '/') return candidatePath.startsWith('/')
  return candidatePath === rootPath || candidatePath.startsWith(`${rootPath}/`)
}

/**
 * Parse and validate a `dshfs://fs|ro|run/<path>` URI with zero side effects.
 * Rejects NUL bytes, path traversal segments (`..`), and unknown areas.
 * @param uri - Candidate `dshfs://` URI string.
 * @returns Structured parse result indicating area, normalized path, and writability.
 */
export function parseDshFsUri(uri: string): ParsedDshFsUri {
  if (uri.includes('\0')) {
    return { ok: false, code: 'DSH_FS_INVALID_URI', message: 'DSH-FS URI must not contain NUL bytes.' }
  }
  const match = /^dshfs:\/\/(fs|ro|run)\/(.+)$/u.exec(uri)
  if (match === null) {
    return { ok: false, code: 'DSH_FS_INVALID_URI', message: 'DSH-FS URI must start with dshfs://fs/, dshfs://ro/, or dshfs://run/.' }
  }
  const area = match[1] as DshFsArea
  const rawRel = match[2]
  if (rawRel === undefined) {
    return { ok: false, code: 'DSH_FS_INVALID_URI', message: 'DSH-FS URI is missing a relative path.' }
  }
  const segments = rawRel.replaceAll('\\', '/').split('/')
  const clean: string[] = []
  for (const seg of segments) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') {
      return { ok: false, code: 'DSH_FS_INVALID_URI', message: 'DSH-FS URI must not contain parent traversal (..).' }
    }
    clean.push(seg)
  }
  if (clean.length === 0) {
    return { ok: false, code: 'DSH_FS_INVALID_URI', message: 'DSH-FS URI must address a concrete relative path.' }
  }
  const relativePath = clean.join('/')
  return {
    ok: true,
    area,
    relativePath,
    writable: area !== 'ro',
    normalizedUri: `dshfs://${area}/${relativePath}`,
  }
}

/**
 * Pure, deterministic boundary guard evaluating whether `targetPath` is permitted
 * under an {@link ExecutionPolicyPayload} for `'read'` or `'write'` access.
 * Enforces:
 * - No NUL bytes or `..` traversal escaping workspace root
 * - `dshfs://ro/*` is strictly immutable on write
 * - Protected daemon-home files (`identity.json`, `hub-pin.json`, `pty/*`) are always denied
 * - `read_only` grant tier blocks all writes
 * - Writes must fall within `workspaceRoot` and at least one declared `writePaths` scope
 * @param policy - Verified `ExecutionPolicyPayload`.
 * @param targetPath - Absolute path, workspace-relative path, or `dshfs://` URI.
 * @param mode - Requested operation mode (`'read'` or `'write'`).
 * @param daemonHomeDir - Optional resolved daemon-home directory whose protected subpaths must remain inaccessible.
 * @returns Discriminated {@link PolicyPathDecision}.
 */
export function evaluatePolicyPathAccess(
  policy: ExecutionPolicyPayload,
  targetPath: string,
  mode: 'read' | 'write',
  daemonHomeDir?: string,
): PolicyPathDecision {
  if (targetPath.includes('\0')) {
    return { allowed: false, reason: 'null_byte' }
  }

  if (targetPath.startsWith('dshfs://')) {
    const parsed = parseDshFsUri(targetPath)
    if (!parsed.ok) {
      return { allowed: false, reason: 'path_traversal' }
    }
    if (mode === 'write' && !parsed.writable) {
      return { allowed: false, reason: 'remote_dshfs_ro_immutable', normalizedPath: parsed.normalizedUri }
    }
    if (mode === 'write' && policy.grantTier === 'read_only') {
      return { allowed: false, reason: 'read_only_grant', normalizedPath: parsed.normalizedUri }
    }
    return { allowed: true, normalizedPath: parsed.normalizedUri, matchedRoot: `dshfs://${parsed.area}` }
  }

  const normalizedWorkspace = normalizePosixPath(policy.workspaceRoot)
  if (normalizedWorkspace === null || normalizedWorkspace.escapedRoot || !normalizedWorkspace.normalized.startsWith('/')) {
    return { allowed: false, reason: 'outside_workspace' }
  }
  const workspaceRoot = normalizedWorkspace.normalized

  const unifiedTarget = targetPath.replaceAll('\\', '/')
  const rawCombined = unifiedTarget.startsWith('/') ? unifiedTarget : `${workspaceRoot}/${unifiedTarget}`
  const resolvedTarget = normalizePosixPath(rawCombined)
  if (resolvedTarget === null) {
    return { allowed: false, reason: 'null_byte' }
  }
  if (resolvedTarget.escapedRoot) {
    return { allowed: false, reason: 'path_traversal', normalizedPath: resolvedTarget.normalized }
  }
  const normalizedTarget = resolvedTarget.normalized

  if (daemonHomeDir !== undefined) {
    const normalizedDaemonHome = normalizePosixPath(daemonHomeDir)
    if (normalizedDaemonHome !== null && normalizedDaemonHome.normalized.startsWith('/')) {
      for (const protectedSub of DAEMON_PROTECTED_SUBPATHS) {
        const protectedRoot = `${normalizedDaemonHome.normalized}/${protectedSub}`
        if (isPathWithinRoot(normalizedTarget, protectedRoot)) {
          return { allowed: false, reason: 'protected_daemon_state', normalizedPath: normalizedTarget }
        }
      }
    }
  }

  if (!isPathWithinRoot(normalizedTarget, workspaceRoot)) {
    return { allowed: false, reason: 'outside_workspace', normalizedPath: normalizedTarget }
  }

  if (mode === 'read') {
    return { allowed: true, normalizedPath: normalizedTarget, matchedRoot: workspaceRoot }
  }

  if (policy.grantTier === 'read_only') {
    return { allowed: false, reason: 'read_only_grant', normalizedPath: normalizedTarget }
  }

  if (policy.readOnlyPaths !== undefined) {
    for (const rawRo of policy.readOnlyPaths) {
      const unifiedRo = rawRo.replaceAll('\\', '/')
      const roCombined = unifiedRo.startsWith('/') ? unifiedRo : `${workspaceRoot}/${unifiedRo}`
      const roResolved = normalizePosixPath(roCombined)
      if (roResolved !== null && !roResolved.escapedRoot && isPathWithinRoot(normalizedTarget, roResolved.normalized)) {
        return { allowed: false, reason: 'outside_write_paths', normalizedPath: normalizedTarget }
      }
    }
  }

  for (const rawWriteRoot of policy.writePaths) {
    const unifiedWrite = rawWriteRoot.replaceAll('\\', '/')
    const writeCombined = unifiedWrite.startsWith('/') ? unifiedWrite : `${workspaceRoot}/${unifiedWrite}`
    const writeResolved = normalizePosixPath(writeCombined)
    if (writeResolved === null || writeResolved.escapedRoot) continue
    if (!isPathWithinRoot(writeResolved.normalized, workspaceRoot)) continue
    if (isPathWithinRoot(normalizedTarget, writeResolved.normalized)) {
      return { allowed: true, normalizedPath: normalizedTarget, matchedRoot: writeResolved.normalized }
    }
  }

  return { allowed: false, reason: 'outside_write_paths', normalizedPath: normalizedTarget }
}
