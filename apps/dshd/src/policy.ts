/**
 * Daemon-side Execution Policy Enforcement Guard.
 * Verifies Hub Ed25519-signed `ExecutionPolicyEnvelope`, prevents symlink escapes
 * via `realpath` / ancestor `realpath` resolution, hard-blocks `DAEMON_PROTECTED_SUBPATHS`,
 * blocks writes on `read_only` grants or `dshfs://ro`, and scrubs `NMEM_AGENT_ID`
 * before injecting verified per-task values.
 *
 * @module @deepseek-ai/dsh-dshd/policy
 */

import { lstat, readlink, realpath } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import {
  DAEMON_PROTECTED_SUBPATHS,
  DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
  evaluatePolicyPathAccess,
  PAIRING_TOKEN_ENV_VAR,
  parseDshFsUri,
  verifyExecutionPolicyEnvelope,
  type ExecutionPolicyEnvelope,
  type ExecutionPolicyPayload,
  type ExecutionWorldRpcErrorCode,
  type StepCredentialLease,
} from '@deepseek-ai/dsh-daemon-protocol'

/** Structured error thrown when a policy guard blocks an Execution World RPC. */
export class PolicyViolationError extends Error {
  /** Machine-readable Execution World RPC error code. */
  readonly code: ExecutionWorldRpcErrorCode

  /**
   * Create a new {@link PolicyViolationError}.
   * @param code - Structured error code.
   * @param message - Diagnostic explanation (secret-free).
   */
  constructor(code: ExecutionWorldRpcErrorCode, message: string) {
    super(message)
    this.name = 'PolicyViolationError'
    this.code = code
  }
}

/** Configuration governing policy verification for incoming Execution World RPCs. */
export interface PolicyGuardContext {
  /** Pinned Cloud Hub Ed25519 public key (64 hex chars). */
  readonly hubEd25519PubHex?: string
  /** Absolute daemon profile directory containing protected state files. */
  readonly profileDir: string
  /** Whether a verified `ExecutionPolicyEnvelope` is mandatory for RPC calls. */
  readonly enforcePolicyEnvelope?: boolean
  /** Optional fallback workspace root when running without an envelope in local dev/tests. */
  readonly defaultWorkspaceRoot?: string
  /** Optional expected machine ID bound into verified envelopes. */
  readonly machineId?: string
}

/** Options controlling path access verification. */
export interface PathAccessCheckOptions {
  /** Verified execution policy payload, if active. */
  readonly policy?: ExecutionPolicyPayload | undefined
  /** Absolute daemon profile directory whose protected subpaths are always denied. */
  readonly profileDir: string
  /** Base working directory used to resolve relative paths when no policy is active. */
  readonly fallbackRoot?: string | undefined
}

/** Result of a successful {@link assertPathAccess} check. */
export interface ResolvedPathAccess {
  /** Normalized lexical path requested. */
  readonly lexicalPath: string
  /** Canonical path resolved through existing filesystem symlinks. */
  readonly realPath: string
}

/** Options for {@link buildSanitizedEnv}. */
export interface SanitizedEnvOptions {
  /** Verified execution policy payload supplying scrub/inject rules. */
  readonly policy?: ExecutionPolicyPayload | undefined
  /** Caller-requested environment variable overrides. */
  readonly extraEnv?: Readonly<Record<string, string>> | undefined
  /** Optional step-scoped credential lease metadata. */
  readonly stepLease?: StepCredentialLease | undefined
  /** Ephemeral secret value bound to `stepLease.envVarName` (kept in memory only). */
  readonly stepSecretValue?: string | undefined
  /** Reference timestamp in Unix ms for lease expiration checks. */
  readonly nowMs?: number | undefined
}

const ALWAYS_SCRUBBED_ENV_KEYS = new Set<string>([
  ...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
  PAIRING_TOKEN_ENV_VAR,
  'ELECTRON_RUN_AS_NODE',
])

/**
 * Verify an incoming Hub Ed25519-signed {@link ExecutionPolicyEnvelope}.
 * Throws {@link PolicyViolationError} when enforcement is active and verification fails.
 * @param envelope - Candidate signed policy envelope from an RPC request.
 * @param ctx - Active policy guard configuration.
 * @param nowMs - Optional reference timestamp in Unix milliseconds.
 * @returns Verified {@link ExecutionPolicyPayload}, or `undefined` if enforcement is disabled and no envelope was sent.
 */
export function verifyRpcPolicyEnvelope(
  envelope: ExecutionPolicyEnvelope | undefined,
  ctx: PolicyGuardContext,
  nowMs: number = Date.now(),
): ExecutionPolicyPayload | undefined {
  if (envelope === undefined) {
    if (ctx.enforcePolicyEnvelope === true) {
      throw new PolicyViolationError('POLICY_DENIED', 'ExecutionPolicyEnvelope is required for this RPC.')
    }
    return undefined
  }
  if (ctx.hubEd25519PubHex === undefined || ctx.hubEd25519PubHex.length === 0) {
    throw new PolicyViolationError('POLICY_SIGNATURE_INVALID', 'Hub Ed25519 public key is not pinned.')
  }
  const verified = verifyExecutionPolicyEnvelope(envelope, ctx.hubEd25519PubHex, nowMs)
  if (!verified.ok) {
    const code: ExecutionWorldRpcErrorCode = verified.reason === 'expired'
      ? 'POLICY_EXPIRED'
      : 'POLICY_SIGNATURE_INVALID'
    throw new PolicyViolationError(code, verified.message)
  }
  if (ctx.machineId !== undefined && verified.payload.machineId !== ctx.machineId) {
    throw new PolicyViolationError(
      'POLICY_DENIED',
      `Policy envelope machineId (${verified.payload.machineId}) does not match daemon machineId (${ctx.machineId}).`,
    )
  }
  return verified.payload
}

const MAX_SYMLINK_HOPS = 40

/**
 * Resolve a target filesystem path through all existing symlinks (including dangling file and
 * directory symlinks) by inspecting each ancestor with `lstat` / `readlink` and canonicalizing
 * the nearest existing non-symlink parent before appending remaining non-existent segments.
 * This prevents symlink-escape writes targeting new files via dangling or directory symlinks.
 * @param targetPath - Absolute path to canonicalize.
 * @returns Realpath-canonicalized path string.
 */
export async function resolvePathWithAncestorRealpath(targetPath: string): Promise<string> {
  let cursor = resolve(targetPath)
  const missingSegments: string[] = []
  let hops = 0

  while (true) {
    if (missingSegments.length === 0) {
      try {
        return await realpath(cursor)
      } catch (error: unknown) {
        const errCode = (error as NodeJS.ErrnoException).code
        if (errCode !== 'ENOENT' && errCode !== 'ENOTDIR') {
          throw error
        }
      }
    }

    try {
      const entryStat = await lstat(cursor)
      if (entryStat.isSymbolicLink()) {
        hops += 1
        if (hops > MAX_SYMLINK_HOPS) {
          throw new PolicyViolationError(
            'POLICY_DENIED',
            `Symlink resolution exceeded maximum hop limit (${String(MAX_SYMLINK_HOPS)}) for "${targetPath}".`,
          )
        }
        const linkTarget = await readlink(cursor)
        const parentDir = dirname(cursor)
        const canonicalParent = await realpath(parentDir).catch(() => parentDir)
        const resolvedTarget = resolve(canonicalParent, linkTarget)
        cursor = missingSegments.length > 0 ? join(resolvedTarget, ...missingSegments) : resolvedTarget
        missingSegments.length = 0
        continue
      }

      const cursorReal = await realpath(cursor)
      return missingSegments.length > 0 ? join(cursorReal, ...missingSegments) : cursorReal
    } catch (error: unknown) {
      if (error instanceof PolicyViolationError) throw error
      const errCode = (error as NodeJS.ErrnoException).code
      if (errCode !== 'ENOENT' && errCode !== 'ENOTDIR') {
        throw error
      }
      const parent = dirname(cursor)
      const leaf = cursor.slice(parent.length).replace(/^\/+/u, '')
      if (leaf.length > 0) {
        missingSegments.unshift(leaf)
      }
      if (parent === cursor) {
        return missingSegments.length > 0 ? join(cursor, ...missingSegments) : cursor
      }
      cursor = parent
    }
  }
}

function isWithinDirectory(candidatePath: string, rootPath: string): boolean {
  const normalizedCandidate = candidatePath.replaceAll('\\', '/').replace(/\/+$/u, '') || '/'
  const normalizedRoot = rootPath.replaceAll('\\', '/').replace(/\/+$/u, '') || '/'
  if (normalizedRoot === '/') return true
  return normalizedCandidate === normalizedRoot || normalizedCandidate.startsWith(`${normalizedRoot}/`)
}

async function assertNotProtectedDaemonState(
  lexicalPath: string,
  realPath: string,
  profileDir: string,
): Promise<string> {
  const absProfile = resolve(profileDir)
  const realProfile = await resolvePathWithAncestorRealpath(absProfile)
  for (const protectedSub of DAEMON_PROTECTED_SUBPATHS) {
    const lexicalProtected = join(absProfile, protectedSub)
    const realProtected = join(realProfile, protectedSub)
    if (
      isWithinDirectory(lexicalPath, lexicalProtected)
      || isWithinDirectory(realPath, realProtected)
      || isWithinDirectory(realPath, lexicalProtected)
    ) {
      throw new PolicyViolationError(
        'POLICY_DENIED',
        `Access to protected daemon state (${protectedSub}) is strictly forbidden.`,
      )
    }
  }
  return realProfile
}

async function canonicalizePolicyRoots(policy: ExecutionPolicyPayload): Promise<ExecutionPolicyPayload> {
  const realWorkspaceRoot = await resolvePathWithAncestorRealpath(policy.workspaceRoot)
  const realWritePaths = await Promise.all(
    policy.writePaths.map((raw) => {
      const abs = raw.startsWith('/') ? raw : join(policy.workspaceRoot, raw)
      return resolvePathWithAncestorRealpath(abs)
    }),
  )
  const realReadOnlyPaths = policy.readOnlyPaths !== undefined
    ? await Promise.all(
      policy.readOnlyPaths.map((raw) => {
        const abs = raw.startsWith('/') ? raw : join(policy.workspaceRoot, raw)
        return resolvePathWithAncestorRealpath(abs)
      }),
    )
    : undefined

  return {
    ...policy,
    workspaceRoot: realWorkspaceRoot,
    writePaths: realWritePaths,
    ...(realReadOnlyPaths !== undefined ? { readOnlyPaths: realReadOnlyPaths } : {}),
  }
}

/**
 * Enforce daemon path policy on both the lexical path and its symlink-resolved realpath.
 * Hard-blocks null bytes, `dshfs://ro` writes, `DAEMON_PROTECTED_SUBPATHS`, `read_only` grants,
 * read-only path exclusions, and writes outside the policy `writePaths` allowlist.
 * @param targetPath - Requested path or `dshfs://` URI.
 * @param mode - Access mode (`'read'` or `'write'`).
 * @param options - Active policy payload and daemon profile directory.
 * @returns Canonicalized lexical and realpath pair when permitted.
 */
export async function assertPathAccess(
  targetPath: string,
  mode: 'read' | 'write',
  options: PathAccessCheckOptions,
): Promise<ResolvedPathAccess> {
  if (targetPath.includes('\0')) {
    throw new PolicyViolationError('POLICY_DENIED', 'Null bytes are forbidden in filesystem paths.')
  }

  if (targetPath.startsWith('dshfs://')) {
    const parsed = parseDshFsUri(targetPath)
    if (!parsed.ok) {
      throw new PolicyViolationError('POLICY_DENIED', parsed.message)
    }
    if (mode === 'write' && !parsed.writable) {
      throw new PolicyViolationError('POLICY_DENIED', `Write to read-only DSH-FS URI is forbidden: ${parsed.normalizedUri}`)
    }
    if (mode === 'write' && options.policy?.grantTier === 'read_only') {
      throw new PolicyViolationError('POLICY_DENIED', 'Write rejected under read_only execution grant.')
    }
    return {
      lexicalPath: parsed.normalizedUri,
      realPath: parsed.normalizedUri,
    }
  }

  // Also catch explicit host read-only DSH-FS mounts (`~/.dsh/ro` or `/.dsh/ro/`).
  const baseRoot = options.policy?.workspaceRoot ?? options.fallbackRoot ?? process.cwd()
  const lexicalPath = resolve(baseRoot, targetPath)
  const realPath = await resolvePathWithAncestorRealpath(lexicalPath)

  if (mode === 'write' && /(?:^|\/)\.dsh\/ro(?:\/|$)/u.test(realPath.replaceAll('\\', '/'))) {
    throw new PolicyViolationError('POLICY_DENIED', `Write to read-only DSH-FS root is forbidden: ${targetPath}`)
  }

  const realProfileDir = await assertNotProtectedDaemonState(lexicalPath, realPath, options.profileDir)

  if (options.policy !== undefined) {
    const canonicalPolicy = await canonicalizePolicyRoots(options.policy)
    const realDecision = evaluatePolicyPathAccess(canonicalPolicy, realPath, mode, realProfileDir)
    if (!realDecision.allowed) {
      throw new PolicyViolationError(
        'POLICY_DENIED',
        `Policy denied ${mode} access after symlink resolution for "${targetPath}" (${realDecision.reason}).`,
      )
    }

    // Also enforce lexical policy bounds, allowing already-canonicalized OS alias paths
    // (such as macOS `/private/var/...` when the policy root uses `/var/...`) that passed
    // canonical policy verification above.
    const lexicalDecision = evaluatePolicyPathAccess(options.policy, lexicalPath, mode, options.profileDir)
    if (!lexicalDecision.allowed) {
      const isCanonicalAliasOnly = lexicalPath === realPath
        && (lexicalDecision.reason === 'outside_workspace' || lexicalDecision.reason === 'outside_write_paths')
      if (!isCanonicalAliasOnly) {
        throw new PolicyViolationError(
          'POLICY_DENIED',
          `Policy denied ${mode} access to "${targetPath}" (${lexicalDecision.reason}).`,
        )
      }
    }
  }

  return { lexicalPath, realPath }
}

/**
 * Construct a sanitized child-process environment that unconditionally strips
 * `DEFAULT_SCRUBBED_MEMORY_ENV_KEYS` (`NMEM_AGENT_ID`), `DSH_JOIN_TOKEN`, and
 * policy-listed scrub keys before injecting any verified per-task `injectNmemAgentId`
 * or ephemeral in-memory `StepCredentialLease` value.
 * @param baseEnv - Base process environment snapshot.
 * @param options - Policy scrub/inject rules and optional step-scoped credential lease.
 * @returns Fresh sanitized environment record safe to pass to child processes.
 */
export function buildSanitizedEnv(
  baseEnv: Readonly<Record<string, string | undefined>>,
  options: SanitizedEnvOptions = {},
): Record<string, string> {
  const scrubKeys = new Set<string>(ALWAYS_SCRUBBED_ENV_KEYS)
  if (options.policy !== undefined) {
    for (const key of options.policy.nmemEnvScrub.scrubKeys) {
      scrubKeys.add(key)
    }
  }

  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined || scrubKeys.has(key)) continue
    env[key] = value
  }

  if (options.extraEnv !== undefined) {
    for (const [key, value] of Object.entries(options.extraEnv)) {
      if (scrubKeys.has(key)) continue
      env[key] = value
    }
  }

  // Inject only Hub-verified per-task NMEM_AGENT_ID after scrubbing ambient/caller copies.
  const verifiedAgentId = options.policy?.nmemEnvScrub.injectNmemAgentId
  if (verifiedAgentId !== undefined && verifiedAgentId.length > 0) {
    env['NMEM_AGENT_ID'] = verifiedAgentId
  }

  // Inject ephemeral step-scoped credential lease strictly in memory (never persisted to disk).
  if (options.stepLease !== undefined && options.stepSecretValue !== undefined) {
    const nowMs = options.nowMs ?? Date.now()
    const persistenceMode: string = options.stepLease.persistence
    if (persistenceMode !== 'memory_only_no_disk') {
      throw new PolicyViolationError('POLICY_DENIED', 'Step credential lease must enforce memory_only_no_disk.')
    }
    if (nowMs >= options.stepLease.expiresAtMs) {
      throw new PolicyViolationError('POLICY_EXPIRED', `Step credential lease ${options.stepLease.leaseId} has expired.`)
    }
    env[options.stepLease.envVarName] = options.stepSecretValue
  }

  return env
}
