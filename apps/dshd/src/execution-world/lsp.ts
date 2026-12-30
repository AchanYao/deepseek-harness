/**
 * Daemon-side stdio Language Server Protocol (LSP) bridge adapter (`lsp.start`,
 * `lsp.request`, `lsp.notify`, `lsp.stop`, `lsp.status`) implementing `Content-Length`
 * JSON-RPC framing over managed stdio language server processes.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/lsp
 */

import { spawn, type ChildProcess } from 'node:child_process'
import { assertPathAccess, buildSanitizedEnv } from '../policy.ts'
import { ExecutionWorldError, type ExecutionCallContext } from './errors.ts'

/** Status summary of one managed stdio language server instance. */
export interface LspServerStatus {
  /** Logical server identifier. */
  readonly serverId: string
  /** Language identifier (e.g. `typescript`, `python`, `rust`). */
  readonly languageId: string
  /** Workspace root bound to this server. */
  readonly workspaceRoot: string
  /** Executable command running this server. */
  readonly command: string
  /** Process ID, if running. */
  readonly pid: number | null
  /** Whether the child process is currently alive. */
  readonly alive: boolean
  /** Start timestamp in Unix ms. */
  readonly startedAtMs: number
}

interface PendingLspRpc {
  readonly resolve: (result: unknown) => void
  readonly reject: (err: Error) => void
  readonly timer: ReturnType<typeof setTimeout>
}

interface LspServerInstance {
  readonly serverId: string
  readonly languageId: string
  readonly workspaceRoot: string
  readonly command: string
  readonly child: ChildProcess
  readonly startedAtMs: number
  alive: boolean
  nextRpcId: number
  rxBuffer: Buffer
  readonly pending: Map<number, PendingLspRpc>
}

function encodeLspMessage(payload: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(payload), 'utf8')
  const header = Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, 'ascii')
  return Buffer.concat([header, body])
}

/** Manages daemon-local stdio LSP servers with JSON-RPC Content-Length framing. */
export class LspBridgeManager {
  readonly #servers = new Map<string, LspServerInstance>()

  /**
   * Start a stdio language server process for a workspace.
   * @param params - Server identifier, language ID, workspace root, command, and args.
   * @param ctx - Active execution call context.
   * @returns Started {@link LspServerStatus}.
   */
  async start(
    params: {
      readonly serverId: string
      readonly languageId: string
      readonly workspaceRoot: string
      readonly command?: string
      readonly args?: readonly string[]
    },
    ctx: ExecutionCallContext,
  ): Promise<LspServerStatus> {
    const existing = this.#servers.get(params.serverId)
    if (existing !== undefined && existing.alive) {
      return this.#toStatus(existing)
    }
    const command = params.command ?? ''
    if (command.trim().length === 0) {
      throw new ExecutionWorldError(
        'UNSUPPORTED_CAPABILITY',
        `No stdio LSP command configured for server "${params.serverId}" (${params.languageId}).`,
      )
    }
    const rootAccess = await assertPathAccess(params.workspaceRoot, 'read', {
      policy: ctx.policy,
      profileDir: ctx.profileDir,
      fallbackRoot: ctx.fallbackRoot,
    })
    const env = buildSanitizedEnv(process.env, { policy: ctx.policy })
    const child = spawn(command, [...(params.args ?? [])], {
      cwd: rootAccess.realPath,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    })

    const instance: LspServerInstance = {
      serverId: params.serverId,
      languageId: params.languageId,
      workspaceRoot: rootAccess.realPath,
      command,
      child,
      startedAtMs: Date.now(),
      alive: true,
      nextRpcId: 1,
      rxBuffer: Buffer.alloc(0),
      pending: new Map(),
    }
    this.#servers.set(params.serverId, instance)

    child.stdout.on('data', (chunk: Buffer) => {
      this.#onStdoutData(instance, chunk)
    })
    child.on('exit', () => {
      instance.alive = false
      for (const pending of instance.pending.values()) {
        clearTimeout(pending.timer)
        pending.reject(new ExecutionWorldError('INTERNAL_ERROR', `LSP server "${params.serverId}" exited.`))
      }
      instance.pending.clear()
    })

    return this.#toStatus(instance)
  }

  /**
   * Send a JSON-RPC request to a running stdio language server and await its reply.
   * @param params - `serverId`, `lspMethod`, `payloadJson` (or `params`), and optional `timeoutMs`.
   * @returns Raw JSON-RPC result payload.
   */
  request(params: {
    readonly serverId: string
    readonly lspMethod: string
    readonly payloadJson?: string
    readonly params?: unknown
    readonly timeoutMs?: number
  }): Promise<unknown> {
    const instance = this.#servers.get(params.serverId)
    if (instance === undefined || !instance.alive || instance.child.stdin === null) {
      return Promise.reject(
        new ExecutionWorldError('NOT_FOUND', `LSP server "${params.serverId}" is not running.`),
      )
    }

    const rpcId = instance.nextRpcId
    instance.nextRpcId += 1
    const rpcParams = params.payloadJson !== undefined
      ? (JSON.parse(params.payloadJson) as unknown)
      : params.params
    const message = {
      jsonrpc: '2.0',
      id: rpcId,
      method: params.lspMethod,
      ...(rpcParams !== undefined ? { params: rpcParams } : {}),
    }

    const timeoutMs = Math.max(500, params.timeoutMs ?? 15_000)
    return new Promise<unknown>((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        instance.pending.delete(rpcId)
        rejectPromise(
          new ExecutionWorldError('TIMEOUT', `LSP request "${params.lspMethod}" timed out after ${timeoutMs}ms.`),
        )
      }, timeoutMs)
      timer.unref()

      instance.pending.set(rpcId, {
        resolve: resolvePromise,
        reject: rejectPromise,
        timer,
      })
      instance.child.stdin?.write(encodeLspMessage(message))
    })
  }

  /**
   * Send a JSON-RPC notification (no response expected) to a running stdio language server.
   * @param params - `serverId`, `lspMethod`, and optional `payloadJson` / `params`.
   * @returns Acknowledgement object.
   */
  notify(params: {
    readonly serverId: string
    readonly lspMethod: string
    readonly payloadJson?: string
    readonly params?: unknown
  }): { readonly ok: true } {
    const instance = this.#servers.get(params.serverId)
    if (instance === undefined || !instance.alive || instance.child.stdin === null) {
      throw new ExecutionWorldError('NOT_FOUND', `LSP server "${params.serverId}" is not running.`)
    }
    const rpcParams = params.payloadJson !== undefined
      ? (JSON.parse(params.payloadJson) as unknown)
      : params.params
    const message = {
      jsonrpc: '2.0',
      method: params.lspMethod,
      ...(rpcParams !== undefined ? { params: rpcParams } : {}),
    }
    instance.child.stdin.write(encodeLspMessage(message))
    return { ok: true }
  }

  /**
   * Inspect status of all managed LSP servers (or one specific `serverId`).
   * @param serverId - Optional server ID filter.
   * @returns Array of {@link LspServerStatus} entries and bridge readiness flag.
   */
  status(serverId?: string): { readonly ready: true; readonly servers: readonly LspServerStatus[] } {
    if (serverId !== undefined) {
      const inst = this.#servers.get(serverId)
      return { ready: true, servers: inst !== undefined ? [this.#toStatus(inst)] : [] }
    }
    return {
      ready: true,
      servers: Array.from(this.#servers.values(), inst => this.#toStatus(inst)),
    }
  }

  /**
   * Stop one managed LSP server.
   * @param serverId - Target server identifier.
   * @returns Confirmation object.
   */
  stop(serverId: string): { readonly serverId: string; readonly stopped: true } {
    const inst = this.#servers.get(serverId)
    if (inst !== undefined) {
      inst.alive = false
      inst.child.kill('SIGTERM')
      this.#servers.delete(serverId)
    }
    return { serverId, stopped: true }
  }

  /** Terminate all running stdio language servers during daemon shutdown. */
  stopAll(): void {
    for (const serverId of Array.from(this.#servers.keys())) {
      this.stop(serverId)
    }
  }

  #onStdoutData(instance: LspServerInstance, chunk: Buffer): void {
    instance.rxBuffer = Buffer.concat([instance.rxBuffer, chunk])
    while (true) {
      const sepIdx = instance.rxBuffer.indexOf('\r\n\r\n')
      if (sepIdx === -1) return
      const headerText = instance.rxBuffer.subarray(0, sepIdx).toString('ascii')
      const match = /Content-Length:\s*(\d+)/iu.exec(headerText)
      if (match === null) {
        instance.rxBuffer = instance.rxBuffer.subarray(sepIdx + 4)
        continue
      }
      const contentLength = Number.parseInt(match[1] ?? '0', 10)
      const frameEnd = sepIdx + 4 + contentLength
      if (instance.rxBuffer.byteLength < frameEnd) return
      const bodyText = instance.rxBuffer.subarray(sepIdx + 4, frameEnd).toString('utf8')
      instance.rxBuffer = instance.rxBuffer.subarray(frameEnd)

      try {
        const msg = JSON.parse(bodyText) as {
          readonly id?: number
          readonly result?: unknown
          readonly error?: { readonly message?: string }
        }
        if (typeof msg.id === 'number') {
          const pending = instance.pending.get(msg.id)
          if (pending !== undefined) {
            instance.pending.delete(msg.id)
            clearTimeout(pending.timer)
            if (msg.error !== undefined) {
              pending.reject(
                new ExecutionWorldError('INTERNAL_ERROR', msg.error.message ?? 'LSP server returned error.'),
              )
            } else {
              pending.resolve(msg.result)
            }
          }
        }
      } catch (_parseErr) {
        // Ignore malformed server frames.
      }
    }
  }

  #toStatus(inst: LspServerInstance): LspServerStatus {
    return {
      serverId: inst.serverId,
      languageId: inst.languageId,
      workspaceRoot: inst.workspaceRoot,
      command: inst.command,
      pid: inst.child.pid ?? null,
      alive: inst.alive,
      startedAtMs: inst.startedAtMs,
    }
  }
}
