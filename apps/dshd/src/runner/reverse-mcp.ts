/**
 * Loopback-only Reverse MCP Proxy (`127.0.0.1:0`) for `dshd` `runner` profile ACP sessions.
 *
 * Security invariants:
 * - Binds strictly to `127.0.0.1` on an ephemeral OS-assigned port (`0`) — never `0.0.0.0`.
 * - Authenticated by a per-lease CSPRNG 256-bit bearer token verified in constant time.
 * - Exposes JSON-RPC 2.0 `POST /mcp` forwarding authorized calls back to Cloud Hub over
 *   the authenticated Noise_NK carrier handler (`onHubCall`).
 * - Enforces optional `allowedTools` allowlist and `x-mcp-depth <= 2` recursion guard.
 * - Tears down immediately when the session lease ends or is fenced, invalidating the
 *   bearer token and closing all active connections.
 *
 * @module @deepseek-ai/dsh-dshd/runner/reverse-mcp
 */

import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { timingSafeEqualHex } from '@deepseek-ai/dsh-daemon-protocol'

/** Strictly pinned loopback bind host (non-loopback binding is structurally impossible). */
export const REVERSE_MCP_LOOPBACK_HOST = '127.0.0.1' as const

/** Canonical Reverse MCP JSON-RPC endpoint path. */
export const REVERSE_MCP_ENDPOINT_PATH = '/mcp' as const

/** Maximum permitted MCP recursion depth (`x-mcp-depth <= 2`). */
export const REVERSE_MCP_MAX_DEPTH = 2 as const

const MAX_MCP_BODY_BYTES = 1024 * 1024

/** Authorized Reverse MCP JSON-RPC call forwarded back to Cloud Hub. */
export interface ReverseMcpHubCall {
  /** Owning session identifier. */
  readonly sessionId: string
  /** Active `leaseEpoch` bound to this Reverse MCP proxy. */
  readonly leaseEpoch: number
  /** JSON-RPC request identifier (`string | number | null`). */
  readonly id: string | number | null
  /** JSON-RPC method name (e.g. `tools/call`, `tools/list`, `initialize`). */
  readonly method: string
  /** Raw JSON-RPC params payload, if provided. */
  readonly params?: unknown
  /** Target MCP tool name when `method === 'tools/call'`. */
  readonly toolName?: string
  /** Propagated recursion depth (`x-mcp-depth`). */
  readonly mcpDepth: number
}

/** Hub callback receiving authorized Reverse MCP JSON-RPC calls over the Noise_NK channel. */
export type ReverseMcpHubHandler = (call: ReverseMcpHubCall) => unknown

/** Configuration options for {@link ReverseMcpProxy}. */
export interface ReverseMcpProxyOptions {
  /** Session identifier owning this lease-scoped proxy. */
  readonly sessionId: string
  /** Monotonic `leaseEpoch` bound to this proxy instance. */
  readonly leaseEpoch: number
  /** Authenticated Hub bridge handler forwarding calls over the Noise_NK carrier. */
  readonly onHubCall: ReverseMcpHubHandler
  /** Optional allowlist of MCP tool names permitted for `tools/call`. Empty/omitted permits all Hub-authorized tools. */
  readonly allowedTools?: readonly string[]
  /** Optional explicit hex bearer token (defaults to 32 random CSPRNG bytes as 64 hex chars). */
  readonly bearerToken?: string
  /** Optional maximum recursion depth override (clamped to `<= REVERSE_MCP_MAX_DEPTH`). */
  readonly maxDepth?: number
}

interface ParsedJsonRpcRequest {
  readonly jsonrpc: '2.0'
  readonly id: string | number | null
  readonly method: string
  readonly params?: unknown
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function extractBearerHex(authorization: string | string[] | undefined): string | null {
  const raw = Array.isArray(authorization) ? authorization[0] : authorization
  if (raw === undefined) return null
  const match = /^Bearer\s+(\S+)$/iu.exec(raw.trim())
  return match?.[1] ?? null
}

function parseDepthHeader(header: string | string[] | undefined): number {
  const raw = Array.isArray(header) ? header[0] : header
  if (raw === undefined) return 0
  const parsed = Number.parseInt(raw.trim(), 10)
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0
}

function parseJsonRpcRequest(raw: unknown): ParsedJsonRpcRequest | null {
  if (!isPlainRecord(raw)) return null
  if (raw['jsonrpc'] !== '2.0') return null
  const method = raw['method']
  if (typeof method !== 'string' || method.trim().length === 0) return null
  const rawId = raw['id']
  let id: string | number | null = null
  if (typeof rawId === 'string' || typeof rawId === 'number' || rawId === null) {
    id = rawId
  } else if (rawId !== undefined) {
    return null
  }
  return {
    jsonrpc: '2.0',
    id,
    method,
    ...(raw['params'] !== undefined ? { params: raw['params'] } : {}),
  }
}

function extractToolName(method: string, params: unknown): string | undefined {
  if (method !== 'tools/call') return undefined
  if (!isPlainRecord(params)) return undefined
  const name = params['name']
  return typeof name === 'string' ? name : undefined
}

function writeJson(res: ServerResponse, statusCode: number, body: Record<string, unknown>): void {
  const serialized = JSON.stringify(body)
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(serialized),
  })
  res.end(serialized)
}

function readLimitedBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise<string>((resolveBody, rejectBody) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on('data', (chunk: Buffer) => {
      size += chunk.byteLength
      if (size > maxBytes) {
        rejectBody(new Error('PAYLOAD_TOO_LARGE'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      resolveBody(Buffer.concat(chunks).toString('utf8'))
    })
    req.on('error', rejectBody)
  })
}

/**
 * Per-lease loopback HTTP JSON-RPC Reverse MCP Proxy bound strictly to `127.0.0.1:0`.
 * Authenticates requests with a random per-lease bearer token and tunnels authorized
 * MCP tool calls back to Cloud Hub via `onHubCall`.
 */
export class ReverseMcpProxy {
  readonly #sessionId: string
  readonly #leaseEpoch: number
  readonly #onHubCall: ReverseMcpHubHandler
  readonly #allowedTools: ReadonlySet<string> | null
  readonly #maxDepth: number
  #bearerToken: string | null
  #server: Server | null = null
  #port = 0
  #closed = false
  #callCount = 0

  /**
   * Create a new {@link ReverseMcpProxy} (call {@link start} to bind `127.0.0.1:0`).
   * @param options - Lease identity, Hub forwarder callback, and optional tool allowlist.
   */
  constructor(options: ReverseMcpProxyOptions) {
    this.#sessionId = options.sessionId
    this.#leaseEpoch = options.leaseEpoch
    this.#onHubCall = options.onHubCall
    this.#allowedTools = options.allowedTools !== undefined && options.allowedTools.length > 0
      ? new Set(options.allowedTools)
      : null
    this.#maxDepth = Math.min(options.maxDepth ?? REVERSE_MCP_MAX_DEPTH, REVERSE_MCP_MAX_DEPTH)
    this.#bearerToken = options.bearerToken ?? randomBytes(32).toString('hex')
  }

  /** Owning session identifier. */
  get sessionId(): string {
    return this.#sessionId
  }

  /** Bound monotonic `leaseEpoch`. */
  get leaseEpoch(): number {
    return this.#leaseEpoch
  }

  /** Loopback bind address (`127.0.0.1`). */
  get host(): typeof REVERSE_MCP_LOOPBACK_HOST {
    return REVERSE_MCP_LOOPBACK_HOST
  }

  /** Ephemeral loopback TCP port (`0` until {@link start} completes). */
  get port(): number {
    return this.#port
  }

  /** Full loopback endpoint URL (`http://127.0.0.1:<port>/mcp`). */
  get url(): string {
    return `http://${REVERSE_MCP_LOOPBACK_HOST}:${this.#port}${REVERSE_MCP_ENDPOINT_PATH}`
  }

  /** Active per-lease bearer token, or empty string once torn down. */
  get bearerToken(): string {
    return this.#bearerToken ?? ''
  }

  /** Whether this Reverse MCP proxy has been closed/fenced. */
  get isClosed(): boolean {
    return this.#closed
  }

  /** Number of authorized JSON-RPC calls forwarded to Cloud Hub. */
  get callCount(): number {
    return this.#callCount
  }

  /**
   * Start listening strictly on `127.0.0.1:0` (ephemeral loopback port).
   * @returns Promise resolving once the loopback server is accepting requests.
   */
  async start(): Promise<void> {
    if (this.#closed) {
      throw new Error('Cannot start ReverseMcpProxy after it has been closed.')
    }
    if (this.#server !== null) return

    const server = createServer((req, res) => {
      void this.#handleHttpRequest(req, res)
    })

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(0, REVERSE_MCP_LOOPBACK_HOST, () => {
        server.off('error', rejectListen)
        resolveListen()
      })
    })

    const addr = server.address() as AddressInfo | null
    if (addr === null || addr.address !== REVERSE_MCP_LOOPBACK_HOST) {
      server.close()
      throw new Error('ReverseMcpProxy failed to bind strictly to 127.0.0.1.')
    }

    this.#server = server
    this.#port = addr.port
  }

  /**
   * Immediately tear down the proxy, wipe its in-memory bearer token, reject subsequent
   * requests, and close the loopback listener and all active sockets.
   * @returns Promise resolving once the loopback port is closed.
   */
  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    this.#bearerToken = null
    const srv = this.#server
    this.#server = null
    if (srv === null) return
    if (typeof srv.closeAllConnections === 'function') {
      srv.closeAllConnections()
    }
    await new Promise<void>((resolveClose) => {
      srv.close(() => {
        resolveClose()
      })
    })
  }

  async #handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const activeToken = this.#bearerToken
    if (this.#closed || activeToken === null) {
      writeJson(res, 401, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32001, message: 'Reverse MCP proxy lease has been closed or fenced.' },
      })
      return
    }

    const requestPath = (req.url ?? '/').split('?')[0] ?? '/'
    if (requestPath !== REVERSE_MCP_ENDPOINT_PATH) {
      writeJson(res, 404, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32601, message: `Unknown path "${requestPath}"; expected ${REVERSE_MCP_ENDPOINT_PATH}.` },
      })
      return
    }

    if (req.method !== 'POST') {
      writeJson(res, 405, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Reverse MCP proxy only accepts POST requests.' },
      })
      return
    }

    const presented = extractBearerHex(req.headers['authorization'])
    if (presented === null || !timingSafeEqualHex(presented, activeToken)) {
      writeJson(res, 401, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32001, message: 'Unauthorized: missing or invalid Reverse MCP bearer token.' },
      })
      return
    }

    const depth = parseDepthHeader(req.headers['x-mcp-depth'])
    if (depth > this.#maxDepth) {
      writeJson(res, 429, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32002, message: `MCP recursion depth ${depth} exceeds limit ${this.#maxDepth}.` },
      })
      return
    }

    let rawBody: string
    try {
      rawBody = await readLimitedBody(req, MAX_MCP_BODY_BYTES)
    } catch (err: unknown) {
      const tooLarge = err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE'
      writeJson(res, tooLarge ? 413 : 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: tooLarge ? 'JSON-RPC payload too large.' : 'Failed to read request body.' },
      })
      return
    }

    let parsedJson: unknown
    try {
      parsedJson = JSON.parse(rawBody) as unknown
    } catch (_parseErr) {
      writeJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Invalid JSON body.' },
      })
      return
    }

    const rpcReq = parseJsonRpcRequest(parsedJson)
    if (rpcReq === null) {
      writeJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request envelope.' },
      })
      return
    }

    const toolName = extractToolName(rpcReq.method, rpcReq.params)
    if (rpcReq.method === 'tools/call' && this.#allowedTools !== null) {
      if (toolName === undefined || !this.#allowedTools.has(toolName)) {
        writeJson(res, 403, {
          jsonrpc: '2.0',
          id: rpcReq.id,
          error: {
            code: -32601,
            message: `Tool "${toolName ?? ''}" is not permitted by this session's reverseMcpTools allowlist.`,
          },
        })
        return
      }
    }

    try {
      this.#callCount += 1
      const result = await this.#onHubCall({
        sessionId: this.#sessionId,
        leaseEpoch: this.#leaseEpoch,
        id: rpcReq.id,
        method: rpcReq.method,
        ...(rpcReq.params !== undefined ? { params: rpcReq.params } : {}),
        ...(toolName !== undefined ? { toolName } : {}),
        mcpDepth: depth + 1,
      })
      if (this.isClosed) {
        writeJson(res, 401, {
          jsonrpc: '2.0',
          id: rpcReq.id,
          error: { code: -32001, message: 'Reverse MCP proxy closed while awaiting Hub callback.' },
        })
        return
      }
      writeJson(res, 200, {
        jsonrpc: '2.0',
        id: rpcReq.id,
        result: result ?? null,
      })
    } catch (err: unknown) {
      writeJson(res, 500, {
        jsonrpc: '2.0',
        id: rpcReq.id,
        error: {
          code: -32000,
          message: err instanceof Error ? err.message : String(err),
        },
      })
    }
  }
}

/**
 * Convenience factory constructing and starting a loopback {@link ReverseMcpProxy} on `127.0.0.1:0`.
 * @param options - Lease binding, Hub forwarder callback, and optional tool allowlist.
 * @returns Started {@link ReverseMcpProxy} bound to an ephemeral loopback port.
 */
export async function startReverseMcpProxy(options: ReverseMcpProxyOptions): Promise<ReverseMcpProxy> {
  const proxy = new ReverseMcpProxy(options)
  await proxy.start()
  return proxy
}
