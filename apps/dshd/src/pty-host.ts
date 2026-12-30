/**
 * Independently runnable detached `dshd-pty` v10 process pool host.
 * Listens on `<profileDir>/pty/pty-v10.sock` (`0600`), persists `<profileDir>/pty/pty-v10.pid`,
 * speaks PTY v10 9-byte binary framing over 4-byte length-prefixed Unix sockets with
 * 256 KiB credit-window flow control and scrollback ring buffers, so interactive PTY sessions
 * survive `dshd-core` SIGKILL and restarts with zero child interruption.
 *
 * @module @deepseek-ai/dsh-dshd/pty-host
 */

import { spawn as spawnChild, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, unlink } from 'node:fs/promises'
import { createConnection, createServer, type Server, type Socket } from 'node:net'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  decodePtyV10Frame,
  encodeLengthPrefixed,
  encodePtyV10Frame,
  hashPtySessionId,
  LengthPrefixedFrameDecoder,
  PTY_V10_CREDIT_WINDOW_BYTES,
  PTY_V10_FRAME_KINDS,
  PTY_V10_PROTOCOL_VERSION,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  ensureSecureDir,
  publishOwnedFile,
  resolveProfileDir,
  resolveProfilePaths,
} from './storage.ts'

/** Binary envelope tag byte for JSON control RPC frames over `pty-v10.sock`. */
export const PTY_IPC_TAG_CONTROL = 0x01
/** Binary envelope tag byte for raw 9-byte-headed PTY v10 frames over `pty-v10.sock`. */
export const PTY_IPC_TAG_V10_FRAME = 0x02

const DEFAULT_SCROLLBACK_LIMIT_BYTES = 1024 * 1024
const DATA_CHUNK_MAX_BYTES = 16_384

/** Public metadata describing one persistent PTY session inside `dshd-pty`. */
export interface PtySessionInfo {
  /** Stable session identifier (`pty_<hex>`). */
  readonly ptyId: string
  /** 16-bit hash used in PTY v10 binary frame headers. */
  readonly sessionIdHash: number
  /** OS PID of the spawned shell/process. */
  readonly pid: number
  /** Initial working directory. */
  readonly cwd: string
  /** Executable shell or command launched. */
  readonly shell: string
  /** Current terminal column width. */
  readonly cols: number
  /** Current terminal row height. */
  readonly rows: number
  /** Whether the child process is still running. */
  readonly alive: boolean
  /** Exit code once terminated, or `null`. */
  readonly exitCode: number | null
  /** Terminating signal, or `null`. */
  readonly signal: number | string | null
  /** Creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
  /** Active PTY backend (`node-pty` or `pipe-fallback`). */
  readonly backend: 'node-pty' | 'pipe-fallback'
  /** Current retained scrollback byte length. */
  readonly scrollbackBytes: number
}

/** Control RPC message sent from `pty-client` to `dshd-pty`. */
export interface PtyControlRequest {
  /** Request correlation identifier. */
  readonly id: string
  /** Control operation name. */
  readonly op: 'create' | 'list' | 'attach' | 'detach' | 'resize' | 'write' | 'kill' | 'snapshot' | 'ping' | 'shutdown'
  /** Optional target `ptyId`. */
  readonly ptyId?: string
  /** Optional initial working directory. */
  readonly cwd?: string
  /** Optional shell executable path. */
  readonly shell?: string
  /** Optional shell argument vector. */
  readonly args?: readonly string[]
  /** Terminal columns. */
  readonly cols?: number
  /** Terminal rows. */
  readonly rows?: number
  /** Optional sanitized environment variables. */
  readonly env?: Readonly<Record<string, string>>
  /** Initial flow-control credit window in bytes (defaults to 256 KiB). */
  readonly initialCreditBytes?: number
  /** Data payload for control `write`. */
  readonly data?: string
  /** Encoding for control `write` (`utf8` or `base64`). */
  readonly encoding?: 'utf8' | 'base64'
  /** POSIX signal for `kill`. */
  readonly signal?: 'SIGHUP' | 'SIGTERM' | 'SIGKILL'
}

/** Control RPC reply returned from `dshd-pty` to `pty-client`. */
export interface PtyControlResponse {
  /** Matching request correlation identifier. */
  readonly id: string
  /** Whether the control RPC succeeded. */
  readonly ok: boolean
  /** Structured result payload when `ok === true`. */
  readonly result?: unknown
  /** Error message when `ok === false`. */
  readonly error?: string
}

interface PtyProcessHandle {
  readonly pid: number
  readonly backend: 'node-pty' | 'pipe-fallback'
  write(data: Buffer): void
  resize(cols: number, rows: number): void
  kill(signal?: string): void
  onData(cb: (chunk: Buffer) => void): void
  onExit(cb: (info: { readonly exitCode: number | null; readonly signal: number | string | null }) => void): void
}

interface NodePtyInstance {
  readonly pid: number
  write(data: string): void
  resize(cols: number, rows: number): void
  kill(signal?: string): void
  onData(listener: (data: string) => void): { dispose(): void }
  onExit(listener: (event: { exitCode: number; signal?: number }) => void): { dispose(): void }
}

interface NodePtyModule {
  spawn(
    file: string,
    args: string[],
    options: {
      readonly name?: string
      readonly cols?: number
      readonly rows?: number
      readonly cwd?: string
      readonly env?: Record<string, string>
    },
  ): NodePtyInstance
}

function isNodePtyModule(value: unknown): value is NodePtyModule {
  return typeof value === 'object'
    && value !== null
    && typeof (value as { readonly spawn?: unknown }).spawn === 'function'
}

let cachedNodePtyPromise: Promise<NodePtyModule | null> | undefined

async function tryLoadNodePty(): Promise<NodePtyModule | null> {
  if (cachedNodePtyPromise !== undefined) return cachedNodePtyPromise
  cachedNodePtyPromise = (async (): Promise<NodePtyModule | null> => {
    const pkgName = 'node-pty'
    try {
      const loaded: unknown = await import(pkgName)
      if (isNodePtyModule(loaded)) return loaded
      const def = (loaded as { readonly default?: unknown }).default
      if (isNodePtyModule(def)) return def
    } catch (_err) {
      // Fallback: probe hoisted pnpm node-pty relative to workspace root if running unlinked via tsx.
    }
    try {
      const here = dirname(fileURLToPath(import.meta.url))
      const candidates = [
        resolve(here, '../../../node_modules/.pnpm/node_modules/node-pty/lib/index.js'),
        resolve(here, '../../node_modules/node-pty/lib/index.js'),
      ]
      for (const candidate of candidates) {
        if (!existsSync(candidate)) continue
        const loaded: unknown = await import(pathToFileURL(candidate).href)
        if (isNodePtyModule(loaded)) return loaded
        const def = (loaded as { readonly default?: unknown }).default
        if (isNodePtyModule(def)) return def
      }
    } catch (_err) {
      // Fall back cleanly to pipe-backed interactive process bridge.
    }
    return null
  })()
  return cachedNodePtyPromise
}

function spawnPipeFallbackProcess(
  shell: string,
  args: readonly string[],
  cwd: string,
  env: Record<string, string>,
): PtyProcessHandle {
  const child: ChildProcess = spawnChild(shell, [...args], {
    cwd,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  const dataListeners: ((chunk: Buffer) => void)[] = []
  const exitListeners: ((info: { readonly exitCode: number | null; readonly signal: number | string | null }) => void)[] = []

  const emitData = (chunk: Buffer): void => {
    for (const listener of dataListeners) listener(chunk)
  }
  child.stdout?.on('data', (chunk: Buffer) => {
    emitData(chunk)
  })
  child.stderr?.on('data', (chunk: Buffer) => {
    emitData(chunk)
  })
  child.on('exit', (code: number | null, signal: NodeJS.Signals | null) => {
    for (const listener of exitListeners) {
      listener({ exitCode: code, signal })
    }
  })

  return {
    pid: child.pid ?? -1,
    backend: 'pipe-fallback',
    write(data: Buffer): void {
      if (child.stdin !== null && !child.stdin.destroyed) {
        child.stdin.write(data)
      }
    },
    resize(_cols: number, _rows: number): void {
      // Pipe fallback tracks dimensions in session metadata without TIOCSWINSZ.
    },
    kill(signal?: string): void {
      child.kill((signal as NodeJS.Signals | undefined) ?? 'SIGTERM')
    },
    onData(cb: (chunk: Buffer) => void): void {
      dataListeners.push(cb)
    },
    onExit(cb: (info: { readonly exitCode: number | null; readonly signal: number | string | null }) => void): void {
      exitListeners.push(cb)
    },
  }
}

async function spawnPtyBackend(
  shell: string,
  args: readonly string[],
  cwd: string,
  cols: number,
  rows: number,
  env: Record<string, string>,
): Promise<PtyProcessHandle> {
  const nodePty = await tryLoadNodePty()
  if (nodePty !== null) {
    try {
      const ptyProc = nodePty.spawn(shell, [...args], {
        name: 'xterm-256color',
        cols,
        rows,
        cwd,
        env,
      })
      return {
        pid: ptyProc.pid,
        backend: 'node-pty',
        write(data: Buffer): void {
          ptyProc.write(data.toString('utf8'))
        },
        resize(nextCols: number, nextRows: number): void {
          try {
            ptyProc.resize(nextCols, nextRows)
          } catch (_resizeErr) {
            // Ignore resize races after exit.
          }
        },
        kill(signal?: string): void {
          try {
            ptyProc.kill(signal)
          } catch (_killErr) {
            // Already exited.
          }
        },
        onData(cb: (chunk: Buffer) => void): void {
          ptyProc.onData((str) => {
            cb(Buffer.from(str, 'utf8'))
          })
        },
        onExit(cb: (info: { readonly exitCode: number | null; readonly signal: number | string | null }) => void): void {
          ptyProc.onExit((evt) => {
            cb({ exitCode: evt.exitCode, signal: evt.signal ?? null })
          })
        },
      }
    } catch (_spawnErr) {
      // Fall back to pipe process when node-pty native helper cannot spawn on this host.
    }
  }
  return spawnPipeFallbackProcess(shell, args, cwd, env)
}

interface AttachedClientState {
  readonly socket: Socket
  creditBytes: number
  pendingOutput: Buffer[]
}

interface ManagedPtySession {
  readonly ptyId: string
  readonly sessionIdHash: number
  readonly proc: PtyProcessHandle
  readonly cwd: string
  readonly shell: string
  cols: number
  rows: number
  alive: boolean
  exitCode: number | null
  signal: number | string | null
  readonly createdAtMs: number
  scrollback: Buffer
  readonly clients: Map<Socket, AttachedClientState>
}

function encodeControlPacket(payload: PtyControlResponse): Buffer {
  const jsonBytes = Buffer.from(JSON.stringify(payload), 'utf8')
  const tagged = Buffer.allocUnsafe(1 + jsonBytes.byteLength)
  tagged[0] = PTY_IPC_TAG_CONTROL
  jsonBytes.copy(tagged, 1)
  return encodeLengthPrefixed(tagged)
}

function encodeV10Packet(v10Bytes: Uint8Array): Buffer {
  const tagged = Buffer.allocUnsafe(1 + v10Bytes.byteLength)
  tagged[0] = PTY_IPC_TAG_V10_FRAME
  tagged.set(v10Bytes, 1)
  return encodeLengthPrefixed(tagged)
}

async function isUnixSocketReachable(socketPath: string): Promise<boolean> {
  return new Promise<boolean>((resolvePromise) => {
    const probe = createConnection(socketPath)
    const done = (alive: boolean): void => {
      probe.destroy()
      resolvePromise(alive)
    }
    probe.once('connect', () => {
      done(true)
    })
    probe.once('error', () => {
      done(false)
    })
  })
}

/** Options for constructing {@link PtyHostServer}. */
export interface PtyHostServerOptions {
  /** Profile directory owning `<profileDir>/pty/pty-v10.sock`. */
  readonly profileDir: string
  /** Maximum ring-buffer scrollback retained per session in bytes (defaults to 1 MiB). */
  readonly scrollbackLimitBytes?: number
}

/**
 * Detached `dshd-pty` v10 process-pool host managing persistent PTY sessions
 * across `dshd-core` crashes and restarts.
 */
export class PtyHostServer {
  readonly #profileDir: string
  readonly #socketPath: string
  readonly #pidPath: string
  readonly #ptyDir: string
  readonly #scrollbackLimitBytes: number
  readonly #sessions = new Map<string, ManagedPtySession>()
  readonly #socketHashMap = new Map<Socket, Map<number, string>>()
  #server: Server | null = null
  #closed = false

  /**
   * Create a new {@link PtyHostServer}.
   * @param options - Profile directory and optional scrollback buffer bound.
   */
  constructor(options: PtyHostServerOptions) {
    const paths = resolveProfilePaths(options.profileDir)
    this.#profileDir = paths.profileDir
    this.#ptyDir = paths.ptyDir
    this.#socketPath = paths.ptySocketPath
    this.#pidPath = paths.ptyPidPath
    this.#scrollbackLimitBytes = Math.max(4096, options.scrollbackLimitBytes ?? DEFAULT_SCROLLBACK_LIMIT_BYTES)
  }

  /** Absolute path to the `0600` Unix domain socket (`pty-v10.sock`). */
  get socketPath(): string {
    return this.#socketPath
  }

  /** Absolute path to the published PID file (`pty-v10.pid`). */
  get pidPath(): string {
    return this.#pidPath
  }

  /**
   * Start listening on `<profileDir>/pty/pty-v10.sock` (`chmod 0o600`) and publish `pty-v10.pid`.
   * @returns Promise resolving once the socket is bound and accepting clients.
   */
  async start(): Promise<void> {
    await ensureSecureDir(this.#profileDir, 0o700)
    await ensureSecureDir(this.#ptyDir, 0o700)

    if (existsSync(this.#socketPath)) {
      const alive = await isUnixSocketReachable(this.#socketPath)
      if (alive) {
        throw new Error(`dshd-pty is already listening on ${this.#socketPath}`)
      }
      await unlink(this.#socketPath).catch(() => undefined)
    }

    const server = createServer((socket) => {
      this.#handleConnection(socket)
    })
    this.#server = server

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(this.#socketPath, () => {
        server.off('error', rejectListen)
        resolveListen()
      })
    })

    await chmod(this.#socketPath, 0o600)
    await publishOwnedFile(
      this.#pidPath,
      `${JSON.stringify({
        pid: process.pid,
        profileDir: this.#profileDir,
        socketPath: this.#socketPath,
        protocolVersion: PTY_V10_PROTOCOL_VERSION,
        startedAtMs: Date.now(),
      }, null, 2)}\n`,
      0o600,
    )
  }

  /**
   * Gracefully shut down the PTY host server, killing managed child shells and cleaning socket/pid files.
   * @returns Promise resolving once closed.
   */
  async stop(): Promise<void> {
    if (this.#closed) return
    this.#closed = true

    for (const session of this.#sessions.values()) {
      if (session.alive) {
        session.proc.kill('SIGTERM')
      }
      for (const client of session.clients.keys()) {
        client.destroy()
      }
      session.clients.clear()
    }
    this.#sessions.clear()
    this.#socketHashMap.clear()

    const srv = this.#server
    this.#server = null
    if (srv !== null) {
      await new Promise<void>((resolveClose) => {
        srv.close(() => {
          resolveClose()
        })
      })
    }
    await unlink(this.#socketPath).catch(() => undefined)
    await unlink(this.#pidPath).catch(() => undefined)
  }

  #handleConnection(socket: Socket): void {
    const decoder = new LengthPrefixedFrameDecoder()
    const hashMap = new Map<number, string>()
    this.#socketHashMap.set(socket, hashMap)

    socket.on('data', (chunk: Buffer) => {
      let frames: Uint8Array[]
      try {
        frames = decoder.push(chunk)
      } catch (_decodeErr) {
        socket.destroy()
        return
      }
      for (const frame of frames) {
        void this.#dispatchClientFrame(socket, hashMap, frame)
      }
    })

    const detachAll = (): void => {
      this.#socketHashMap.delete(socket)
      for (const session of this.#sessions.values()) {
        session.clients.delete(socket)
      }
    }

    socket.on('close', detachAll)
    socket.on('error', detachAll)
  }

  async #dispatchClientFrame(
    socket: Socket,
    hashMap: Map<number, string>,
    rawFrame: Uint8Array,
  ): Promise<void> {
    if (rawFrame.byteLength < 2) return
    const tag = rawFrame[0]
    const body = rawFrame.subarray(1)

    if (tag === PTY_IPC_TAG_CONTROL) {
      let req: PtyControlRequest
      try {
        req = JSON.parse(Buffer.from(body).toString('utf8')) as PtyControlRequest
      } catch (_err) {
        return
      }
      await this.#handleControlRequest(socket, hashMap, req)
      return
    }

    if (tag === PTY_IPC_TAG_V10_FRAME) {
      let v10: ReturnType<typeof decodePtyV10Frame>
      try {
        v10 = decodePtyV10Frame(body)
      } catch (_err) {
        return
      }
      this.#handleV10Frame(socket, hashMap, v10)
    }
  }

  #handleV10Frame(
    socket: Socket,
    hashMap: Map<number, string>,
    frame: ReturnType<typeof decodePtyV10Frame>,
  ): void {
    if (frame.kind === PTY_V10_FRAME_KINDS.PING) {
      const pong = encodePtyV10Frame({
        kind: PTY_V10_FRAME_KINDS.PONG,
        sessionIdHash: frame.sessionIdHash,
        payload: frame.payload,
      })
      if (!socket.destroyed) socket.write(encodeV10Packet(pong))
      return
    }

    const ptyId = hashMap.get(frame.sessionIdHash)
    if (ptyId === undefined) return
    const session = this.#sessions.get(ptyId)
    if (session === undefined) return

    if (frame.kind === PTY_V10_FRAME_KINDS.STDIN) {
      if (session.alive) {
        session.proc.write(Buffer.from(frame.payload))
      }
      return
    }

    if (frame.kind === PTY_V10_FRAME_KINDS.RESIZE) {
      try {
        const parsed = JSON.parse(Buffer.from(frame.payload).toString('utf8')) as {
          readonly cols?: number
          readonly rows?: number
        }
        if (typeof parsed.cols === 'number' && typeof parsed.rows === 'number') {
          session.cols = Math.max(1, Math.floor(parsed.cols))
          session.rows = Math.max(1, Math.floor(parsed.rows))
          if (session.alive) session.proc.resize(session.cols, session.rows)
        }
      } catch (_err) {
        // Ignore malformed resize payload.
      }
      return
    }

    if (frame.kind === PTY_V10_FRAME_KINDS.CREDIT_GRANT) {
      const client = session.clients.get(socket)
      if (client === undefined) return
      let grantBytes = 0
      if (frame.payload.byteLength === 4) {
        grantBytes = Buffer.from(frame.payload).readUInt32BE(0)
      } else {
        try {
          const parsed = JSON.parse(Buffer.from(frame.payload).toString('utf8')) as { readonly bytes?: number }
          if (typeof parsed.bytes === 'number' && Number.isFinite(parsed.bytes)) {
            grantBytes = Math.max(0, Math.floor(parsed.bytes))
          }
        } catch (_err) {
          grantBytes = 0
        }
      }
      if (grantBytes > 0) {
        client.creditBytes = Math.min(client.creditBytes + grantBytes, PTY_V10_CREDIT_WINDOW_BYTES * 4)
        this.#flushClientOutput(session, client)
      }
    }
  }

  async #handleControlRequest(
    socket: Socket,
    hashMap: Map<number, string>,
    req: PtyControlRequest,
  ): Promise<void> {
    const reply = (ok: boolean, result?: unknown, error?: string): void => {
      if (socket.destroyed) return
      socket.write(encodeControlPacket({
        id: req.id,
        ok,
        ...(result !== undefined ? { result } : {}),
        ...(error !== undefined ? { error } : {}),
      }))
    }

    try {
      switch (req.op) {
        case 'ping': {
          reply(true, {
            pong: true,
            pid: process.pid,
            protocolVersion: PTY_V10_PROTOCOL_VERSION,
            sessions: this.#sessions.size,
          })
          return
        }
        case 'list': {
          reply(true, {
            sessions: Array.from(this.#sessions.values(), s => this.#toSessionInfo(s)),
          })
          return
        }
        case 'create': {
          const session = await this.#createSession(req)
          reply(true, { session: this.#toSessionInfo(session) })
          return
        }
        case 'attach': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session === undefined) {
            reply(false, undefined, `PTY session "${req.ptyId ?? ''}" not found.`)
            return
          }
          const initialCredit = Math.max(1024, req.initialCreditBytes ?? PTY_V10_CREDIT_WINDOW_BYTES)
          const clientState: AttachedClientState = {
            socket,
            creditBytes: initialCredit,
            pendingOutput: session.scrollback.byteLength > 0 ? [Buffer.from(session.scrollback)] : [],
          }
          session.clients.set(socket, clientState)
          hashMap.set(session.sessionIdHash, session.ptyId)

          reply(true, {
            session: this.#toSessionInfo(session),
            protocolVersion: PTY_V10_PROTOCOL_VERSION,
            scrollbackBytes: session.scrollback.byteLength,
          })

          // Flush scrollback immediately over PTY v10 binary frames respecting credit window.
          this.#flushClientOutput(session, clientState)
          if (!session.alive) {
            this.#sendExitFrame(session, socket)
          }
          return
        }
        case 'detach': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session !== undefined) {
            session.clients.delete(socket)
            hashMap.delete(session.sessionIdHash)
          }
          reply(true, { detached: true })
          return
        }
        case 'resize': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session === undefined) {
            reply(false, undefined, `PTY session "${req.ptyId ?? ''}" not found.`)
            return
          }
          const cols = Math.max(1, Math.floor(req.cols ?? session.cols))
          const rows = Math.max(1, Math.floor(req.rows ?? session.rows))
          session.cols = cols
          session.rows = rows
          if (session.alive) session.proc.resize(cols, rows)
          reply(true, { session: this.#toSessionInfo(session) })
          return
        }
        case 'write': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session === undefined) {
            reply(false, undefined, `PTY session "${req.ptyId ?? ''}" not found.`)
            return
          }
          if (!session.alive) {
            reply(false, undefined, `PTY session "${session.ptyId}" has already exited.`)
            return
          }
          const bytes = req.encoding === 'base64'
            ? Buffer.from(req.data ?? '', 'base64')
            : Buffer.from(req.data ?? '', 'utf8')
          session.proc.write(bytes)
          reply(true, { writtenBytes: bytes.byteLength })
          return
        }
        case 'kill': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session === undefined) {
            reply(false, undefined, `PTY session "${req.ptyId ?? ''}" not found.`)
            return
          }
          if (session.alive) {
            session.proc.kill(req.signal ?? 'SIGTERM')
          }
          reply(true, { killed: true, ptyId: session.ptyId })
          return
        }
        case 'snapshot': {
          const session = req.ptyId !== undefined ? this.#sessions.get(req.ptyId) : undefined
          if (session === undefined) {
            reply(false, undefined, `PTY session "${req.ptyId ?? ''}" not found.`)
            return
          }
          reply(true, {
            session: this.#toSessionInfo(session),
            scrollback: session.scrollback.toString('utf8'),
          })
          return
        }
        case 'shutdown': {
          reply(true, { shuttingDown: true })
          setTimeout(() => {
            void this.stop()
          }, 20)
          return
        }
        default: {
          reply(false, undefined, `Unsupported PTY control op "${String(req.op)}".`)
        }
      }
    } catch (error: unknown) {
      reply(false, undefined, error instanceof Error ? error.message : String(error))
    }
  }

  async #createSession(req: PtyControlRequest): Promise<ManagedPtySession> {
    const cwd = req.cwd !== undefined && req.cwd.length > 0 ? resolve(req.cwd) : process.cwd()
    const defaultShell = process.platform === 'win32'
      ? (process.env['COMSPEC'] ?? 'cmd.exe')
      : (process.env['SHELL'] ?? '/bin/sh')
    const shell = req.shell !== undefined && req.shell.length > 0 ? req.shell : defaultShell
    const args = req.args ?? []
    const cols = Math.max(1, Math.floor(req.cols ?? 80))
    const rows = Math.max(1, Math.floor(req.rows ?? 24))

    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && k !== 'NMEM_AGENT_ID' && k !== 'DSH_JOIN_TOKEN' && k !== 'ELECTRON_RUN_AS_NODE') {
        env[k] = v
      }
    }
    if (req.env !== undefined) {
      for (const [k, v] of Object.entries(req.env)) {
        if (k !== 'DSH_JOIN_TOKEN' && k !== 'ELECTRON_RUN_AS_NODE') {
          env[k] = v
        }
      }
    }
    env['TERM'] = env['TERM'] ?? 'xterm-256color'

    const proc = await spawnPtyBackend(shell, args, cwd, cols, rows, env)
    const ptyId = `pty_${randomBytes(8).toString('hex')}`
    const sessionIdHash = hashPtySessionId(ptyId)

    const session: ManagedPtySession = {
      ptyId,
      sessionIdHash,
      proc,
      cwd,
      shell,
      cols,
      rows,
      alive: true,
      exitCode: null,
      signal: null,
      createdAtMs: Date.now(),
      scrollback: Buffer.alloc(0),
      clients: new Map(),
    }
    this.#sessions.set(ptyId, session)

    proc.onData((chunk) => {
      if (chunk.byteLength === 0) return
      this.#appendScrollback(session, chunk)
      for (const client of session.clients.values()) {
        client.pendingOutput.push(chunk)
        this.#flushClientOutput(session, client)
      }
    })

    proc.onExit((info) => {
      session.alive = false
      session.exitCode = info.exitCode
      session.signal = info.signal
      for (const client of session.clients.values()) {
        this.#flushClientOutput(session, client)
        this.#sendExitFrame(session, client.socket)
      }
    })

    return session
  }

  #appendScrollback(session: ManagedPtySession, chunk: Buffer): void {
    const combined = Buffer.concat([session.scrollback, chunk])
    if (combined.byteLength > this.#scrollbackLimitBytes) {
      session.scrollback = combined.subarray(combined.byteLength - this.#scrollbackLimitBytes)
    } else {
      session.scrollback = combined
    }
  }

  #flushClientOutput(session: ManagedPtySession, client: AttachedClientState): void {
    if (client.socket.destroyed) return
    while (client.pendingOutput.length > 0 && client.creditBytes > 0) {
      const head = client.pendingOutput[0]
      if (head === undefined) break
      const budget = Math.min(client.creditBytes, DATA_CHUNK_MAX_BYTES)
      let slice: Buffer
      if (head.byteLength <= budget) {
        slice = head
        client.pendingOutput.shift()
      } else {
        slice = head.subarray(0, budget)
        client.pendingOutput[0] = head.subarray(budget)
      }
      client.creditBytes -= slice.byteLength
      const v10 = encodePtyV10Frame({
        kind: PTY_V10_FRAME_KINDS.DATA,
        sessionIdHash: session.sessionIdHash,
        payload: slice,
      })
      client.socket.write(encodeV10Packet(v10))
    }
  }

  #sendExitFrame(session: ManagedPtySession, socket: Socket): void {
    if (socket.destroyed) return
    const payload = Buffer.from(
      JSON.stringify({ exitCode: session.exitCode, signal: session.signal }),
      'utf8',
    )
    const v10 = encodePtyV10Frame({
      kind: PTY_V10_FRAME_KINDS.EXIT,
      sessionIdHash: session.sessionIdHash,
      payload,
    })
    socket.write(encodeV10Packet(v10))
  }

  #toSessionInfo(session: ManagedPtySession): PtySessionInfo {
    return {
      ptyId: session.ptyId,
      sessionIdHash: session.sessionIdHash,
      pid: session.proc.pid,
      cwd: session.cwd,
      shell: session.shell,
      cols: session.cols,
      rows: session.rows,
      alive: session.alive,
      exitCode: session.exitCode,
      signal: session.signal,
      createdAtMs: session.createdAtMs,
      backend: session.proc.backend,
      scrollbackBytes: session.scrollback.byteLength,
    }
  }
}

/**
 * Run the standalone `dshd-pty` host process until terminated via `SIGTERM` / `SIGINT` or `shutdown` RPC.
 * @param argv - CLI arguments (`--profile-dir <dir>`).
 * @returns Promise resolving when the host exits cleanly.
 */
export async function runPtyHostCli(argv: readonly string[]): Promise<void> {
  let profileDir: string | undefined
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if ((arg === '--profile-dir' || arg === '--data-dir') && argv[i + 1] !== undefined) {
      profileDir = argv[i + 1]
      i += 1
    }
  }
  const resolvedProfile = resolveProfileDir(profileDir)
  const server = new PtyHostServer({ profileDir: resolvedProfile })
  await server.start()

  await new Promise<void>((resolveExit) => {
    const shutdown = (): void => {
      void server.stop().finally(() => {
        resolveExit()
      })
    }
    process.once('SIGTERM', shutdown)
    process.once('SIGINT', shutdown)
  })
}

if (import.meta.main) {
  await runPtyHostCli(process.argv.slice(2))
}
