/** Browser calls to the Cloud Hub `/api/daemons` management routes. */

/** Online status values the hub list may return. */
export type MachineStatus = 'online' | 'offline' | 'draining' | 'pending_pairing' | 'revoked' | 'archived'

/** One machine row the page can render. */
export interface MachineRow {
  readonly machineId: string
  readonly label: string
  readonly status: string
  readonly platform: string
  readonly arch: string
  readonly daemonVersion: string
  readonly rttMs: number | undefined
  readonly hasPendingSas: boolean
  readonly sasShortCode: string | undefined
}

/** Issued join command plus when the token stops working. */
export interface IssuedJoin {
  readonly command: string
  readonly expiresAtMs: number | undefined
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function shellSingleQuote(value: string): string {
  const quote = '\''
  return quote + value.replaceAll(quote, `${quote}\\${quote}${quote}`) + quote
}

/**
 * Build a join command that reads the token from stdin so it stays out of the shell history.
 * @param token - one-time pairing token.
 * @returns shell command.
 */
export function joinCommandForToken(token: string): string {
  return `printf '%s\\n' ${shellSingleQuote(token)} | dsh daemon join --stdin-token`
}

async function readBody(response: Response): Promise<unknown> {
  return response.json().catch(() => ({}))
}

function errorMessage(data: unknown, status: number): string {
  if (isRecord(data) && typeof data['error'] === 'string' && data['error'].length > 0) return data['error']
  return `HTTP ${String(status)}`
}

async function request(path: string, init?: RequestInit): Promise<unknown> {
  const headers = new Headers(init?.headers)
  headers.set('accept', 'application/json')
  const response = await fetch(path, { ...init, credentials: 'same-origin', headers })
  const data = await readBody(response)
  if (!response.ok) throw new Error(errorMessage(data, response.status))
  return data
}

function readMachine(value: unknown, pendingSas: Record<string, unknown>): MachineRow | undefined {
  if (!isRecord(value) || typeof value['machineId'] !== 'string') return undefined
  const machineId = value['machineId']
  const pending = pendingSas[machineId]
  const hasPendingSas = isRecord(pending)
  const sasShortCode = hasPendingSas && typeof pending['sasShortCode'] === 'string' && pending['sasShortCode'].length > 0
    ? pending['sasShortCode']
    : undefined
  return {
    machineId,
    label: typeof value['label'] === 'string' && value['label'].length > 0 ? value['label'] : machineId,
    status: typeof value['status'] === 'string' ? value['status'] : 'offline',
    platform: typeof value['platform'] === 'string' ? value['platform'] : '',
    arch: typeof value['arch'] === 'string' ? value['arch'] : '',
    daemonVersion: typeof value['daemonVersion'] === 'string' ? value['daemonVersion'] : '',
    rttMs: typeof value['rttMs'] === 'number' && Number.isFinite(value['rttMs']) ? value['rttMs'] : undefined,
    hasPendingSas,
    sasShortCode,
  }
}

/**
 * Load paired machines and any pairing codes still waiting for confirmation.
 * @returns machine rows, pending codes included.
 */
export async function loadMachines(): Promise<readonly MachineRow[]> {
  const data = await request('/api/daemons/machines')
  if (!isRecord(data) || !Array.isArray(data['machines'])) return []
  const pendingSas = isRecord(data['pendingSas']) ? data['pendingSas'] : {}
  return data['machines'].flatMap((item) => {
    const row = readMachine(item, pendingSas)
    return row === undefined ? [] : [row]
  })
}

/**
 * Issue a persistent pairing token and return the command to run on the other computer.
 * @param suggestedName - optional display name.
 * @returns command and expiry.
 */
export async function issueJoinCommand(suggestedName: string): Promise<IssuedJoin> {
  const trimmed = suggestedName.trim()
  const data = await request('/api/daemons/tokens', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      kind: 'persistent',
      requireTerminalFingerprintConfirm: true,
      ...(trimmed.length > 0 ? { suggestedName: trimmed } : {}),
    }),
  })
  if (!isRecord(data) || typeof data['token'] !== 'string' || data['token'].length === 0) {
    throw new Error('HTTP 201')
  }
  return {
    command: joinCommandForToken(data['token']),
    expiresAtMs: typeof data['expiresAtMs'] === 'number' ? data['expiresAtMs'] : undefined,
  }
}

/**
 * Confirm a pending pairing code.
 * @param machineId - machine to confirm.
 * @param sasShortCode - 64-bit 4x4 hex code shown for that machine.
 */
export async function confirmSas(machineId: string, sasShortCode: string): Promise<void> {
  await request(`/api/daemons/machines/${encodeURIComponent(machineId)}/confirm-sas`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sasShortCode }),
  })
}

/**
 * Reject a pending pairing or unpair a machine.
 * @param machineId - machine to revoke.
 * @param reason - operator-facing reason stored by the hub.
 */
export async function unpairMachine(machineId: string, reason: string): Promise<void> {
  await request(`/api/daemons/machines/${encodeURIComponent(machineId)}/revoke`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ reason }),
  })
}
