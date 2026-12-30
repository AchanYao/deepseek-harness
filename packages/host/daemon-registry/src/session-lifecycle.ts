/**
 * Core Seam #3 (`ctx.sessionLifecycle`): unified session lifecycle publisher, query surface,
 * and structured lifecycle event stream (`created`, `turn_started`, `turn_finished`, `idle`,
 * `disposed`, `machine_rebound`, `queued_machine_offline`).
 *
 * @module @deepseek-ai/dsh-daemon-registry/session-lifecycle
 */

import { Service, type Context } from '@deepseek-ai/cordis'
import type {
  CoreDisposer,
  CoreSessionLifecycleRecord,
  CoreSessionLifecycleService,
  CoreSessionLifecycleStatus,
  MachineId,
} from '@deepseek-ai/dsh-daemon-protocol'

/** Alias matching the Hub `SessionLifecycleService` seam contract. */
export type SessionLifecycleService = CoreSessionLifecycleService

/** Structured session lifecycle event categories emitted across Hub plugins. */
export type SessionLifecycleEventKind =
  | 'created'
  | 'turn_started'
  | 'turn_finished'
  | 'idle'
  | 'disposed'
  | 'machine_rebound'
  | 'queued_machine_offline'

/** Structured lifecycle event payload delivered to {@link SessionLifecycleHostService.onEvent} listeners. */
export interface SessionLifecycleEvent {
  /** Lifecycle transition event category. */
  readonly kind: SessionLifecycleEventKind
  /** Session identifier associated with this event. */
  readonly sessionId: string
  /** Event timestamp in Unix milliseconds. */
  readonly tsMs: number
  /** Current bound remote machine identifier, if any. */
  readonly machineId?: MachineId
  /** Previous bound machine identifier when `kind === 'machine_rebound'`. */
  readonly previousMachineId?: MachineId
  /** Optional turn identifier for `turn_started` / `turn_finished`. */
  readonly turnId?: string
  /** Optional human- or machine-readable detail reason. */
  readonly reason?: string
}

/** Input accepted by {@link SessionLifecycleHostService.emitEvent} (`tsMs` defaults to current time). */
export type SessionLifecycleEventInput = Omit<SessionLifecycleEvent, 'tsMs'> & {
  /** Optional explicit Unix timestamp in milliseconds (defaults to `Date.now()`). */
  readonly tsMs?: number
}

const DEFAULT_MAX_HISTORY = 256

/**
 * Standalone session lifecycle state store and structured event emitter backing `ctx.sessionLifecycle`.
 */
export class SessionLifecycleHostService implements CoreSessionLifecycleService {
  private readonly records = new Map<string, CoreSessionLifecycleRecord>()
  private readonly stateListeners = new Set<(record: CoreSessionLifecycleRecord) => void>()
  private readonly eventListeners = new Set<(event: SessionLifecycleEvent) => void>()
  private readonly history: SessionLifecycleEvent[] = []
  private readonly maxHistory: number
  private readonly now: () => number

  /**
   * Create a standalone {@link SessionLifecycleHostService}.
   * @param options - Optional clock and event history retention bound.
   */
  constructor(options: { readonly now?: () => number; readonly maxHistory?: number } = {}) {
    this.now = options.now ?? (() => Date.now())
    this.maxHistory = options.maxHistory ?? DEFAULT_MAX_HISTORY
  }

  /**
   * Read the current lifecycle status record for a session.
   * @param sessionId - Target session identifier.
   * @returns Current lifecycle record, or `undefined` if unknown/disposed.
   */
  getState(sessionId: string): CoreSessionLifecycleRecord | undefined {
    return this.records.get(sessionId)
  }

  /**
   * Publish a committed session lifecycle status transition and notify subscribers.
   * @param sessionId - Target session identifier.
   * @param status - Authoritative lifecycle status.
   * @param metadata - Optional bound `machineId` and transition reason.
   * @returns Newly committed {@link CoreSessionLifecycleRecord}.
   */
  publishTransition(
    sessionId: string,
    status: CoreSessionLifecycleStatus,
    metadata?: { readonly machineId?: MachineId; readonly reason?: string },
  ): CoreSessionLifecycleRecord {
    const previous = this.records.get(sessionId)
    const machineId = metadata?.machineId ?? previous?.machineId
    const record: CoreSessionLifecycleRecord = {
      sessionId,
      status,
      ...(machineId !== undefined ? { machineId } : {}),
      ...(metadata?.reason !== undefined ? { reason: metadata.reason } : {}),
      updatedAtMs: this.now(),
    }
    this.records.set(sessionId, record)
    for (const listener of [...this.stateListeners]) {
      listener(record)
    }
    return record
  }

  /**
   * List all tracked sessions currently in a specific lifecycle status.
   * @param status - Lifecycle status filter.
   * @returns Matching lifecycle records.
   */
  listByStatus(status: CoreSessionLifecycleStatus): readonly CoreSessionLifecycleRecord[] {
    const matched: CoreSessionLifecycleRecord[] = []
    for (const record of this.records.values()) {
      if (record.status === status) matched.push(record)
    }
    return matched
  }

  /**
   * Subscribe to committed {@link CoreSessionLifecycleRecord} transitions.
   * @param listener - Callback invoked on every status transition.
   * @returns Synchronous unsubscribe disposer.
   */
  subscribe(listener: (record: CoreSessionLifecycleRecord) => void): CoreDisposer {
    this.stateListeners.add(listener)
    return () => {
      this.stateListeners.delete(listener)
    }
  }

  /**
   * Emit a structured {@link SessionLifecycleEvent}, updating the session's authoritative
   * status record when applicable and notifying all event listeners.
   * @param input - Structured lifecycle event fields.
   * @returns Emitted event snapshot with populated `tsMs`.
   */
  emitEvent(input: SessionLifecycleEventInput): SessionLifecycleEvent {
    const event: SessionLifecycleEvent = {
      ...input,
      tsMs: input.tsMs ?? this.now(),
    }

    if (event.kind === 'created' || event.kind === 'idle') {
      this.publishTransition(event.sessionId, 'idle', {
        ...(event.machineId !== undefined ? { machineId: event.machineId } : {}),
        ...(event.reason !== undefined ? { reason: event.reason } : {}),
      })
    } else if (event.kind === 'turn_started') {
      this.publishTransition(event.sessionId, 'running', {
        ...(event.machineId !== undefined ? { machineId: event.machineId } : {}),
        ...(event.reason !== undefined ? { reason: event.reason } : {}),
      })
    } else if (event.kind === 'turn_finished') {
      this.publishTransition(event.sessionId, 'ready', {
        ...(event.machineId !== undefined ? { machineId: event.machineId } : {}),
        ...(event.reason !== undefined ? { reason: event.reason } : {}),
      })
    } else if (event.kind === 'queued_machine_offline') {
      this.publishTransition(event.sessionId, 'queued_machine_offline', {
        ...(event.machineId !== undefined ? { machineId: event.machineId } : {}),
        ...(event.reason !== undefined ? { reason: event.reason } : {}),
      })
    } else if (event.kind === 'machine_rebound') {
      const current = this.records.get(event.sessionId)
      const nextStatus: CoreSessionLifecycleStatus = current?.status ?? 'idle'
      const record: CoreSessionLifecycleRecord = {
        sessionId: event.sessionId,
        status: nextStatus,
        ...(event.machineId !== undefined ? { machineId: event.machineId } : {}),
        ...(event.reason !== undefined ? { reason: event.reason } : {}),
        updatedAtMs: event.tsMs,
      }
      this.records.set(event.sessionId, record)
      for (const listener of [...this.stateListeners]) {
        listener(record)
      }
    } else {
      // event.kind === 'disposed'
      this.records.delete(event.sessionId)
    }

    this.history.push(event)
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory)
    }
    for (const listener of [...this.eventListeners]) {
      listener(event)
    }
    return event
  }

  /**
   * Subscribe to structured {@link SessionLifecycleEvent} emissions.
   * @param listener - Callback receiving every emitted lifecycle event.
   * @returns Synchronous unsubscribe disposer.
   */
  onEvent(listener: (event: SessionLifecycleEvent) => void): CoreDisposer {
    this.eventListeners.add(listener)
    return () => {
      this.eventListeners.delete(listener)
    }
  }

  /**
   * Read recent lifecycle events, optionally filtered to a single session.
   * @param sessionId - Optional session identifier filter.
   * @returns Bounded snapshot of matching lifecycle events in emission order.
   */
  getEvents(sessionId?: string): readonly SessionLifecycleEvent[] {
    if (sessionId === undefined) return [...this.history]
    return this.history.filter(event => event.sessionId === sessionId)
  }
}

/** Cordis service wrapper installing {@link SessionLifecycleHostService} as `ctx.sessionLifecycle`. */
export class CordisSessionLifecycleService extends Service implements CoreSessionLifecycleService {
  private readonly inner: SessionLifecycleHostService

  /**
   * Create and register `ctx.sessionLifecycle` on a Cordis context.
   * @param ctx - Cordis context owning the service lifecycle.
   */
  constructor(ctx: Context) {
    super(ctx, 'sessionLifecycle')
    this.inner = new SessionLifecycleHostService()
  }

  /**
   * Access the underlying standalone {@link SessionLifecycleHostService}.
   * @returns Underlying lifecycle service instance.
   */
  get host(): SessionLifecycleHostService {
    return this.inner
  }

  getState(sessionId: string): CoreSessionLifecycleRecord | undefined {
    return this.inner.getState(sessionId)
  }

  publishTransition(
    sessionId: string,
    status: CoreSessionLifecycleStatus,
    metadata?: { readonly machineId?: MachineId; readonly reason?: string },
  ): CoreSessionLifecycleRecord {
    return this.inner.publishTransition(sessionId, status, metadata)
  }

  listByStatus(status: CoreSessionLifecycleStatus): readonly CoreSessionLifecycleRecord[] {
    return this.inner.listByStatus(status)
  }

  subscribe(listener: (record: CoreSessionLifecycleRecord) => void): CoreDisposer {
    return this.inner.subscribe(listener)
  }

  /**
   * Emit a structured {@link SessionLifecycleEvent}.
   * @param input - Structured lifecycle event payload.
   * @returns Emitted event snapshot.
   */
  emitEvent(input: SessionLifecycleEventInput): SessionLifecycleEvent {
    return this.inner.emitEvent(input)
  }

  /**
   * Subscribe to structured {@link SessionLifecycleEvent} notifications.
   * @param listener - Callback receiving every emitted lifecycle event.
   * @returns Synchronous unsubscribe disposer.
   */
  onEvent(listener: (event: SessionLifecycleEvent) => void): CoreDisposer {
    return this.inner.onEvent(listener)
  }

  /**
   * Read recent lifecycle events, optionally filtered to one session.
   * @param sessionId - Optional session identifier filter.
   * @returns Snapshot of matching lifecycle events.
   */
  getEvents(sessionId?: string): readonly SessionLifecycleEvent[] {
    return this.inner.getEvents(sessionId)
  }
}
