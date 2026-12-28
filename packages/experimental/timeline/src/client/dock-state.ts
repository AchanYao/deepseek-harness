/** Per-session open-state bridge between the timeline right-sidebar Panel and TaskDock. */
import { useSyncExternalStore } from 'react'

const openSessions = new Set<string>()
const listeners = new Map<string, Set<() => void>>()

function notify(sessionId: string): void {
  const subs = listeners.get(sessionId)
  if (subs === undefined) return
  for (const listener of subs) listener()
}

/**
 * Publish whether the timeline sidebar tab is currently visible for one session.
 * @param sessionId - Owning session identity.
 * @param open - Whether the timeline tab is expanded and visible in this session's sidebar.
 */
export function setTimelineDockOpen(sessionId: string, open: boolean): void {
  const prev = openSessions.has(sessionId)
  if (prev === open) return
  if (open) openSessions.add(sessionId)
  else openSessions.delete(sessionId)
  notify(sessionId)
}

/**
 * Observe whether this session's timeline sidebar tab is currently visible.
 * @param sessionId - Owning session identity.
 * @returns True while this session's own timeline panel is expanded and visible.
 */
export function useTimelineDockOpen(sessionId: string): boolean {
  return useSyncExternalStore(
    (listener) => {
      let subs = listeners.get(sessionId)
      if (subs === undefined) {
        subs = new Set()
        listeners.set(sessionId, subs)
      }
      subs.add(listener)
      return () => {
        subs.delete(listener)
        if (subs.size === 0) listeners.delete(sessionId)
      }
    },
    () => openSessions.has(sessionId),
    () => false,
  )
}
