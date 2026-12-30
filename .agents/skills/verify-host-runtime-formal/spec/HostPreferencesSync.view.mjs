export const title = 'Cross-Tab HostPreferences Broadcast & PATCH Sync'

export const colors = {
  synced: 'teal',
  pending: 'blue',
  inflight: 'yellow',
  broken: 'pink',
}

const isQuiescent = v =>
  v.aPending === 'empty'
  && !v.aFlushing
  && !v.aDirtyWhileFlushing
  && v.bPending === 'empty'
  && !v.bFlushing
  && v.bcAtoB === 'empty'
  && v.bcBtoA === 'empty'
  && !v.aPageHidden

const isDiverged = v => isQuiescent(v) && (v.hostVal !== v.aVal || v.hostVal !== v.bVal)

export const state = v => {
  if (v.aStaleRetryOverwrite) return 'Broken: stale retry overwrote newer keyVersion'
  if (v.aLostWriteOnPagehide) return 'Broken: pagehide skipped keepalive during active flush'
  if (isDiverged(v)) return `Broken: quiescent divergence (host=${v.hostVal}, A=${v.aVal}, B=${v.bVal})`
  if (v.aPageHidden) return `Tab A unloaded (host=${v.hostVal})`
  if (v.aFlushing || v.bFlushing) return `PATCH in flight (host=${v.hostVal}, A=${v.aVal}, B=${v.bVal})`
  if (v.aPending !== 'empty' || v.bPending !== 'empty' || v.bcAtoB !== 'empty' || v.bcBtoA !== 'empty') {
    return `Pending sync (A=${v.aVal}, B=${v.bVal})`
  }
  return `Synced (${v.hostVal})`
}

export const group = v => {
  if (v.aStaleRetryOverwrite || v.aLostWriteOnPagehide || isDiverged(v)) return 'broken'
  if (v.aFlushing || v.bFlushing) return 'inflight'
  if (v.aPending !== 'empty' || v.bPending !== 'empty' || v.bcAtoB !== 'empty' || v.bcBtoA !== 'empty') {
    return 'pending'
  }
  return 'synced'
}

export const step = (action, _from, to) => {
  switch (action) {
    case 'TabAWriteV1': return 'Tab A writes k=v1 & posts BroadcastChannel'
    case 'TabASecondMutation': return 'Tab A writes k=v2 or removes k'
    case 'TabBWriteV2': return 'Tab B writes k=v2 & posts BroadcastChannel'
    case 'TabAReceiveBroadcast': return 'Tab A applies incoming broadcast (clears local pending)'
    case 'TabBReceiveBroadcast': return 'Tab B applies incoming broadcast (clears local pending)'
    case 'TabAStartFlush': return 'Tab A starts PATCH flush'
    case 'HostApplyTabAPatch':
      return 'Host applies Tab A PATCH in arrival order (no CAS)'
    case 'TabAFlushOk': return 'Tab A receives 200 OK & marks migrated'
    case 'TabAFlushFail5xx': return 'Tab A PATCH fails 5xx -> keyVersion-guarded requeue'
    case 'TabBStartFlush': return 'Tab B starts PATCH flush'
    case 'HostApplyTabBPatch': return 'Host applies Tab B PATCH in arrival order (no CAS)'
    case 'TabBFlushOk': return 'Tab B receives 200 OK'
    case 'TabAPagehide':
      return to.aLostWriteOnPagehide
        ? 'Tab A pagehide skips keepalive because flush is in flight'
        : 'Tab A pagehide sends keepalive PATCH'
    case 'Done': return null
    default: return action
  }
}
