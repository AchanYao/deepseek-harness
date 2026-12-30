/**
 * Programmatic entry for `@deepseek-ai/dsh-relay` — standalone zero-DB stateless
 * blind E2EE WebSocket relay (`rt-*` preimage auth, Noise_NK forwarding, TCP backpressure,
 * and cgroup v2 OOM hysteresis eviction).
 *
 * @module @deepseek-ai/dsh-relay
 */

export {
  authenticateRelayUpgrade,
  extractRelayRouteIdFromPath,
  RELAY_AUTH_HEADER,
  RELAY_EPOCH_HEADER,
  RELAY_ROLE_HEADER,
  RELAY_WS_ROUTE_PREFIX,
  verifyStatelessRelayAuthorization,
} from './auth.ts'
export type {
  RelayAuthErrorCode,
  RelayAuthOptions,
  RelayAuthResult,
  RelayPeerRole,
} from './auth.ts'
export {
  CGROUP_V2_MEMORY_CURRENT_PATH,
  CGROUP_V2_MEMORY_MAX_PATH,
  DEFAULT_EVICT_HIGH_RATIO,
  DEFAULT_RECOVER_LOW_RATIO,
  RelayMemoryGuard,
  selectEvictionCandidate,
} from './memory-guard.ts'
export type {
  EvictionCandidate,
  MemoryPressureSnapshot,
  MemoryPressureSource,
  RelayMemoryGuardOptions,
} from './memory-guard.ts'
export {
  DEFAULT_HIGH_WATER_MARK_BYTES,
  DEFAULT_LOW_WATER_MARK_BYTES,
  DEFAULT_OOM_EVICTION_CLOSE_CODE,
  DshRelayServer,
  OVERLOAD_EVICTION_CLOSE_CODE,
  startRelayServer,
} from './server.ts'
export type {
  RelayHealthMetrics,
  RelayServerOptions,
} from './server.ts'
