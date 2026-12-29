/**
 * Durable storage domain declaration for cross-origin browser UI preferences.
 * @module @deepseek-ai/dsh-host-client-preferences/spec
 */

import { defineDomain, domainTable } from '@deepseek-ai/dsh-storage-domain'
import { z } from 'zod'

/** One persisted client preference entry; `null` marks an explicit deletion tombstone. */
export const clientPreferenceRecordSchema = z.object({
  /** Raw serialized preference text, or `null` after an explicit delete. */
  value: z.string().nullable(),
  /** Last mutation timestamp in Unix epoch milliseconds. */
  updatedAt: z.number().int().nonnegative(),
  /** Optional Hub monotonic `serverRev` that last committed this key. */
  serverRev: z.number().int().nonnegative().optional(),
})

/** Stored record for one client preference key. */
export type ClientPreferenceRecord = z.infer<typeof clientPreferenceRecordSchema>

/** Persisted global state tracking the strictly monotonic Hub preferences revision. */
export const clientPreferencesGlobalSchema = z.object({
  /** Strictly monotonic integer revision incremented on every accepted write. */
  serverRev: z.number().int().nonnegative(),
  /** Unix epoch milliseconds of the most recently accepted write (`0` before first write). */
  updatedAt: z.number().int().nonnegative(),
})

/** Stored global revision metadata for client preferences. */
export type ClientPreferencesGlobal = z.infer<typeof clientPreferencesGlobalSchema>

/** Durable KV domain holding owner-scoped client UI preferences and monotonic `serverRev`. */
export const clientPreferencesDomainSpec = defineDomain({
  name: 'client_preferences',
  version: 1,
  layout: 'single',
  compact: true,
  global: {
    schema: clientPreferencesGlobalSchema,
    initial: { serverRev: 0, updatedAt: 0 },
  },
  tables: {
    entries: domainTable<string, ClientPreferenceRecord>(clientPreferenceRecordSchema),
  },
})
