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
})

/** Stored record for one client preference key. */
export type ClientPreferenceRecord = z.infer<typeof clientPreferenceRecordSchema>

/** Durable KV domain holding owner-scoped client UI preferences. */
export const clientPreferencesDomainSpec = defineDomain({
  name: 'client_preferences',
  version: 1,
  layout: 'single',
  compact: true,
  tables: {
    entries: domainTable<string, ClientPreferenceRecord>(clientPreferenceRecordSchema),
  },
})
