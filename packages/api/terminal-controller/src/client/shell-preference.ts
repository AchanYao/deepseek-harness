/** Host-synced shell preference; Host discovery decides whether the saved path is usable. */
import { readHostPreference, writeHostPreference } from '@deepseek-ai/dsh-client-store'

const KEY = 'dsh.terminal.shell'

/**
 * Read the saved shell preference.
 * @returns the last selected shell path, or null when storage is unavailable.
 */
export function preferredShell(): string | null {
  return readHostPreference(KEY)
}

/**
 * Remember the selected shell without making storage a startup dependency.
 * @param path - verified executable path offered by the Host.
 */
export function rememberShell(path: string): void {
  writeHostPreference(KEY, path)
}
