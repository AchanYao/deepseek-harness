/**
 * The ACP profile's command-line and stdin-lifetime provider. A successful
 * parse publishes {@link ACP_APP_STARTUP_SERVICE}; the ACP bridge waits for
 * that service, so help starts no transport.
 * @module @deepseek-ai/dsh-acp-app
 */

import { Command } from 'commander'
import type { Context } from '@deepseek-ai/cordis'
import { exitOnStdinEnd, parseCmdline } from '@deepseek-ai/dsh-cmdline'

/** Stable Cordis plugin name. */
export const name = 'acp-app-startup'

/** Launcher service required before this app can parse its invocation. */
export const inject = ['cmdlineArgs']

/** Service the ACP bridge row waits for before claiming stdio. */
export const ACP_APP_STARTUP_SERVICE = 'acpAppStartup'

/** Startup values published on {@link ACP_APP_STARTUP_SERVICE} once the invocation parses. */
export interface AcpAppStartupValues {
  /** Marker confirming the ACP invocation parsed without help or usage errors. */
  accepted: true
  /** Agent preset id selected for ACP sessions; absent uses the profile default or no preset. */
  preset?: string
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Parsed arguments of this ACP invocation. */
    acpAppStartup: AcpAppStartupValues
  }
}

/**
 * Build this app's command-line options and help.
 * @returns a fresh program for one invocation.
 */
function acpCommand(): Command {
  return new Command()
    .name('dsh --profile acp')
    .description('Serve automation clients over Agent Client Protocol stdio.')
    .helpOption('-h, --help', 'show this help')
    .option('--preset <id>', 'select a configured agent preset for ACP sessions')
    .addHelpText('after', `
Example:
  dsh --profile acp     serve ACP until the client disconnects
`)
}

/**
 * Accept an ACP profile invocation, publish readiness, and bind EOF to the
 * launcher's bounded shutdown.
 * @param ctx - plugin context carrying command-line and exit launcher values.
 */
export function apply(ctx: Context): void {
  const program = acpCommand()
  program.action(() => {
    const options = program.opts<{ preset?: string }>()
    if (options.preset !== undefined && options.preset.trim() === '') {
      program.error('error: --preset requires a non-empty preset id')
    }
    const preset = options.preset?.trim()
    exitOnStdinEnd(ctx, 'acp-app.stdin')
    ctx.provide(ACP_APP_STARTUP_SERVICE, {
      accepted: true,
      ...preset === undefined ? {} : { preset },
    } satisfies AcpAppStartupValues)
  })
  parseCmdline(ctx, program)
}
