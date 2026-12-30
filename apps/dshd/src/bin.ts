#!/usr/bin/env node
/**
 * Executable CLI entrypoint for standalone `dshd`.
 *
 * @module @deepseek-ai/dsh-dshd/bin
 */

import { runDshdCli } from './cli.ts'

if (import.meta.main) {
  process.exitCode = await runDshdCli(process.argv.slice(2))
}
