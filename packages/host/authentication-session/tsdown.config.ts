import { globSync } from 'node:fs'
import { sep } from 'node:path'
import { clientBundle } from '../../client/tsdown.client.ts'

const compilerOutputs = '{js,js.map,d.ts,d.ts.map}'
const sources = globSync('**/*.{ts,tsx}', { cwd: new URL('src/', import.meta.url) })
const keep = sources.map(source => '!lib/types/' + source.split(sep).join('/').replace(/\.tsx?$/u, '.') + compilerOutputs)

export default clientBundle(import.meta.dirname, ['lib/types/index.js'], {
  hostPhase: true,
  lib: { clean: ['lib/types/**/*.' + compilerOutputs, ...keep] },
  companions: [
    {
      entry: ['lib/types/cli.js'],
      outDir: 'lib',
      format: ['esm'],
      platform: 'node',
      target: 'es2024',
      fixedExtension: false,
      dts: false,
      clean: false,
    },
    {
      entry: ['lib/types/core.js'],
      outDir: 'lib',
      format: ['esm'],
      platform: 'node',
      target: 'es2024',
      fixedExtension: false,
      dts: false,
      clean: false,
    },
  ],
})
