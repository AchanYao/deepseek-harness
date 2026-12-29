import { defineConfig } from 'tsdown'

/**
 * Build standalone dshd runtime entrypoints.
 * Declarations come from `tsc -b` (dts: false), matching every package.
 */
export default defineConfig({
  entry: {
    index: 'lib/types/index.js',
    bin: 'lib/types/bin.js',
    'pty-host': 'lib/types/pty-host.js',
  },
  outDir: 'lib',
  format: ['esm'],
  platform: 'node',
  target: 'es2024',
  fixedExtension: false,
  dts: false,
  clean: ['lib/*.js'],
})
