import { defineConfig } from 'vitest/config'

// The suites that need no native build. This is the `test` script. Root
// `pnpm test` runs it on machines with no Rust toolchain. The suites that
// load the language adapter are named `*.binding.test.ts`, or are in
// `__tests__/addon`. They run from `test:addon` (vitest.addon.config.ts).
export default defineConfig({
  test: {
    include: ['__tests__/unit/**/*.test.ts', 'src/**/*.test.ts'],
    exclude: ['src/**/*.binding.test.ts'],
  },
})
