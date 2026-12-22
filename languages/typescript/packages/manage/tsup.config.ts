import { defineConfig } from 'tsup'

export default defineConfig([
  {
    entry: ['src/index.ts', 'src/effect.ts'],
    format: ['cjs', 'esm'],
    sourcemap: true,
    dts: true,
    clean: true,
    // Both entries export the error classes. Splitting gives the CJS build one
    // shared copy, as the ESM build already has, so `instanceof` holds across
    // `@cipherstash/manage` and `@cipherstash/manage/effect`.
    splitting: true,
    target: 'es2022',
    tsconfig: './tsconfig.json',
    // `effect` stays external in both builds so an application that uses
    // Effect itself shares one copy with this package. Effect 4 is ESM-only;
    // the CJS build loads it with `require(esm)`, which every Node this
    // package supports (>=24) has.
    external: [/^effect($|\/)/],
  },
])
