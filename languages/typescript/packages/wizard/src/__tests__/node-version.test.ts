import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  MIN_NODE_MAJOR,
  meetsMinimumNode,
  nodeVersionError,
} from '../lib/node-version.js'

describe('wizard — Node.js version', () => {
  it('accepts the minimum major and later ones', () => {
    expect(meetsMinimumNode('24.0.0')).toBe(true)
    expect(meetsMinimumNode('24.11.1')).toBe(true)
    expect(meetsMinimumNode('26.1.0')).toBe(true)
  })

  it('refuses an earlier major', () => {
    expect(meetsMinimumNode('22.21.1')).toBe(false)
    expect(meetsMinimumNode('20.19.0')).toBe(false)
  })

  it('refuses a version it cannot read', () => {
    expect(meetsMinimumNode('')).toBe(false)
    expect(meetsMinimumNode('not-a-version')).toBe(false)
  })

  it('names the running version and the minimum when refusing', () => {
    expect(nodeVersionError('22.21.1')).toBe(
      `The CipherStash Wizard needs Node.js ${MIN_NODE_MAJOR} or later. This is Node.js 22.21.1.`,
    )
    expect(nodeVersionError('24.0.0')).toBeUndefined()
  })

  it('matches the engines floor in package.json', () => {
    const pkg = JSON.parse(
      readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
    ) as { engines: { node: string } }
    expect(pkg.engines.node, 'engines.node and MIN_NODE_MAJOR differ').toBe(
      `>=${MIN_NODE_MAJOR}`,
    )
  })
})
