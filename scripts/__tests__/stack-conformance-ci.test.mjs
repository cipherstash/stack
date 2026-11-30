import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  coreGoTests,
  goSelection as selectGoTests,
} from '../stack-conformance-selection.mjs'
import { REPO_ROOT } from './lib/repo-root.mjs'
import { readWorkflow } from './lib/workflows.mjs'

const readRepo = (path) => readFileSync(join(REPO_ROOT, path), 'utf8')
const conformanceScript = () =>
  readRepo('scripts/stack-conformance.sh').replace(/^\s*#.*$/gm, '')

function goSelection(script) {
  expect(script).toContain(
    'go_tests=$(node scripts/stack-conformance-selection.mjs)',
  )
  expect(script).toContain('go test -count=1 -v -run "$go_tests" ./encrypt')
  const result = spawnSync(
    process.execPath,
    ['scripts/stack-conformance-selection.mjs'],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    },
  )
  expect(result.status, result.stderr).toBe(0)
  return new RegExp(result.stdout.trim())
}

describe('shared Stack Encrypt conformance is required in CI', () => {
  it('the conformance task runs every profile that has both runners in both languages', () => {
    const script = readFileSync(
      join(REPO_ROOT, 'scripts/stack-conformance.sh'),
      'utf8',
    ).replace(/^\s*#.*$/gm, '')
    const commands = script.replace(/\\\r?\n\s*/g, ' ')
    expect(commands).toMatch(
      /STACK_CONFORMANCE_OUTPUT=[^\n]+go test[^\n]+"\$go_tests"/,
    )
    expect(commands).toMatch(
      /STACK_CONFORMANCE_INPUT=[^\n]+cargo nextest run[^\n]+--test conformance/,
    )
    expect(script).toMatch(/cargo nextest run[^\n]*--test conformance/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test declarations/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test runtime_conformance/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test read_conformance/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test context_conformance/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test plan_grammar/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test fixture_safety/)
    expect(script).toMatch(/cargo nextest run[^\n]*--test value_conformance/)
    expect(script).toMatch(
      /cargo nextest run[^\n]*--test query_refusal_conformance/,
    )
    expect(script).toMatch(
      /cargo nextest run[^\n]*--test raw_frame_conformance/,
    )
    expect(script).toMatch(/cargo nextest run[^\n]*--test binding_conformance/)
    const selected = goSelection(script)
    for (const test of coreGoTests) {
      expect(selected.test(test), test).toBe(true)
    }
  })

  it('the conformance task runs the single-value profile in Rust, which has no Go runner yet', () => {
    const script = conformanceScript()
    expect(script).toMatch(
      /cargo nextest run[^\n]*--test single_value_conformance/,
    )
    // When the Go runner is written, add it to `coreGoTests`, move the
    // assertion above into the test of both languages, and delete this one.
    const selected = goSelection(script)
    expect(coreGoTests.some((test) => /SingleValue/.test(test))).toBe(false)
    expect(selected.test('TestSingleValueConformance')).toBe(false)
    expect(readRepo('conformance/stack-encrypt/README.md')).toMatch(
      /single-value-v1\.cases\.json[^\n]*pending/,
    )
  })

  it('the conformance task runs the encrypted-record profile in Rust, which has no Go runner yet', () => {
    const script = conformanceScript()
    expect(script).toMatch(
      /cargo nextest run[^\n]*--test encrypted_record_conformance/,
    )
    // When the Go guest uses typed records, write its runner, add it to
    // `coreGoTests`, move the assertion above into the test of both
    // languages, and delete this one.
    const selected = goSelection(script)
    expect(coreGoTests.some((test) => /EncryptedRecord/.test(test))).toBe(false)
    expect(selected.test('TestEncryptedRecordConformance')).toBe(false)
    expect(readRepo('conformance/stack-encrypt/README.md')).toMatch(
      /record-encrypted-v1\.cases\.json[^\n]*pending/,
    )
  })

  it('selects exactly the core runners and indexed fixture tests', () => {
    const index = JSON.parse(
      readRepo('conformance/stack-encrypt/v1/fixture-enrollment.json'),
    )
    const expected = [
      ...new Set([
        ...coreGoTests,
        ...index.profiles.flatMap((p) =>
          p.requirements.flatMap((r) => r.go_tests),
        ),
      ]),
    ].sort()
    const selected = goSelection(conformanceScript())
    expect(selected.source).toBe(`^(${expected.join('|')})$`)
    for (const name of expected) {
      expect(selected.test(`${name}Extra`)).toBe(false)
      expect(selected.test(`Prefix${name}`)).toBe(false)
    }
    const extended = structuredClone(index)
    extended.profiles[0].requirements[0].go_tests.push(
      'TestNewFixtureRequirement',
    )
    expect(
      new RegExp(selectGoTests(extended)).test('TestNewFixtureRequirement'),
    ).toBe(true)
    extended.profiles[0].requirements[0].go_tests.push('Test.*')
    expect(() => selectGoTests(extended)).toThrow('Invalid Go test name')
  })

  it('enrolls existing fixture evidence without copying or dropping tests', () => {
    const index = JSON.parse(
      readRepo('conformance/stack-encrypt/v1/fixture-enrollment.json'),
    )
    expect(Object.keys(index).sort()).toEqual(['profiles', 'version'])
    expect(index.version).toBe(1)
    expect(index.profiles.map((profile) => profile.id).sort()).toEqual([
      'record-context-fields-v1',
      'record-query-operators-v1',
      'record-value-kinds-v1',
    ])
    const script = conformanceScript()
    const selected = goSelection(script)
    const contract = readRepo('conformance/stack-encrypt/fixture-contract.md')
    const requirements = new Set()
    for (const profile of index.profiles) {
      expect(Object.keys(profile).sort()).toEqual([
        'fixture',
        'go_source',
        'id',
        'requirements',
        'rust_binary',
      ])
      expect(profile.rust_binary).toMatch(/^[a-z_]+$/)
      expect(profile.fixture).toBe(
        `packages/stack-encrypt/tests/fixtures/${profile.rust_binary}.json`,
      )
      expect(JSON.parse(readRepo(profile.fixture))).toHaveProperty('plan')
      expect(profile.go_source).toMatch(
        /^languages\/golang\/encrypt\/\w+_test\.go$/,
      )
      const rust = readRepo(
        `packages/stack-encrypt/tests/${profile.rust_binary}.rs`,
      )
      const go = readRepo(profile.go_source)
      expect(rust).toContain(`${profile.rust_binary}.json`)
      expect(go).toContain(`${profile.rust_binary}.json`)
      expect(script).toMatch(
        new RegExp(
          `cargo nextest run[^\\n]*--test ${profile.rust_binary}(?: |$)`,
          'm',
        ),
      )
      expect(profile.requirements.length).toBeGreaterThan(0)
      expect(contract).toContain(profile.id)
      for (const requirement of profile.requirements) {
        expect(Object.keys(requirement).sort()).toEqual([
          'go_tests',
          'id',
          'rust_tests',
        ])
        expect(requirement.id).toMatch(/^(values|queries|contexts)\.[a-z-]+$/)
        expect(requirements.has(requirement.id), requirement.id).toBe(false)
        requirements.add(requirement.id)
        expect(contract).toContain(`\`${requirement.id}\``)
        expect(requirement.rust_tests.length).toBeGreaterThan(0)
        expect(requirement.go_tests.length).toBeGreaterThan(0)
        for (const test of requirement.rust_tests) {
          expect(test).toMatch(/^[a-z_]+$/)
          expect(rust).toMatch(
            new RegExp(`#\\[(?:tokio::)?test\\]\\s+(?:async )?fn ${test}\\(`),
          )
        }
        for (const test of requirement.go_tests) {
          expect(test).toMatch(/^Test\w+$/)
          expect(go).toContain(`func ${test}(t *testing.T)`)
          expect(selected.test(test), `${requirement.id}: ${test}`).toBe(true)
        }
      }
    }
    const documented = [
      ...contract.matchAll(/\| `((?:values|queries|contexts)\.[a-z-]+)` \|/g),
    ].map((match) => match[1])
    expect([...requirements].sort()).toEqual(documented.sort())
  })

  it.each(['STACK_CONFORMANCE_UPDATE', 'STACK_ENCRYPT_UPDATE_FIXTURES'])(
    'refuses %s before invoking either language or modifying fixtures',
    (variable) => {
      // Empty is still set: Rust's fixture writers use var_os().is_some().
      const result = spawnSync('bash', ['scripts/stack-conformance.sh'], {
        cwd: REPO_ROOT,
        env: { ...process.env, [variable]: '' },
        encoding: 'utf8',
      })
      expect(result.status).toBe(1)
      expect(result.stderr).toContain(
        'Conformance checks must not update frozen artifacts.',
      )
      expect(result.stdout).toBe('')
    },
  )

  it('runs both consumers when the corpus changes', () => {
    for (const file of ['tests-crates.yml', 'tests-golang.yml']) {
      const workflow = readWorkflow(`.github/workflows/${file}`)
      const triggers = workflow.on ?? workflow[true]
      for (const event of ['pull_request', 'push']) {
        expect(triggers[event].paths).toContain('conformance/stack-encrypt/**')
        expect(triggers[event].paths).toContain('packages/stack-encrypt/**')
      }
    }
  })

  it('requires the Go guest and runs fresh exchange after building it', () => {
    const workflow = readWorkflow('.github/workflows/tests-golang.yml')
    expect(workflow.env.STACK_CONFORMANCE_REQUIRED).toBe('1')
    const triggers = workflow.on ?? workflow[true]
    for (const event of ['pull_request', 'push']) {
      expect(triggers[event].paths).toContain('scripts/stack-conformance.sh')
    }
    const steps = workflow.jobs['wasi-check'].steps
    const build = steps.findIndex(
      (step) => step.run === 'mise run wasm:guest:build:deterministic',
    )
    const exchange = steps.findIndex(
      (step) => step.env?.STACK_CONFORMANCE_INPUT,
    )
    expect(build).toBeGreaterThanOrEqual(0)
    const producer = steps.findIndex(
      (step) => step.env?.STACK_CONFORMANCE_OUTPUT,
    )
    expect(producer).toBeGreaterThan(build)
    expect(steps[producer].run).toContain('mise run go:test')
    expect(steps[producer].env.STACK_CONFORMANCE_OUTPUT).toBe(
      steps[exchange].env.STACK_CONFORMANCE_INPUT,
    )
    expect(steps[exchange].run).toContain('test -s "$STACK_CONFORMANCE_INPUT"')
    expect(steps[exchange].run).toMatch(
      /cargo nextest run[^\n]*--test conformance/,
    )
    expect(steps[exchange].run).not.toContain('test:conformance')
    expect(exchange).toBeGreaterThan(producer)
    const goTests = readFileSync(
      join(REPO_ROOT, 'scripts/go-binding-test.sh'),
      'utf8',
    )
    expect(goTests).toContain('set -- "$@" -count=1')
    expect(goTests).toContain('go test "$@" ./...')
    expect(steps[exchange].if).toBeUndefined()
    expect(steps[exchange]['continue-on-error']).toBeUndefined()
  })
})

/**
 * conformance/stack-encrypt/README.md § Files: every file in v1/ is
 * <profile>.<role>.json, with the profile in its header, so a file's name
 * says which profile it belongs to and whether it holds cases, one
 * producer's frozen outputs, one runner's extra inputs or the index of
 * existing tests enrolled as its evidence.
 */
describe('conformance files are named after their profile and role', () => {
  const dir = 'conformance/stack-encrypt/v1'
  const NAME =
    /^(?<profile>[a-z0-9-]+-v\d+)\.(?<role>cases|enrollment|expected\.(?<producer>[a-z0-9-]+)|inputs\.(?<runner>[a-z0-9-]+))\.json$/
  const files = readdirSync(join(REPO_ROOT, dir)).filter(
    (file) => file !== 'fixture-enrollment.json',
  )

  it.each(files)('%s follows the convention', (file) => {
    const match = file.match(NAME)
    expect(match, `${file} is not <profile>.<role>.json`).not.toBeNull()
    const { profile, role, producer, runner } = match.groups
    const header = JSON.parse(readRepo(`${dir}/${file}`))
    expect(header.version).toBe(1)
    expect(header.profile).toBe(profile)
    if (role === 'enrollment') {
      // An index of existing tests; a profile may have no cases of its own.
      expect(header.requirements?.length).toBeGreaterThan(0)
    } else if (role !== 'cases') {
      // Outputs and runner inputs are keyed by the case IDs beside them.
      expect(files, `${file} has no cases file`).toContain(
        `${profile}.cases.json`,
      )
      expect(Object.keys(header.cases ?? {}).length).toBeGreaterThan(0)
    }
    if (producer) expect(header.producer).toMatch(new RegExp(`^${producer}`))
    if (runner) expect(header.runner).toBe(runner)
  })
})
