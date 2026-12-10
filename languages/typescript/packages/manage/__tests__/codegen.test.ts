import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { surface } from '../openapi/surface.mjs'
import {
  prepareSpec,
  type ServiceSurface,
  SurfaceError,
} from '../scripts/lib/prepare-spec.mjs'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

// biome-ignore lint/suspicious/noExplicitAny: a hand-written OpenAPI document the tests edit freely
const document = (): any => ({
  openapi: '3.1.0',
  info: { title: 'Test', version: '1' },
  paths: {
    '/things': {
      get: {
        operationId: 'list',
        summary: 'List things',
        parameters: [
          {
            name: 'x-cs-workspace-id',
            in: 'header',
            required: true,
            schema: { $ref: '#/components/schemas/WorkspaceId' },
          },
          { name: 'limit', in: 'query', schema: { type: 'integer' } },
        ],
        responses: {
          200: {
            description: 'ok',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/Thing' },
              },
            },
          },
          401: { description: 'Unauthorized' },
        },
      },
      post: {
        operationId: 'create',
        summary: 'Create a thing',
        requestBody: {
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/NewThing' },
            },
          },
        },
        responses: { 201: { description: 'made' }, 409: { description: '' } },
      },
    },
    '/health': { get: { responses: { 200: { description: 'ok' } } } },
  },
  components: {
    schemas: {
      WorkspaceId: { type: 'string' },
      Thing: {
        type: 'object',
        properties: { part: { $ref: '#/components/schemas/Part' } },
      },
      Part: { type: 'string' },
      NewThing: {
        type: 'object',
        required: ['name', 'workspaceId'],
        properties: {
          name: { type: 'string' },
          workspaceId: { $ref: '#/components/schemas/WorkspaceId' },
        },
      },
      Unused: { allOf: [{ oneOf: [{ type: 'string' }] }, { type: 'object' }] },
    },
  },
})

const things = (): ServiceSurface => ({
  client: 'Test',
  include: {
    'GET /things': { group: 'things', name: 'list' },
    'POST /things': { group: 'things', name: 'create' },
  },
  exclude: { 'GET /health': 'probe' },
})

describe('prepareSpec', () => {
  it('names operations, records their shape and prunes schemas', () => {
    const { spec, operations } = prepareSpec('test', document(), things())

    expect(operations).toEqual({
      things: {
        create: {
          id: 'thingsCreate',
          method: 'POST',
          path: '/things',
          summary: 'Create a thing',
          pathParams: 0,
          input: 'payload',
          payloadDefault: 'required',
          readOnly: false,
          workspace: 'body',
          errors: { 409: '' },
        },
        list: {
          id: 'thingsList',
          method: 'GET',
          path: '/things',
          summary: 'List things',
          pathParams: 0,
          input: 'params',
          payloadDefault: 'required',
          readOnly: true,
          workspace: 'header',
          errors: { 401: 'Unauthorized' },
        },
      },
    })

    expect(Object.keys(spec.paths)).toEqual(['/things'])
    expect(spec.paths['/things'].get.operationId).toBe('thingsList')
    expect(spec.paths['/things'].get.parameters).toEqual([
      { name: 'limit', in: 'query', schema: { type: 'integer' } },
    ])
    expect(spec.components.schemas.NewThing.required).toEqual(['name'])
    // The body's workspace id is the runtime's to set, so it is not in the schema.
    expect(Object.keys(spec.components.schemas.NewThing.properties)).toEqual([
      'name',
    ])
    // `Part` is reached through `Thing`; `Unused` is reached by nothing.
    expect(Object.keys(spec.components.schemas).sort()).toEqual([
      'NewThing',
      'Part',
      'Thing',
    ])
  })

  it('does not change its input', () => {
    const input = document()
    prepareSpec('test', input, things())
    expect(input).toEqual(document())
  })

  it('refuses an operation the surface does not classify', () => {
    const input = document()
    input.paths['/things'].delete = { responses: {} }
    expect(() => prepareSpec('test', input, things())).toThrow(
      /does not classify[\s\S]*DELETE \/things/,
    )
  })

  it('refuses a surface entry the document no longer has', () => {
    const stale = things()
    stale.exclude['GET /gone'] = 'was here once'
    expect(() => prepareSpec('test', document(), stale)).toThrow(
      /no longer has[\s\S]*GET \/gone/,
    )
  })

  it('refuses two operations with one name', () => {
    const clash = things()
    clash.include['POST /things'] = { group: 'things', name: 'list' }
    expect(() => prepareSpec('test', document(), clash)).toThrow(SurfaceError)
  })

  it('refuses an operation with no summary', () => {
    const input = document()
    delete input.paths['/things'].get.summary
    expect(() => prepareSpec('test', input, things())).toThrow(/no summary/)
  })
})

describe('the committed surface', () => {
  it.each(Object.keys(surface))(
    'classifies every operation of %s',
    (service) => {
      const upstream = JSON.parse(
        readFileSync(join(root, 'openapi', `${service}.json`), 'utf8'),
      )
      expect(() =>
        prepareSpec(service, upstream, surface[service] as ServiceSurface),
      ).not.toThrow()
    },
  )

  it('never marks a write as read-only', () => {
    for (const { include } of Object.values(surface)) {
      for (const [key, entry] of Object.entries(include)) {
        if (entry.readOnly === true) {
          expect(`${key} -> ${entry.name}`).toMatch(/-> list/)
        }
      }
    }
  })
})

describe('the generated files', () => {
  // Runs the real generator over the committed snapshots. A change to a
  // snapshot, the surface, the scripts or the generator version that is not
  // followed by `pnpm run codegen` fails here.
  it('are what codegen produces from the committed snapshots', () => {
    const result = spawnSync(
      process.execPath,
      [join(root, 'scripts', 'codegen.mjs'), '--check'],
      { encoding: 'utf8' },
    )
    expect(result.stderr + result.stdout).toContain(
      'Generated files are up to date.',
    )
    expect(result.status).toBe(0)
  }, 120_000)
})
