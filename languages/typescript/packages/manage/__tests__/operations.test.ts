import { describe, expect, it } from 'vitest'
import { workspace } from '../src/generated/operations.generated.js'
import {
  createManageClient,
  type OperationMeta,
  operations,
} from '../src/index.js'
import { fakeFetch, json, options, token } from './helpers.js'

/**
 * Calls every operation in the manifest and checks the request that leaves.
 * This is what ties the three descriptions of an operation together: the
 * manifest's call shape, the type in `src/method.ts`, and the generated client.
 */
describe('every operation', () => {
  const cases = (['cts', 'zerokms'] as const).flatMap((service) =>
    Object.entries(
      operations[service] as Readonly<
        Record<string, Readonly<Record<string, OperationMeta>>>
      >,
    ).flatMap(([group, methods]) =>
      Object.entries(methods).map(([name, meta]) => ({
        service,
        group,
        name,
        meta,
      })),
    ),
  )

  it('covers the whole surface', () => {
    expect(cases).toHaveLength(32)
  })

  it.each(cases)(
    '$group.$name sends $meta.method $meta.path',
    async ({ service, group, name, meta }) => {
      const { fetch, requests } = fakeFetch(
        json(401, { error: 'invalid_token', error_description: 'Nope' }),
      )
      // Validation is off so one placeholder payload fits every operation.
      const manage = createManageClient(options(fetch, { validate: false }))
      const pathArgs = Array.from({ length: meta.pathParams }, () => 'a b/c')
      const input =
        meta.input === 'payload'
          ? [{ marker: true }]
          : meta.input === 'params'
            ? [{ limit: 5 }]
            : []

      // biome-ignore lint/suspicious/noExplicitAny: calling by name across the whole surface
      const method = (manage as any)[group][name] as (
        ...args: Array<unknown>
      ) => Promise<{ data?: unknown; failure?: { _tag: string } }>
      const result = await method(...pathArgs, ...input)

      expect(result.failure).toMatchObject({
        _tag: 'UnauthorizedError',
        type: 'UNAUTHORIZED',
        service,
        operation: `${group}.${name}`,
        method: meta.method,
        path: meta.path,
        status: 401,
        code: 'invalid_token',
        detail: 'Nope',
      })

      expect(requests).toHaveLength(1)
      const request = requests[0]
      if (request === undefined) throw new Error('unreachable')
      expect(request.method).toBe(meta.method)
      expect(request.url.origin).toBe(
        service === 'cts' ? 'https://cts.test' : 'https://zerokms.test',
      )
      // A path parameter is percent-encoded into its segment.
      expect(request.url.pathname).toBe(
        meta.path.replace(/\{[^}]+\}/g, 'a%20b%2Fc'),
      )
      expect(request.headers.get('authorization')).toBe(`Bearer ${token.token}`)
      expect(request.headers.get(workspace.header)).toBe(
        meta.workspace === 'header' ? token.workspaceId : null,
      )

      if (meta.input === 'payload') {
        expect(request.body).toEqual(
          meta.workspace === 'body'
            ? { [workspace.bodyField]: token.workspaceId, marker: true }
            : { marker: true },
        )
      } else {
        expect(request.body).toBeUndefined()
      }
      expect(request.url.searchParams.get('limit')).toBe(
        meta.input === 'params' ? '5' : null,
      )
    },
  )
})
