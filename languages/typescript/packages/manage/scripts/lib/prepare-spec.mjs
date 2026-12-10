/**
 * Turns an upstream OpenAPI document into the one the generator reads, and
 * into the operation manifest the runtime reads.
 *
 * Pure: no filesystem, no network. `scripts/codegen.mjs` does the I/O.
 *
 * What it changes, and why:
 *
 * 1. Keeps only the operations `openapi/surface.mjs` includes, and fails on an
 *    operation that file does not classify.
 * 2. Gives each kept operation a unique operationId. The CTS document reuses
 *    `list`, `create`, `delete` and `update` across resources.
 * 3. Takes the workspace id out of the caller's hands. CTS wants it as an
 *    `x-cs-workspace-id` header on most operations and as a `workspaceId` body
 *    field on two. The token already says which workspace it is for, so the
 *    runtime fills both in; the header parameter and the body field are
 *    removed, and the manifest records which one the runtime owes.
 *    The manifest also records each operation's call shape (how many path
 *    parameters, and whether it takes a payload, query parameters or both), so
 *    the runtime can turn `keysets.create(payload)` into the generated call.
 * 4. Drops every schema no kept operation reaches. One of them
 *    (`AuthorizeRequest`) is an `allOf` over a `oneOf` the generator rejects.
 */

const METHODS = ['get', 'put', 'post', 'delete', 'patch']

export const WORKSPACE_HEADER = 'x-cs-workspace-id'
export const WORKSPACE_BODY_FIELD = 'workspaceId'

export class SurfaceError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message)
    this.name = 'SurfaceError'
  }
}

const capitalize = (s) => s.charAt(0).toUpperCase() + s.slice(1)

const refName = (ref) => {
  const prefix = '#/components/schemas/'
  if (typeof ref !== 'string' || !ref.startsWith(prefix)) {
    throw new SurfaceError(`Unsupported $ref: ${JSON.stringify(ref)}`)
  }
  return ref.slice(prefix.length)
}

/** Every `$ref` target reachable from `node`, added to `into`. */
const collectRefs = (node, into) => {
  if (Array.isArray(node)) {
    for (const item of node) collectRefs(item, into)
  } else if (node !== null && typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      if (key === '$ref') into.add(refName(value))
      else collectRefs(value, into)
    }
  }
}

const sortKeys = (object) =>
  Object.fromEntries(
    Object.entries(object).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  )

/**
 * @typedef {object} SurfaceEntry
 * @property {string} group
 * @property {string} name
 * @property {string} [summary]
 * @property {boolean} [readOnly]
 *
 * @typedef {object} ServiceSurface
 * @property {string} client
 * @property {Record<string, SurfaceEntry>} include
 * @property {Record<string, string>} exclude
 * @property {Record<string, string>} [schemaDescriptions]
 *
 * @typedef {object} Operation
 * @property {string} id
 * @property {string} method
 * @property {string} path
 * @property {string} summary
 * @property {number} pathParams
 * @property {'payload' | 'params' | 'both' | 'none'} input
 * @property {'null' | 'object' | 'required'} payloadDefault
 * @property {boolean} readOnly
 * @property {'header' | 'body' | 'none'} workspace
 * @property {Record<string, string>} errors
 */

/**
 * @param {string} service  key of `surface`, e.g. `cts`
 * @param {any} document the upstream OpenAPI document
 * @param {ServiceSurface} surface  that service's entry in `openapi/surface.mjs`
 * @returns {{ spec: any, operations: Record<string, Record<string, Operation>> }}
 */
export const prepareSpec = (service, document, surface) => {
  const spec = structuredClone(document)
  const { include, exclude, schemaDescriptions = {} } = surface

  const both = Object.keys(include).filter((key) => key in exclude)
  if (both.length > 0) {
    throw new SurfaceError(
      `${service}: listed in both include and exclude: ${both.join(', ')}`,
    )
  }

  const seen = new Set()
  const unclassified = []
  const operations = {}
  const ids = new Map()
  const paths = {}

  for (const [path, item] of Object.entries(spec.paths ?? {})) {
    for (const method of METHODS) {
      const operation = item[method]
      if (operation === undefined) continue
      const key = `${method.toUpperCase()} ${path}`
      seen.add(key)

      if (key in exclude) continue
      const entry = include[key]
      if (entry === undefined) {
        unclassified.push(key)
        continue
      }

      const id = `${entry.group}${capitalize(entry.name)}`
      if (ids.has(id)) {
        throw new SurfaceError(
          `${service}: ${key} and ${ids.get(id)} are both named ${entry.group}.${entry.name}`,
        )
      }
      ids.set(id, key)

      // (3) the workspace header
      const parameters = [
        ...(item.parameters ?? []),
        ...(operation.parameters ?? []),
      ]
      const kept = parameters.filter(
        (p) =>
          !(p.in === 'header' && p.name.toLowerCase() === WORKSPACE_HEADER),
      )
      let workspace = kept.length === parameters.length ? 'none' : 'header'

      // (3) the workspace body field
      const bodySchema =
        operation.requestBody?.content?.['application/json']?.schema
      if (bodySchema?.$ref !== undefined) {
        const schema = spec.components.schemas[refName(bodySchema.$ref)]
        if (schema?.required?.includes(WORKSPACE_BODY_FIELD)) {
          if (workspace === 'header') {
            throw new SurfaceError(
              `${service}: ${key} takes the workspace id as both a header and a body field`,
            )
          }
          // Taken out of the schema altogether, so the caller cannot name a
          // workspace other than the token's. The client sets the field.
          schema.required = schema.required.filter(
            (name) => name !== WORKSPACE_BODY_FIELD,
          )
          delete schema.properties?.[WORKSPACE_BODY_FIELD]
          workspace = 'body'
        }
      }

      const errors = {}
      for (const [status, response] of Object.entries(
        operation.responses ?? {},
      )) {
        if (/^[45]\d\d$/.test(status)) {
          errors[status] = (response.description ?? '').trim()
        }
      }

      const hasPayload = operation.requestBody !== undefined
      const hasParams = kept.some((p) => p.in === 'query' || p.in === 'header')
      const input =
        hasPayload && hasParams
          ? 'both'
          : hasPayload
            ? 'payload'
            : hasParams
              ? 'params'
              : 'none'
      // What to send when the caller passes no payload: `null` where the body
      // may be null, `{}` where it is an object with no required field.
      let payloadDefault = 'required'
      if (hasPayload) {
        const alternatives = bodySchema?.oneOf ?? bodySchema?.anyOf
        if (alternatives?.some((s) => s.type === 'null')) {
          payloadDefault = 'null'
        } else if (bodySchema?.$ref !== undefined) {
          const schema = spec.components.schemas[refName(bodySchema.$ref)]
          if (
            schema?.type === 'object' &&
            (schema.required ?? []).length === 0
          ) {
            payloadDefault = 'object'
          }
        }
      }

      const unsupported = kept.filter(
        (p) => !['path', 'query', 'header'].includes(p.in),
      )
      if (unsupported.length > 0) {
        throw new SurfaceError(
          `${service}: ${key} has a parameter in "${unsupported[0].in}", which the SDK does not support`,
        )
      }

      const summary = entry.summary ?? operation.summary
      if (typeof summary !== 'string' || summary.trim() === '') {
        throw new SurfaceError(
          `${service}: ${key} has no summary upstream; give it one in openapi/surface.mjs`,
        )
      }

      const prepared = {
        ...operation,
        operationId: id,
        tags: [entry.group],
        summary: summary.trim(),
      }
      delete prepared.parameters
      if (kept.length > 0) prepared.parameters = kept
      // An override replaces upstream text written about the handler's source.
      if (entry.summary !== undefined && operation.summary !== undefined) {
        delete prepared.description
      }

      paths[path] ??= {}
      paths[path][method] = prepared

      operations[entry.group] ??= {}
      operations[entry.group][entry.name] = {
        id,
        method: method.toUpperCase(),
        path,
        summary: prepared.summary,
        pathParams: kept.filter((p) => p.in === 'path').length,
        input,
        payloadDefault,
        // Safe to send twice: a GET, or an operation the surface marks as a
        // read. The runtime only retries a lost connection for these.
        readOnly: method === 'get' || entry.readOnly === true,
        workspace,
        errors: sortKeys(errors),
      }
    }
  }

  if (unclassified.length > 0) {
    throw new SurfaceError(
      `${service}: the OpenAPI document has operations openapi/surface.mjs does not classify.\n` +
        `Add each to \`include\` (it becomes an SDK method) or to \`exclude\` with a reason:\n` +
        unclassified.map((key) => `  ${key}`).join('\n'),
    )
  }
  const stale = [...Object.keys(include), ...Object.keys(exclude)].filter(
    (key) => !seen.has(key),
  )
  if (stale.length > 0) {
    throw new SurfaceError(
      `${service}: openapi/surface.mjs names operations the OpenAPI document no longer has:\n` +
        stale.map((key) => `  ${key}`).join('\n'),
    )
  }

  spec.paths = paths

  // (4) prune schemas
  const schemas = spec.components?.schemas ?? {}
  const reachable = new Set()
  const queue = new Set()
  collectRefs(paths, queue)
  while (queue.size > 0) {
    const [name] = queue
    queue.delete(name)
    if (reachable.has(name)) continue
    if (!(name in schemas)) {
      throw new SurfaceError(`${service}: $ref to missing schema ${name}`)
    }
    reachable.add(name)
    const next = new Set()
    collectRefs(schemas[name], next)
    for (const ref of next) if (!reachable.has(ref)) queue.add(ref)
  }
  spec.components = {
    ...spec.components,
    schemas: Object.fromEntries(
      Object.entries(schemas).filter(([name]) => reachable.has(name)),
    ),
  }

  for (const [name, description] of Object.entries(schemaDescriptions)) {
    if (!(name in spec.components.schemas)) {
      throw new SurfaceError(
        `${service}: schemaDescriptions names ${name}, which no included operation uses`,
      )
    }
    spec.components.schemas[name].description = description
  }

  return {
    spec,
    operations: Object.fromEntries(
      Object.entries(sortKeys(operations)).map(([group, methods]) => [
        group,
        sortKeys(methods),
      ]),
    ),
  }
}
