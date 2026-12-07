/**
 * The runtime between the SDK's methods and the generated clients.
 *
 * For each call it gets a token, fills in the workspace id, checks the payload
 * against the API's schema, sends the request through the generated client,
 * and turns whatever went wrong into one of the errors in `errors.ts`.
 */
import * as Duration from 'effect/Duration'
import * as Effect from 'effect/Effect'
import * as FetchHttpClient from 'effect/http/FetchHttpClient'
import * as HttpClient from 'effect/http/HttpClient'
import * as HttpClientRequest from 'effect/http/HttpClientRequest'
import type * as HttpClientResponse from 'effect/http/HttpClientResponse'
import * as Schedule from 'effect/Schedule'
import * as Schema from 'effect/Schema'
import {
  type AuthErrorCode,
  type AuthStrategy,
  detectStrategy,
  type TokenResult,
} from './auth.js'
import {
  AuthenticationError,
  fromResponse,
  isManageError,
  type ManageError,
  NetworkError,
  type OperationRef,
  ResponseDecodeError,
  type Service,
  TimeoutError,
  ValidationError,
} from './errors.js'
import type { ManageApi } from './generated/api.generated.js'
import * as Cts from './generated/cts.generated.js'
import { operations } from './generated/operations.generated.js'
import { payloadSchemas } from './generated/schemas.generated.js'
import * as ZeroKms from './generated/zerokms.generated.js'

/** Options for a management client. */
export interface ManageOptions {
  /**
   * The `@cipherstash/auth` strategy that supplies the token. The token
   * decides the workspace and the hosts. Default: `AutoStrategy.detect()`,
   * which uses an access key from the environment (`CS_CLIENT_ACCESS_KEY`
   * with `CS_WORKSPACE_CRN`) or the login saved by `stash auth login`.
   */
  readonly authStrategy?: AuthStrategy | undefined
  /** Send CTS requests here and not to the token's issuer. */
  readonly ctsUrl?: string | undefined
  /** Send ZeroKMS requests here and not to the host the token names. */
  readonly zerokmsUrl?: string | undefined
  /** How long one attempt may take, in milliseconds. Default 30 000. */
  readonly timeoutMs?: number | undefined
  /**
   * How many times to try again after a failure that is safe to retry.
   * Default 2. `0` turns retries off.
   *
   * A 429 or 503 is retried for any operation: the service did not act on the
   * request. A lost connection, a timeout, a 502 or a 504 is retried only for
   * an operation that reads, because a write may already have happened.
   */
  readonly retries?: number | undefined
  /**
   * Check a payload against the API's schema before sending it, and fail with
   * a `ValidationError` that names the field. Default true.
   */
  readonly validate?: boolean | undefined
  /** The `fetch` to use. Default `globalThis.fetch`. */
  readonly fetch?: typeof globalThis.fetch | undefined
}

/** One operation's entry in the generated manifest. */
export interface OperationMeta {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly pathParams: number
  readonly input: 'payload' | 'params' | 'both' | 'none'
  /** What is sent when the caller gives no payload. */
  readonly payloadDefault: 'null' | 'object' | 'required'
  readonly readOnly: boolean
  readonly workspace: 'header' | 'body' | 'none'
  readonly errors: Readonly<Record<string, string>>
}

const WORKSPACE_HEADER = 'x-cs-workspace-id'

const isRecord = (u: unknown): u is Record<string, unknown> =>
  typeof u === 'object' && u !== null && !Array.isArray(u)

/** An error's message, with the message of its cause: `fetch failed (connect ECONNREFUSED …)`. */
const errorMessage = (u: unknown): string => {
  if (!(u instanceof Error)) return String(u)
  const inner = u.cause instanceof Error ? u.cause.message : ''
  return inner === '' || u.message.includes(inner)
    ? u.message
    : `${u.message} (${inner})`
}

const isToken = (u: unknown): u is TokenResult =>
  isRecord(u) &&
  typeof u.token === 'string' &&
  u.token !== '' &&
  typeof u.workspaceId === 'string' &&
  typeof u.issuer === 'string' &&
  isRecord(u.services)

/** The parts of an auth failure, from a `{ failure }` or from a thrown `AuthError`. */
const authFailure = (
  u: unknown,
): {
  reason: AuthErrorCode | undefined
  help: string | undefined
  cause: unknown
} => {
  if (!isRecord(u)) return { reason: undefined, help: undefined, cause: u }
  // `AuthFailure` has `type`; the `AuthError` the wasm strategies throw has `code`.
  const code = typeof u.type === 'string' ? u.type : u.code
  return {
    reason: typeof code === 'string' ? (code as AuthErrorCode) : undefined,
    help: typeof u.help === 'string' ? u.help : undefined,
    cause: u.error ?? u,
  }
}

/**
 * A function that gets a token for one call. The strategy is the one in the
 * options, or `AutoStrategy.detect()` run once on first use. A failed
 * detection is not remembered, so a later call sees a login that happened in
 * between.
 */
const tokenSource = (options: ManageOptions) => {
  let detected: AuthStrategy | undefined

  return (
    ref: OperationRef,
  ): Effect.Effect<TokenResult, AuthenticationError> => {
    const failed = (what: string, u: unknown) => {
      const { reason, help, cause } = authFailure(u)
      return new AuthenticationError({
        ...ref,
        message:
          `${ref.operation} was not sent: ${what}` +
          `${reason === undefined ? '' : ` (${reason})`}: ${errorMessage(cause)}` +
          `${help === undefined ? '' : ` ${help}`}`,
        reason,
        help,
        cause,
      })
    }

    const strategy: Effect.Effect<AuthStrategy, AuthenticationError> =
      options.authStrategy !== undefined
        ? Effect.succeed(options.authStrategy)
        : detected !== undefined
          ? Effect.succeed(detected)
          : Effect.tryPromise({
              try: detectStrategy,
              catch: (cause) =>
                failed('@cipherstash/auth could not be loaded', cause),
            }).pipe(
              Effect.flatMap((result) => {
                if (result.failure !== undefined) {
                  return Effect.fail(
                    failed('no credentials were found', result.failure),
                  )
                }
                detected = result.data
                return Effect.succeed(result.data)
              }),
            )

    return strategy.pipe(
      Effect.flatMap((s) =>
        Effect.tryPromise({
          try: () => s.getToken(),
          catch: (cause) => failed('getting a token failed', cause),
        }),
      ),
      Effect.flatMap((result) => {
        // Checked as `unknown`: the strategy is the caller's object, and what
        // it resolves to is not something the types can promise.
        const value: unknown = result
        if (isToken(value)) return Effect.succeed(value)
        if (isRecord(value) && isRecord(value.failure)) {
          return Effect.fail(failed('getting a token failed', value.failure))
        }
        if (isRecord(value) && isToken(value.data)) {
          return Effect.succeed(value.data)
        }
        return Effect.fail(
          failed(
            'getting a token failed',
            new Error('the strategy returned neither a token nor a failure'),
          ),
        )
      }),
    )
  }
}

const baseUrl = (
  service: Service,
  token: TokenResult,
  options: ManageOptions,
  ref: OperationRef,
): Effect.Effect<string, AuthenticationError> => {
  const url =
    service === 'cts'
      ? (options.ctsUrl ?? token.issuer)
      : (options.zerokmsUrl ?? token.services.zerokms)
  if (typeof url !== 'string' || url === '') {
    return Effect.fail(
      new AuthenticationError({
        ...ref,
        message:
          service === 'cts'
            ? `${ref.operation} was not sent: the token has no issuer to send CTS requests to. Set \`ctsUrl\`.`
            : `${ref.operation} was not sent: the token names no ZeroKMS host in its \`services\` claim. Set \`zerokmsUrl\`.`,
        reason: undefined,
        help: undefined,
        cause: undefined,
      }),
    )
  }
  return Effect.succeed(url.replace(/\/+$/, ''))
}

const issuesOf = (error: Schema.SchemaError): ReadonlyArray<string> =>
  error.message
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')

const validatePayload = (
  service: Service,
  meta: OperationMeta,
  ref: OperationRef,
  payload: unknown,
): Effect.Effect<void, ValidationError> => {
  const schemas: Readonly<Record<string, Schema.Top | undefined>> =
    payloadSchemas[service]
  const schema = schemas[meta.id]
  if (schema === undefined) return Effect.void
  return Effect.try({
    try: () => {
      Schema.decodeUnknownSync(schema as Schema.Codec<unknown, unknown>)(
        payload,
      )
    },
    catch: (cause) => {
      const issues = Schema.isSchemaError(cause)
        ? issuesOf(cause)
        : [errorMessage(cause)]
      return new ValidationError({
        ...ref,
        issues,
        message: `${ref.operation} was not sent: the input is not valid. ${issues.join('; ')}`,
      })
    },
  })
}

const readResponse = (
  ref: OperationRef,
  meta: OperationMeta,
  response: HttpClientResponse.HttpClientResponse,
): Effect.Effect<never, ManageError> =>
  response.text.pipe(
    // A body that cannot be read still leaves the status, which is enough to
    // classify the failure.
    Effect.catch(() => Effect.succeed('')),
    Effect.flatMap((body) =>
      Effect.fail(
        fromResponse(
          ref,
          {
            status: response.status,
            body,
            contentType: response.headers['content-type'],
            retryAfter: response.headers['retry-after'],
          },
          meta.errors,
        ),
      ),
    ),
  )

const hasResponse = (
  u: unknown,
): u is { readonly response: HttpClientResponse.HttpClientResponse } =>
  isRecord(u) &&
  isRecord(u.response) &&
  typeof u.response.status === 'number' &&
  'text' in u.response

/** Turns anything the generated client can fail with into a {@link ManageError}. */
const normalize =
  (ref: OperationRef, meta: OperationMeta) =>
  (error: unknown): Effect.Effect<never, ManageError> => {
    if (isManageError(error)) return Effect.fail(error)

    if (Schema.isSchemaError(error)) {
      const issues = issuesOf(error)
      return Effect.fail(
        new ResponseDecodeError({
          ...ref,
          status: undefined,
          issues,
          cause: error,
          message: `${ref.operation} got a response that does not match the API schema this SDK was generated from. The call may have taken effect. ${issues.join('; ')}`,
        }),
      )
    }

    // A status the document lists (the generated client's own error, tagged
    // with the status) or one it does not (an HttpClientError carrying the
    // response). Both keep the response, so both get their body read.
    if (hasResponse(error) && error.response.status >= 400) {
      return readResponse(ref, meta, error.response)
    }

    const reason =
      isRecord(error) && isRecord(error.reason) ? error.reason : undefined
    const tag = typeof reason?._tag === 'string' ? reason._tag : undefined
    if (tag === 'DecodeError' || tag === 'EmptyBodyError') {
      const status = hasResponse(reason) ? reason.response.status : undefined
      return Effect.fail(
        new ResponseDecodeError({
          ...ref,
          status,
          issues: [],
          cause: error,
          message: `${ref.operation} got a response body that could not be read as JSON. The call may have taken effect.`,
        }),
      )
    }

    const cause = reason?.cause ?? error
    const description =
      typeof reason?.description === 'string' ? reason.description : undefined
    return Effect.fail(
      new NetworkError({
        ...ref,
        cause,
        message: `${ref.operation} could not reach ${ref.service === 'cts' ? 'CTS' : 'ZeroKMS'}: ${description ?? errorMessage(cause)}`,
      }),
    )
  }

const shouldRetry = (meta: OperationMeta) => (error: ManageError) => {
  switch (error._tag) {
    case 'RateLimitedError':
      return true
    case 'ServerError':
      return error.status === 503 || (meta.readOnly && error.retryable)
    case 'NetworkError':
    case 'TimeoutError':
      return meta.readOnly
    default:
      return false
  }
}

type AnyClient = Record<
  string,
  (...args: Array<unknown>) => Effect.Effect<unknown, unknown>
>

const invoke = (
  service: Service,
  ref: OperationRef,
  meta: OperationMeta,
  options: ManageOptions,
  getToken: ReturnType<typeof tokenSource>,
  args: ReadonlyArray<unknown>,
): Effect.Effect<unknown, ManageError> => {
  const pathArgs = args.slice(0, meta.pathParams)
  const input = args[meta.pathParams]
  let payload: unknown
  let params: unknown
  if (meta.input === 'payload') {
    payload =
      input !== undefined
        ? input
        : meta.payloadDefault === 'null'
          ? null
          : meta.payloadDefault === 'object'
            ? {}
            : undefined
  } else if (meta.input === 'params') params = input
  else if (meta.input === 'both' && isRecord(input)) {
    payload = input.payload
    params = input.params
  }

  const attempt = Effect.gen(function* () {
    const token = yield* getToken(ref)
    const url = yield* baseUrl(service, token, options, ref)

    if (meta.workspace === 'body' && isRecord(payload)) {
      payload = { workspaceId: token.workspaceId, ...payload }
    }
    if (options.validate !== false) {
      yield* validatePayload(service, meta, ref, payload)
    }

    const http = (yield* HttpClient.HttpClient).pipe(
      HttpClient.mapRequest((request) => {
        const base = request.pipe(
          HttpClientRequest.prependUrl(url),
          HttpClientRequest.bearerToken(token.token),
          HttpClientRequest.setHeader('accept', 'application/json'),
        )
        return meta.workspace === 'header'
          ? HttpClientRequest.setHeader(
              base,
              WORKSPACE_HEADER,
              token.workspaceId,
            )
          : base
      }),
    )
    // The one place the generated clients are called by operation id and not
    // by name. `__tests__/operations.test.ts` calls every id through here.
    // biome-ignore lint/plugin: dynamic dispatch over the generated clients; the public types come from `ManageApi`
    const client = (service === 'cts'
      ? Cts.make(http)
      : ZeroKms.make(http)) as unknown as AnyClient
    const operation = client[meta.id]
    if (operation === undefined) {
      return yield* Effect.die(
        new Error(`@cipherstash/manage: no generated operation ${meta.id}`),
      )
    }
    return yield* operation(...pathArgs, { payload, params })
  }).pipe(Effect.catch(normalize(ref, meta)))

  const timeoutMs = options.timeoutMs ?? 30_000
  const timed = attempt.pipe(
    Effect.timeoutOrElse({
      duration: Duration.millis(timeoutMs),
      orElse: () =>
        Effect.fail(
          new TimeoutError({
            ...ref,
            timeoutMs,
            message: `${ref.operation} did not finish within ${timeoutMs} ms.`,
          }),
        ),
    }),
  )

  const retries = options.retries ?? 2
  const retried =
    retries > 0
      ? timed.pipe(
          Effect.retry({
            times: retries,
            while: shouldRetry(meta),
            schedule: Schedule.jittered(Schedule.exponential('200 millis')),
          }),
        )
      : timed

  const withFetch =
    options.fetch === undefined
      ? retried
      : retried.pipe(
          Effect.provideService(FetchHttpClient.Fetch, options.fetch),
        )
  return withFetch.pipe(Effect.provide(FetchHttpClient.layer))
}

/**
 * Builds the API object: one method per operation in the manifest. `wrap`
 * decides what a method returns.
 */
export const buildApi = <K extends 'effect' | 'promise'>(
  options: ManageOptions = {},
  wrap: (effect: Effect.Effect<unknown, ManageError>) => unknown,
): ManageApi<K> => {
  const api: Record<string, Record<string, unknown>> = {}
  const getToken = tokenSource(options)
  for (const service of ['cts', 'zerokms'] as const) {
    const groups: Readonly<
      Record<string, Readonly<Record<string, OperationMeta>>>
    > = operations[service]
    for (const [group, methods] of Object.entries(groups)) {
      const target = api[group] ?? {}
      api[group] = target
      for (const [name, meta] of Object.entries(methods)) {
        const ref: OperationRef = {
          service,
          operation: `${group}.${name}`,
          method: meta.method,
          path: meta.path,
        }
        target[name] = (...args: ReadonlyArray<unknown>) =>
          wrap(invoke(service, ref, meta, options, getToken, args))
      }
    }
  }
  // biome-ignore lint/plugin: built from the same manifest `ManageApi` is generated from
  return api as unknown as ManageApi<K>
}
