/**
 * The runtime between the SDK's methods and the generated clients.
 *
 * For each call it checks the input against the API's schema, gets a token,
 * fills in the workspace id, sends the request through the generated client,
 * and turns whatever went wrong into one of the errors in `errors.ts`.
 */
import * as Duration from 'effect/Duration'
import * as Effect from 'effect/Effect'
import * as FetchHttpClient from 'effect/http/FetchHttpClient'
import * as HttpClient from 'effect/http/HttpClient'
import * as HttpClientRequest from 'effect/http/HttpClientRequest'
import type * as HttpClientResponse from 'effect/http/HttpClientResponse'
import * as Schema from 'effect/Schema'
import * as SchemaIssue from 'effect/SchemaIssue'
import {
  type AuthErrorCode,
  type AuthStrategy,
  detectStrategy,
  type TokenResult,
} from './auth.js'
import {
  AuthenticationError,
  CancelledError,
  fromResponse,
  isManageError,
  isObject,
  keepBody,
  type ManageError,
  NetworkError,
  type OperationRef,
  ResponseDecodeError,
  SERVICE_LABEL,
  type Service,
  sentence,
  TimeoutError,
  UnexpectedError,
  ValidationError,
} from './errors.js'
import type { ManageApi } from './generated/api.generated.js'
import * as Cts from './generated/cts.generated.js'
import { operations, workspace } from './generated/operations.generated.js'
import {
  closedPayloads,
  paramsSchemas,
  payloadSchemas,
} from './generated/schemas.generated.js'
import * as ZeroKms from './generated/zerokms.generated.js'
import type { Kind } from './method.js'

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
  /**
   * How long one attempt may take, in milliseconds. Default 30 000. Must be a
   * finite number above zero, or creating the client throws a `RangeError`.
   */
  readonly timeoutMs?: number | undefined
  /**
   * How many times to try again after a failure that is safe to retry.
   * Default 2. `0` turns retries off.
   *
   * A 429 or 503 is retried for any operation: the service did not act on the
   * request. A lost connection, a timeout, a 502 or a 504 is retried only for
   * an operation that reads, because a write may already have happened. This
   * is what `retryable` on the error says.
   *
   * The wait before a retry doubles from about 200 ms, up to 10 seconds.
   * After a 429 or a 503 it is at least the `Retry-After` the service sent;
   * when that is longer than `timeoutMs` the call fails and does not wait.
   *
   * Must be a whole number, zero or more. Anything else is a `RangeError`
   * when the client is created.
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

const isRecord = (u: unknown): u is Record<string, unknown> =>
  isObject(u) && !Array.isArray(u)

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
  reason: AuthErrorCode | (string & {}) | undefined
  help: string | undefined
  cause: unknown
} => {
  if (!isRecord(u)) return { reason: undefined, help: undefined, cause: u }
  // `AuthFailure` has `type`; the `AuthError` the wasm strategies throw has `code`.
  const code = typeof u.type === 'string' ? u.type : u.code
  return {
    reason: typeof code === 'string' ? code : undefined,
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
  // The detection in flight or finished, shared by every call that needs it,
  // so two first calls made together detect once.
  let detecting: ReturnType<typeof detectStrategy> | undefined
  const detectOnce = (): ReturnType<typeof detectStrategy> => {
    if (detecting !== undefined) return detecting
    const current: ReturnType<typeof detectStrategy> = detectStrategy().then(
      (result) => {
        if (result.failure !== undefined && detecting === current) {
          detecting = undefined
        }
        return result
      },
      (cause: unknown) => {
        if (detecting === current) detecting = undefined
        throw cause
      },
    )
    detecting = current
    return current
  }

  return (
    ref: OperationRef,
  ): Effect.Effect<TokenResult, AuthenticationError> => {
    const failed = (what: string, u: unknown) => {
      const { reason, help, cause } = authFailure(u)
      return new AuthenticationError({
        ...ref,
        message:
          `${ref.operation} was not sent: ${what}` +
          `${reason === undefined ? '' : ` (${reason})`}: ${
            help === undefined
              ? errorMessage(cause)
              : `${sentence(errorMessage(cause))} ${help}`
          }`,
        reason,
        help,
        cause,
      })
    }

    const strategy: Effect.Effect<AuthStrategy, AuthenticationError> =
      options.authStrategy !== undefined
        ? Effect.succeed(options.authStrategy)
        : Effect.tryPromise({
            try: detectOnce,
            catch: (cause) =>
              failed('no credentials could be looked for', cause),
          }).pipe(
            Effect.flatMap((result) =>
              result.failure !== undefined
                ? Effect.fail(
                    failed('no credentials were found', result.failure),
                  )
                : Effect.succeed(result.data),
            ),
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

/** What differs between the two services. */
const SERVICES: Readonly<
  Record<
    Service,
    {
      readonly host: (
        options: ManageOptions,
        token: TokenResult,
      ) => string | undefined
      /** Said when neither the options nor the token give a host. */
      readonly noHost: string
      readonly make: (http: HttpClient.HttpClient) => unknown
    }
  >
> = {
  cts: {
    host: (options, token) => options.ctsUrl ?? token.issuer,
    noHost: 'the token has no issuer to send CTS requests to. Set `ctsUrl`.',
    make: Cts.make,
  },
  zerokms: {
    host: (options, token) => options.zerokmsUrl ?? token.services.zerokms,
    noHost:
      'the token names no ZeroKMS host in its `services` claim. Set `zerokmsUrl`.',
    make: ZeroKms.make,
  },
}

const baseUrl = (
  token: TokenResult,
  options: ManageOptions,
  ref: OperationRef,
): Effect.Effect<string, AuthenticationError> => {
  const url = SERVICES[ref.service].host(options, token)
  if (typeof url !== 'string' || url === '') {
    return Effect.fail(
      new AuthenticationError({
        ...ref,
        message: `${ref.operation} was not sent: ${SERVICES[ref.service].noHost}`,
        reason: undefined,
        help: undefined,
        cause: undefined,
      }),
    )
  }
  return Effect.succeed(url.replace(/\/+$/, ''))
}

const formatIssues = SchemaIssue.makeFormatterStandardSchemaV1()

/**
 * One line per problem: the path of the field and what was expected of it.
 * Built from the issue's path and expectation only. The value that failed is
 * never included: it can be a secret, in a payload or in a response.
 */
const issuesOf = (error: Schema.SchemaError): ReadonlyArray<string> =>
  formatIssues(error.issue).issues.map(({ path, message }) => {
    const at = (path ?? [])
      .map((part) =>
        String(typeof part === 'object' && part !== null ? part.key : part),
      )
      .join('.')
    return at === '' ? message : `${at}: ${message}`
  })

const notSent = (
  ref: OperationRef,
  issues: ReadonlyArray<string>,
): ValidationError =>
  new ValidationError({
    ...ref,
    issues,
    message: `${ref.operation} was not sent: the input is not valid. ${issues.join('; ')}`,
  })

/** An `AbortSignal`, from this realm or another. */
const isAbortSignal = (u: unknown): u is AbortSignal =>
  isRecord(u) &&
  typeof u.aborted === 'boolean' &&
  typeof u.addEventListener === 'function'

/** One call: which operation, its manifest entry, and the client's options. */
interface CallContext {
  /** Whether any attempt of this run has handed its request to `fetch`. */
  readonly progress: { sent: boolean }
  readonly ref: OperationRef
  readonly meta: OperationMeta
  readonly options: ManageOptions
  readonly limits: Limits
}

/** What a call sends, copied from what the caller passed. */
interface Input {
  readonly pathArgs: ReadonlyArray<unknown>
  readonly payload: unknown
  readonly params: unknown
}

/**
 * The issues `value` has against `schema`. A field the schema does not name
 * is an issue only when `closed`: the document closes that body, and the
 * service refuses the field too. Elsewhere it is sent as it is.
 */
const checkAgainst = (
  schema: Schema.Top | undefined,
  value: unknown,
  closed = false,
): ReadonlyArray<string> => {
  if (schema === undefined) return []
  try {
    Schema.decodeUnknownSync(schema as Schema.Codec<unknown, unknown>, {
      errors: 'all',
      onExcessProperty: closed ? 'error' : 'ignore',
    })(value)
    return []
  } catch (cause) {
    return Schema.isSchemaError(cause) ? issuesOf(cause) : [errorMessage(cause)]
  }
}

/**
 * Copies what the caller passed, as the method is called. Every attempt sends
 * the copy, so a caller that changes its object afterwards, before an Effect
 * runs or while a call is in flight, changes nothing.
 *
 * The payload is copied by writing it as JSON, which also proves it can be
 * sent. A query parameter set to `undefined` is left out, as it is from a
 * URL: `{ limit: 50, cursor: undefined }` means no cursor.
 */
const copyInput = (
  { ref, meta }: Pick<CallContext, 'ref' | 'meta'>,
  args: ReadonlyArray<unknown>,
): Input | ValidationError => {
  const given = args[meta.pathParams]
  let payload: unknown
  let params: unknown
  if (meta.input === 'payload') {
    payload =
      given !== undefined
        ? given
        : meta.payloadDefault === 'null'
          ? null
          : meta.payloadDefault === 'object'
            ? {}
            : undefined
  } else if (meta.input === 'params') params = given
  else if (meta.input === 'both' && isRecord(given)) {
    payload = given.payload
    params = given.params
  }

  try {
    const written = JSON.stringify(payload)
    payload = written === undefined ? undefined : JSON.parse(written)
  } catch (cause) {
    // Said in this package's words. The thrown text can name a property of
    // the payload, or be whatever a `toJSON` chose to throw.
    const text = cause instanceof Error ? cause.message : ''
    const why = /bigint/i.test(text)
      ? 'it has a BigInt in it'
      : /circular/i.test(text)
        ? 'it refers to itself'
        : 'JSON.stringify threw'
    return notSent(ref, [`The payload cannot be written as JSON: ${why}`])
  }
  return {
    pathArgs: args.slice(0, meta.pathParams),
    payload,
    params: isRecord(params)
      ? Object.fromEntries(
          Object.entries(params).filter(([, value]) => value !== undefined),
        )
      : params,
  }
}

/**
 * Checks the copied input, before a token is fetched: that each path
 * parameter can go in a URL and, unless `validate` is off, that the payload
 * and the query parameters match the API's schema.
 */
const checkInput = (
  { ref, meta, options }: CallContext,
  input: Input,
): Effect.Effect<void, ValidationError> =>
  Effect.suspend(() => {
    const names = [...meta.path.matchAll(/\{([^}]+)\}/g)].map((m) => m[1])
    const issues: Array<string> = []
    for (let index = 0; index < meta.pathParams; index++) {
      const value = input.pathArgs[index]
      const name = names[index] ?? `path parameter ${index + 1}`
      if (
        typeof value !== 'string' &&
        !(typeof value === 'number' && Number.isFinite(value))
      ) {
        issues.push(`${name}: Expected a string or a finite number`)
      } else if (['', '.', '..'].includes(String(value).trim())) {
        issues.push(
          `${name}: Expected a non-empty value that is not "." or ".."`,
        )
      }
    }
    if (issues.length === 0 && options.validate !== false) {
      const bodies: Readonly<Record<string, Schema.Top | undefined>> =
        payloadSchemas[ref.service]
      const queries: Readonly<Record<string, Schema.Top | undefined>> =
        paramsSchemas[ref.service]
      issues.push(
        ...checkAgainst(
          bodies[meta.id],
          input.payload,
          closedPayloads[ref.service]?.has(meta.id),
        ),
        ...(input.params === undefined
          ? []
          : checkAgainst(queries[meta.id], input.params)),
      )
    }
    return issues.length > 0 ? Effect.fail(notSent(ref, issues)) : Effect.void
  })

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
          meta.readOnly,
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

/** A response that arrived with a success status, as it was read off the wire. */
interface Arrived {
  readonly status: number
  readonly body: string
}

/**
 * Turns anything the generated client can fail with into a
 * {@link ManageError}. `arrived` gives the success response, when one came.
 */
const normalize =
  (
    ref: OperationRef,
    meta: OperationMeta,
    arrived: () => Arrived | undefined,
  ) =>
  (error: unknown): Effect.Effect<never, ManageError> => {
    if (isManageError(error)) return Effect.fail(error)

    if (Schema.isSchemaError(error)) {
      const issues = issuesOf(error)
      return Effect.fail(
        keepBody(
          new ResponseDecodeError({
            ...ref,
            status: arrived()?.status,
            issues,
            message: `${ref.operation} got a response that does not match the API schema this SDK was generated from. The call may have taken effect. ${issues.join('; ')}`,
          }),
          arrived()?.body,
        ),
      )
    }

    const reason =
      isRecord(error) && isRecord(error.reason) ? error.reason : undefined
    const tag = typeof reason?._tag === 'string' ? reason._tag : undefined
    if (tag === 'DecodeError' || tag === 'EmptyBodyError') {
      const status = hasResponse(reason)
        ? reason.response.status
        : arrived()?.status
      // A success whose body could not be read at all, a connection reset
      // after the headers, is a lost answer and not a wrong one: safe to
      // send a read again. A body that was read and was not JSON is in
      // `arrived`.
      if (
        tag === 'DecodeError' &&
        arrived() === undefined &&
        status !== undefined &&
        status >= 200 &&
        status < 300
      ) {
        return Effect.fail(
          new NetworkError({
            ...ref,
            cause: reason?.cause,
            retryable: meta.readOnly,
            message: `${ref.operation} lost the connection while reading the response from ${SERVICE_LABEL[ref.service]}. The call may have taken effect.`,
          }),
        )
      }
      return Effect.fail(
        keepBody(
          new ResponseDecodeError({
            ...ref,
            status,
            issues: [],
            message: `${ref.operation} got a response body that could not be read as JSON. The call may have taken effect.`,
          }),
          arrived()?.body,
        ),
      )
    }

    // A status that is not a success: one the document lists (the generated
    // client's own error, tagged with the status) or one it does not (an
    // HttpClientError carrying the response). That includes a 3xx `fetch`
    // did not follow. Both keep the response, so both get their body read.
    if (hasResponse(error)) return readResponse(ref, meta, error.response)

    // What `fetch` failed with. Never `error` itself: an HttpClientError
    // holds the request, and the request holds the token.
    const cause = reason?.cause
    const description =
      typeof reason?.description === 'string' ? reason.description : undefined
    // The request could not be built, so it was not sent.
    if (tag === 'InvalidUrlError' || tag === 'EncodeError') {
      return Effect.fail(
        notSent(ref, [description ?? 'The request could not be built']),
      )
    }
    return Effect.fail(
      new NetworkError({
        ...ref,
        cause,
        retryable: meta.readOnly,
        message: `${ref.operation} could not reach ${SERVICE_LABEL[ref.service]}: ${description ?? (cause === undefined ? 'the request failed' : errorMessage(cause))}${meta.readOnly ? '' : MAY_HAVE_TAKEN_EFFECT}`,
      }),
    )
  }

/**
 * Added to the message of a write that failed after it may have reached the
 * service, for a caller that shows or logs `message` and not `retryable`.
 */
const MAY_HAVE_TAKEN_EFFECT = ' The call may have taken effect.'

const MAX_BACKOFF_MS = 10_000

/** How long to wait before retry number `attempt` (from 0): about 200 ms, doubling, up to 10 s. */
const backoffMs = (attempt: number): number =>
  Math.min(MAX_BACKOFF_MS, 200 * 2 ** attempt * (0.75 + Math.random() / 2))

/** The options that bound a call, checked once when the client is created. */
interface Limits {
  readonly timeoutMs: number
  readonly retries: number
}

/**
 * Reads `timeoutMs` and `retries`. Throws a `RangeError` for a value that
 * would make a call never end: `Number(process.env.RETRIES)` with the
 * variable unset is `NaN`, and no attempt count is ever at least `NaN`.
 */
const readLimits = (options: ManageOptions): Limits => {
  const timeoutMs = options.timeoutMs ?? 30_000
  const retries = options.retries ?? 2
  if (
    typeof timeoutMs !== 'number' ||
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0
  ) {
    throw new RangeError(
      `@cipherstash/manage: \`timeoutMs\` must be a number of milliseconds above zero, got ${String(timeoutMs)}`,
    )
  }
  if (
    typeof retries !== 'number' ||
    !Number.isInteger(retries) ||
    retries < 0
  ) {
    throw new RangeError(
      `@cipherstash/manage: \`retries\` must be a whole number, zero or more, got ${String(retries)}`,
    )
  }
  return { timeoutMs, retries }
}

type AnyClient = Record<
  string,
  (...args: Array<unknown>) => Effect.Effect<unknown, unknown>
>

const invoke = (
  context: CallContext,
  getToken: ReturnType<typeof tokenSource>,
  copied: Input,
): Effect.Effect<unknown, ManageError> => {
  const { ref, meta, options } = context
  const { timeoutMs, retries } = context.limits

  const attempt = (input: Input) => {
    let arrived: Arrived | undefined
    // Set as the request is handed to `fetch`: until then, nothing reached
    // the service, and a timeout or a cancellation is safe to retry.
    let sent = false
    return Effect.gen(function* () {
      const token = yield* getToken(ref)
      const url = yield* baseUrl(token, options, ref)

      // Where the API takes the workspace as a body field, it is always the
      // token's: a credential is for one workspace, and the request schema of
      // such an operation has no workspace field for the caller to set.
      const body =
        meta.workspace === 'body' && isRecord(input.payload)
          ? { ...input.payload, [workspace.bodyField]: token.workspaceId }
          : input.payload

      const http = (yield* HttpClient.HttpClient).pipe(
        HttpClient.mapRequest((request) => {
          sent = true
          context.progress.sent = true
          const base = request.pipe(
            HttpClientRequest.prependUrl(url),
            HttpClientRequest.bearerToken(token.token),
            HttpClientRequest.setHeader('accept', 'application/json'),
          )
          return meta.workspace === 'header'
            ? HttpClientRequest.setHeader(
                base,
                workspace.header,
                token.workspaceId,
              )
            : base
        }),
        // Kept so that a success the schema rejects is not lost: its body
        // can be a secret the service returns only once.
        HttpClient.tap((response) =>
          response.status >= 200 && response.status < 300
            ? response.text.pipe(
                Effect.tap((text) =>
                  Effect.sync(() => {
                    arrived = { status: response.status, body: text }
                  }),
                ),
                Effect.ignore,
              )
            : Effect.void,
        ),
      )
      // The one place the generated clients are called by operation id and
      // not by name. `__tests__/operations.test.ts` calls every id through
      // here.
      // biome-ignore lint/plugin: dynamic dispatch over the generated clients; the public types come from `ManageApi`
      const client = SERVICES[ref.service].make(http) as unknown as AnyClient
      const operation = client[meta.id]
      if (operation === undefined) {
        return yield* Effect.die(
          new Error(`@cipherstash/manage: no generated operation ${meta.id}`),
        )
      }
      return yield* operation(...input.pathArgs, {
        payload: body,
        params: input.params,
      })
    }).pipe(
      Effect.catch(normalize(ref, meta, () => arrived)),
      Effect.timeoutOrElse({
        duration: Duration.millis(timeoutMs),
        orElse: () =>
          Effect.fail(
            new TimeoutError({
              ...ref,
              timeoutMs,
              sent,
              retryable: meta.readOnly || !sent,
              message: sent
                ? `${ref.operation} did not finish within ${timeoutMs} ms.${meta.readOnly ? '' : MAY_HAVE_TAKEN_EFFECT}`
                : `${ref.operation} did not start within ${timeoutMs} ms: getting a token took the whole time, and the request was not sent.`,
            }),
          ),
      }),
    )
  }

  const run = (
    input: Input,
    attemptNumber: number,
  ): Effect.Effect<unknown, ManageError, HttpClient.HttpClient> =>
    attempt(input).pipe(
      Effect.catch((error: ManageError) => {
        if (attemptNumber >= retries || !error.retryable) {
          return Effect.fail(error)
        }
        // Any error whose response can carry `Retry-After`, found by the
        // field and not by a list of classes.
        const asked =
          'retryAfterSeconds' in error && error.retryAfterSeconds !== undefined
            ? error.retryAfterSeconds * 1000
            : 0
        // Waiting longer than a whole attempt may take is the caller's
        // decision. The error says how long the service asked for.
        if (asked > timeoutMs) return Effect.fail(error)
        return Effect.sleep(
          Duration.millis(Math.max(asked, backoffMs(attemptNumber))),
        ).pipe(Effect.flatMap(() => run(input, attemptNumber + 1)))
      }),
    )
  const retried = checkInput(context, copied).pipe(
    Effect.flatMap(() => run(copied, 0)),
  )

  const withFetch =
    options.fetch === undefined
      ? retried
      : retried.pipe(
          Effect.provideService(FetchHttpClient.Fetch, options.fetch),
        )
  // `fetch` follows a redirect itself: a 301 or 302 would resend a write as
  // a bodyless GET to wherever it points, and a read's workspace header (and
  // the token, with a `fetch` that keeps it) would go there too. A 3xx is
  // returned as it is and becomes an error.
  return withFetch.pipe(
    Effect.provideService(FetchHttpClient.RequestInit, { redirect: 'manual' }),
    Effect.provide(FetchHttpClient.layer),
  )
}

/**
 * One call of a method: copies the input now, and returns the Effect that
 * does the rest. Anything thrown, now or later, becomes a failure. A defect
 * is a bug here or in something the caller supplied; it becomes an
 * `UnexpectedError`, so a call never throws, rejects or dies.
 */
const call = (
  context: Omit<CallContext, 'progress'>,
  getToken: ReturnType<typeof tokenSource>,
  args: ReadonlyArray<unknown>,
): Effect.Effect<unknown, ManageError> => {
  const unexpected = (cause: unknown) =>
    Effect.fail(
      new UnexpectedError({
        ...context.ref,
        cause,
        message: `${context.ref.operation} failed unexpectedly: ${errorMessage(cause)}`,
      }),
    )
  let copied: Input | ValidationError
  try {
    copied = copyInput(context, args)
  } catch (cause) {
    return unexpected(cause)
  }
  if (isManageError(copied)) return Effect.fail(copied)
  const input = copied

  // The call options follow the input, when the operation takes one.
  const { meta, ref } = context
  const given = args[meta.pathParams + (meta.input === 'none' ? 0 : 1)]
  const signal =
    isRecord(given) && isAbortSignal(given.signal) ? given.signal : undefined

  // Each run of the returned Effect is a call of its own, with its own
  // record of whether it has sent anything, and reads the signal as it
  // starts and not when the method was called.
  return Effect.suspend(() => {
    const progress = { sent: false }
    const run = invoke({ ...context, progress }, getToken, input).pipe(
      Effect.catchDefect(unexpected),
    )
    return signal === undefined ? run : raceSignal(run, signal, ref, progress)
  })
}

/**
 * Runs `run` until it finishes or `signal` fires, whichever is first. The
 * loser is interrupted, which aborts a `fetch` in flight and stops the
 * retries.
 */
const raceSignal = (
  run: Effect.Effect<unknown, ManageError>,
  signal: AbortSignal,
  ref: OperationRef,
  progress: { readonly sent: boolean },
): Effect.Effect<unknown, ManageError> => {
  const cancelled = () => {
    const { sent } = progress
    return new CancelledError({
      ...ref,
      sent,
      cause: signal.reason,
      message: sent
        ? `${ref.operation} was cancelled after the request was sent. The call may have taken effect.`
        : `${ref.operation} was cancelled before the request was sent.`,
    })
  }
  if (signal.aborted) return Effect.fail(cancelled())
  return Effect.raceFirst(
    run,
    Effect.callback<never, CancelledError>((resume, interrupted) => {
      signal.addEventListener('abort', () => resume(Effect.fail(cancelled())), {
        once: true,
        signal: interrupted,
      })
    }),
  )
}

/**
 * Builds the API object: one method per operation in the manifest. `wrap`
 * decides what a method returns. Throws a `RangeError` for a `timeoutMs` or
 * `retries` that is not a usable number.
 */
export const buildApi = <K extends Kind>(
  options: ManageOptions = {},
  wrap: (effect: Effect.Effect<unknown, ManageError>) => unknown,
): ManageApi<K> => {
  const api: Record<string, Record<string, unknown>> = {}
  const getToken = tokenSource(options)
  const limits = readLimits(options)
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
          wrap(call({ ref, meta, options, limits }, getToken, args))
      }
    }
  }
  // biome-ignore lint/plugin: built from the same manifest `ManageApi` is generated from
  return api as unknown as ManageApi<K>
}
