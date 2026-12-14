/**
 * The errors a management call can fail with.
 *
 * The two OpenAPI documents declare almost every error response with a status
 * and a one-line description and no body, so a generated client can say "401"
 * and nothing else. The services do send bodies: ZeroKMS sends its 401 as
 * `{ error, error_description }` JSON and its other 4xx as lowercase plain
 * text, and CTS mostly sends a plain-text sentence. `fromResponse` reads whichever arrives, adds the description the
 * document gives that status on that operation, and sorts the result into one
 * of the classes below so a caller can branch on `_tag` (or `type`) and print
 * `message` as it is.
 */
import type { AuthErrorCode } from '@cipherstash/auth'
import * as Data from 'effect/Data'

export type Service = 'cts' | 'zerokms'

/** Which call failed. Present on every error. */
export interface OperationRef {
  /** The service the call went to. */
  readonly service: Service
  /** The SDK method, for example `keysets.create`. */
  readonly operation: string
  readonly method: string
  readonly path: string
}

interface HttpFailure extends OperationRef {
  /** The HTTP status the service answered with. */
  readonly status: number
  /**
   * A machine-readable code from the response body, when it had one: the
   * `cs_code` field, or else the `error` field (for example `missing_token`).
   */
  readonly code: string | undefined
  /** What the service said, when it said anything. */
  readonly detail: string | undefined
  /** What the API reference says this status means for this operation. */
  readonly description: string | undefined
  /** Whether the API reference lists this status for this operation. */
  readonly documented: boolean
  /** A sentence that is safe to show a person. */
  readonly message: string
}

/** On an error whose response can say when to try again. */
export interface RetryAfter {
  /** Seconds to wait, from the `Retry-After` header, when it was sent. */
  readonly retryAfterSeconds: number | undefined
}

/** The request was not sent: the input does not match the API's schema. */
export class ValidationError extends Data.TaggedError('ValidationError')<
  OperationRef & {
    readonly message: string
    /** One line per problem, each starting with the path of the field. */
    readonly issues: ReadonlyArray<string>
  }
> {
  readonly type = 'VALIDATION' as const
  readonly retryable = false
}

/** No token could be obtained, so the request was not sent. */
export class AuthenticationError extends Data.TaggedError(
  'AuthenticationError',
)<
  OperationRef & {
    readonly message: string
    /**
     * The `@cipherstash/auth` error code, for example `NOT_AUTHENTICATED`.
     * A strategy of your own can fail with a code of its own, so this is any
     * string: give a `switch` over it a `default`.
     */
    readonly reason: AuthErrorCode | (string & {}) | undefined
    /** Guidance from `@cipherstash/auth`, when it gave any. */
    readonly help: string | undefined
    readonly cause: unknown
  }
> {
  readonly type = 'AUTHENTICATION' as const
  readonly retryable = false
}

/** 400 or 422: the service rejected the request as invalid. */
export class InvalidRequestError extends Data.TaggedError(
  'InvalidRequestError',
)<HttpFailure> {
  readonly type = 'INVALID_REQUEST' as const
  readonly retryable = false
}

/** 401: the service did not accept the token. */
export class UnauthorizedError extends Data.TaggedError(
  'UnauthorizedError',
)<HttpFailure> {
  readonly type = 'UNAUTHORIZED' as const
  readonly retryable = false
}

/** 402: the workspace is over its usage limit, or its organisation is not provisioned. */
export class UsageLimitError extends Data.TaggedError(
  'UsageLimitError',
)<HttpFailure> {
  readonly type = 'USAGE_LIMIT' as const
  readonly retryable = false
}

/** 403: the credential is valid but may not do this. */
export class ForbiddenError extends Data.TaggedError(
  'ForbiddenError',
)<HttpFailure> {
  readonly type = 'FORBIDDEN' as const
  readonly retryable = false
}

/** 404: the thing the request names does not exist in this workspace. */
export class NotFoundError extends Data.TaggedError(
  'NotFoundError',
)<HttpFailure> {
  readonly type = 'NOT_FOUND' as const
  readonly retryable = false
}

/** 409 or 412: the request conflicts with what already exists. */
export class ConflictError extends Data.TaggedError(
  'ConflictError',
)<HttpFailure> {
  readonly type = 'CONFLICT' as const
  readonly retryable = false
}

/** 429: too many requests. */
export class RateLimitedError extends Data.TaggedError('RateLimitedError')<
  HttpFailure & RetryAfter
> {
  readonly type = 'RATE_LIMITED' as const
  readonly retryable = true
}

/** 5xx: the service failed. */
export class ServerError extends Data.TaggedError('ServerError')<
  HttpFailure &
    RetryAfter & {
      /**
       * Whether sending the same call again is safe. True for a 503, where the
       * service did not act on the request. True for a 502 or a 504 only when
       * the operation reads: a write may have happened behind the gateway.
       */
      readonly retryable: boolean
    }
> {
  readonly type = 'SERVER_ERROR' as const
}

/** Any other status the API reference does not account for. */
export class UnexpectedStatusError extends Data.TaggedError(
  'UnexpectedStatusError',
)<HttpFailure> {
  readonly type = 'UNEXPECTED_STATUS' as const
  readonly retryable = false
}

/** The request did not get an answer: DNS, connection, TLS, or an aborted body. */
export class NetworkError extends Data.TaggedError('NetworkError')<
  OperationRef & {
    readonly message: string
    /** What `fetch` failed with, when it said. Never the request. */
    readonly cause: unknown
    /**
     * Whether sending the same call again is safe: true only when the
     * operation reads. A write may have reached the service before the
     * connection was lost.
     */
    readonly retryable: boolean
  }
> {
  readonly type = 'NETWORK' as const
}

/** The call took longer than the configured timeout. */
export class TimeoutError extends Data.TaggedError('TimeoutError')<
  OperationRef & {
    readonly message: string
    readonly timeoutMs: number
    /**
     * Whether sending the same call again is safe. True when the operation
     * reads, and when the time ran out before the request was sent (while
     * the token was being fetched). Otherwise a write may have happened.
     */
    readonly retryable: boolean
    /** Whether the request had been handed to `fetch` when the time ran out. */
    readonly sent: boolean
  }
> {
  readonly type = 'TIMEOUT' as const
}

/**
 * The service answered with success, but the body does not match the schema
 * this SDK was generated from. The call may have taken effect. Upgrading
 * `@cipherstash/manage` is the usual fix.
 *
 * There is no `cause`. The underlying error holds the response body, which
 * can contain a secret the service returns once, and the request, which
 * carries the token.
 *
 * The body is kept, out of sight: `body()` returns it, and nothing that
 * prints, serialises or walks the error can reach it. `accessKeys.create`,
 * `actors.create`, `clients.create`, `clients.createDevice` and
 * `keysets.create` with a `client` return a secret once, so when one of them
 * fails this way the secret is still there to read.
 */
export class ResponseDecodeError extends Data.TaggedError(
  'ResponseDecodeError',
)<
  OperationRef & {
    readonly message: string
    readonly status: number | undefined
    /** One line per problem: the path of the field and what was expected. */
    readonly issues: ReadonlyArray<string>
  }
> {
  readonly type = 'RESPONSE_DECODE' as const
  readonly retryable = false

  /**
   * The response body as text, when one arrived. It can hold a secret, so it
   * is not a property: logging the error does not log it.
   */
  body(): string | undefined {
    return BODIES.get(this)
  }
}

const BODIES = new WeakMap<ResponseDecodeError, string>()

/** Attaches the response body to `error`, where only `body()` finds it. */
export const keepBody = (
  error: ResponseDecodeError,
  body: string | undefined,
): ResponseDecodeError => {
  if (body !== undefined && body !== '') BODIES.set(error, body)
  return error
}

/**
 * The caller's `AbortSignal` fired before the call finished. Whether the
 * request reached the service depends on when: `sent` says whether it had
 * been handed to `fetch`.
 */
export class CancelledError extends Data.TaggedError('CancelledError')<
  OperationRef & {
    readonly message: string
    /** Whether the request had been handed to `fetch` when the signal fired. */
    readonly sent: boolean
    /** The signal's `reason`. */
    readonly cause: unknown
  }
> {
  readonly type = 'CANCELLED' as const
  readonly retryable = false
}

/**
 * Something failed that this package did not expect, such as a bug in it or
 * in the `fetch` it was given. Whether the request was sent is not known.
 */
export class UnexpectedError extends Data.TaggedError('UnexpectedError')<
  OperationRef & { readonly message: string; readonly cause: unknown }
> {
  readonly type = 'UNEXPECTED' as const
  readonly retryable = false
}

/** Every error a management call can fail with. */
export type ManageError =
  | ValidationError
  | AuthenticationError
  | InvalidRequestError
  | UnauthorizedError
  | UsageLimitError
  | ForbiddenError
  | NotFoundError
  | ConflictError
  | RateLimitedError
  | ServerError
  | UnexpectedStatusError
  | NetworkError
  | TimeoutError
  | ResponseDecodeError
  | UnexpectedError
  | CancelledError

/** The `type` of every {@link ManageError}. */
export type ManageErrorType = ManageError['type']

/** A value that is an object and not null. Arrays count. */
export const isObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === 'object' && u !== null

// Typed so that a class added to `ManageError` and not here does not compile.
const TAGS = {
  ValidationError: true,
  AuthenticationError: true,
  InvalidRequestError: true,
  UnauthorizedError: true,
  UsageLimitError: true,
  ForbiddenError: true,
  NotFoundError: true,
  ConflictError: true,
  RateLimitedError: true,
  ServerError: true,
  UnexpectedStatusError: true,
  NetworkError: true,
  TimeoutError: true,
  ResponseDecodeError: true,
  UnexpectedError: true,
  CancelledError: true,
} satisfies Record<ManageError['_tag'], true>

/** Whether `u` is one of this package's errors. */
export const isManageError = (u: unknown): u is ManageError =>
  isObject(u) &&
  typeof u._tag === 'string' &&
  Object.hasOwn(TAGS, u._tag) &&
  'operation' in u

/** How each service is named in a message. */
export const SERVICE_LABEL: Readonly<Record<Service, string>> = {
  cts: 'CTS',
  zerokms: 'ZeroKMS',
}

// ---------------------------------------------------------------------------
// Reading an error response
// ---------------------------------------------------------------------------

/** What an error response body said, in whatever form it arrived. */
export interface ErrorBody {
  readonly code: string | undefined
  readonly detail: string | undefined
}

const MAX_DETAIL = 500

const text = (value: unknown): string | undefined =>
  typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined

const clip = (value: string): string =>
  value.length > MAX_DETAIL ? `${value.slice(0, MAX_DETAIL)}…` : value

/**
 * Reads an error body. Understands the OAuth-style JSON both services use
 * (`error`, `error_description`, `cs_code`), the common `message` and `detail`
 * fields, and plain text. HTML is dropped: it is a proxy's error page, and
 * nothing in it helps the caller.
 */
export const parseErrorBody = (
  raw: string,
  contentType: string | undefined,
): ErrorBody => {
  const body = raw.trim()
  if (body === '') return { code: undefined, detail: undefined }

  const looksJson =
    contentType?.includes('json') === true ||
    body.startsWith('{') ||
    body.startsWith('[') ||
    body.startsWith('"')
  if (looksJson) {
    try {
      const parsed: unknown = JSON.parse(body)
      if (typeof parsed === 'string') {
        return { code: undefined, detail: clip(parsed) }
      }
      if (isObject(parsed)) {
        const fields = parsed
        // An array, or an object with none of the fields above, is shown as
        // it arrived: the service said something, and dropping it leaves the
        // caller with a bare status.
        const detail =
          text(fields.error_description) ??
          text(fields.message) ??
          text(fields.detail) ??
          body
        return {
          code: text(fields.cs_code) ?? text(fields.error) ?? text(fields.code),
          detail: clip(detail),
        }
      }
    } catch {
      // Not JSON after all. Fall through and treat it as text.
    }
  }

  if (
    contentType?.includes('html') === true ||
    /^<(!doctype|html)/i.test(body)
  ) {
    return { code: undefined, detail: undefined }
  }
  return { code: undefined, detail: clip(body) }
}

const STATUS_TEXT: Readonly<Record<number, string>> = {
  400: 'Bad request',
  401: 'Unauthorized',
  402: 'Payment required',
  403: 'Forbidden',
  404: 'Not found',
  409: 'Conflict',
  412: 'Precondition failed',
  422: 'Unprocessable',
  429: 'Too many requests',
  500: 'Internal server error',
  502: 'Bad gateway',
  503: 'Service unavailable',
  504: 'Gateway timeout',
}

const HINTS: Readonly<Record<number, string>> = {
  401: 'Check that the credential is for this workspace and has not been revoked.',
  403: 'The credential is valid but its role does not allow this. Use an access key or a login with the role the operation needs.',
  429: 'Wait before sending more requests.',
}

/** `value`, ending in a full stop unless it already ends a sentence. */
export const sentence = (value: string): string =>
  /[.!?]$/.test(value) ? value : `${value}.`

/** `value` with a capital first letter: ZeroKMS writes its messages in lowercase. */
const capitalise = (value: string): string =>
  value.charAt(0).toUpperCase() + value.slice(1)

/** The message for an HTTP failure: what failed, what the service said, what the reference says, what to do. */
export const describeHttpFailure = (
  ref: OperationRef,
  status: number,
  body: ErrorBody,
  description: string | undefined,
): string => {
  const parts = [
    `${ref.operation} failed with ${status} ${STATUS_TEXT[status] ?? 'error'} from ${SERVICE_LABEL[ref.service]}.`,
  ]
  if (body.detail !== undefined) parts.push(sentence(capitalise(body.detail)))
  // The reference's line adds the operation-specific cause ("the device
  // already has a client in this workspace"). Skip it when it is empty or
  // only restates the status.
  if (description !== undefined && description !== '') {
    const restatesStatus =
      description.toLowerCase() === (STATUS_TEXT[status] ?? '').toLowerCase()
    if (!restatesStatus && description !== body.detail) {
      parts.push(sentence(description))
    }
  }
  const hint = HINTS[status]
  if (hint !== undefined) parts.push(hint)
  return parts.join(' ')
}

/**
 * Reads a `Retry-After` header: a number of seconds, or an HTTP date. An
 * empty or unreadable header is `undefined`, not zero.
 */
export const parseRetryAfter = (
  header: string | undefined,
  now: number = Date.now(),
): number | undefined => {
  const value = header?.trim() ?? ''
  if (value === '') return undefined
  if (/^\d+(\.\d+)?$/.test(value)) return Number(value)
  const date = Date.parse(value)
  return Number.isNaN(date) ? undefined : Math.max(0, (date - now) / 1000)
}

/**
 * Builds the error for a response whose status is not a success: a 4xx, a
 * 5xx, or a 3xx that `fetch` did not follow.
 */
export const fromResponse = (
  ref: OperationRef,
  response: {
    readonly status: number
    readonly body: string
    readonly contentType: string | undefined
    readonly retryAfter: string | undefined
  },
  /** The error statuses the API reference lists for this operation. */
  documentedErrors: Readonly<Record<string, string>>,
  /** Whether the operation only reads, so sending it twice is harmless. */
  readOnly: boolean,
): ManageError => {
  const { status } = response
  const body = parseErrorBody(response.body, response.contentType)
  const documented = String(status) in documentedErrors
  const description = documentedErrors[String(status)] || undefined
  const fields: HttpFailure = {
    ...ref,
    status,
    code: body.code,
    detail: body.detail,
    description,
    documented,
    message: describeHttpFailure(ref, status, body, description),
  }

  switch (status) {
    case 400:
    case 422:
      return new InvalidRequestError(fields)
    case 401:
      return new UnauthorizedError(fields)
    case 402:
      return new UsageLimitError(fields)
    case 403:
      return new ForbiddenError(fields)
    case 404:
      return new NotFoundError(fields)
    case 409:
    case 412:
      return new ConflictError(fields)
    case 429:
      return new RateLimitedError({
        ...fields,
        retryAfterSeconds: parseRetryAfter(response.retryAfter),
      })
    default:
      return status >= 500
        ? new ServerError({
            ...fields,
            retryAfterSeconds: parseRetryAfter(response.retryAfter),
            retryable:
              status === 503 ||
              (readOnly && (status === 502 || status === 504)),
          })
        : new UnexpectedStatusError(fields)
  }
}
