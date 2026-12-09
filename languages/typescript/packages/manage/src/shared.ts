/** What both entry points export: errors, auth types and the API's data types. */
export type { Result } from '@byteslice/result'
export type {
  AuthErrorCode,
  AuthFailure,
  AuthStrategy,
  TokenResult,
} from './auth.js'
export type { OperationMeta } from './client.js'
export {
  AuthenticationError,
  CancelledError,
  ConflictError,
  ForbiddenError,
  InvalidRequestError,
  isManageError,
  type ManageError,
  type ManageErrorType,
  NetworkError,
  NotFoundError,
  type OperationRef,
  RateLimitedError,
  ResponseDecodeError,
  ServerError,
  type Service,
  TimeoutError,
  UnauthorizedError,
  UnexpectedError,
  UnexpectedStatusError,
  UsageLimitError,
  ValidationError,
} from './errors.js'
export type { ManageApi } from './generated/api.generated.js'
export type * as Cts from './generated/cts.generated.js'
export { operations } from './generated/operations.generated.js'
export type * as ZeroKms from './generated/zerokms.generated.js'
export type { CallOptions } from './method.js'
