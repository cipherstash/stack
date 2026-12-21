/**
 * `@cipherstash/stack-prisma/stack`: one-call setup for the
 * `@cipherstash/stack` SDK against a Prisma 8 contract, for EQL (Encrypt
 * Query Language) v3.
 *
 * Most consumers need only {@link cipherstashFromStack}. The function:
 *
 *   - derives the v3 encryption schemas from your contract
 *   - constructs the `@cipherstash/stack` `Encryption` client from your
 *     `CS_*` environment variables or local profile
 *   - builds the SDK adapter
 *   - returns `extensions` and `middleware`, ready to spread into
 *     `postgres({...})`
 *
 * The remaining exports are the parts the function is built from. Use them
 * if you need to add your own logic, such as a custom keyset or
 * multi-tenant routing.
 *
 * This subpath imports `@cipherstash/stack` directly. If you implement
 * `CipherstashSdk` against a different SDK, use `./runtime` instead. Your
 * bundle then does not include `@cipherstash/stack`.
 */

export type {
  CipherstashFromStackV3Options,
  CipherstashFromStackV3Result,
} from '../stack/from-stack-v3'
export { cipherstashFromStack } from '../stack/from-stack-v3'
export type {
  V3ContractColumnEntry,
  V3ContractShape,
} from '../v3/derive-schemas-v3'
export {
  deriveStackSchemasV3,
  v3ContractColumnEntries,
} from '../v3/derive-schemas-v3'
export { assertV3SchemasAgree } from '../v3/from-stack-v3-validate'
export type { CipherstashV3Client } from '../v3/sdk-adapter-v3'
export { createCipherstashV3Sdk } from '../v3/sdk-adapter-v3'
