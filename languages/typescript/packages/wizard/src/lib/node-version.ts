/**
 * The oldest Node.js major the wizard supports. Keep it equal to the
 * `engines` floor in this package's `package.json`; a test checks that.
 * npm and pnpm only warn on an `engines` mismatch, so the wizard checks for
 * itself before it starts.
 */
export const MIN_NODE_MAJOR = 24

/** Whether a `process.versions.node` string meets {@link MIN_NODE_MAJOR}. */
export function meetsMinimumNode(version: string): boolean {
  const major = Number(version.split('.')[0])
  return Number.isFinite(major) && major >= MIN_NODE_MAJOR
}

/** The message to show when `version` is too old, or `undefined` if it is not. */
export function nodeVersionError(version: string): string | undefined {
  if (meetsMinimumNode(version)) return undefined
  return `The CipherStash Wizard needs Node.js ${MIN_NODE_MAJOR} or later. This is Node.js ${version}.`
}
