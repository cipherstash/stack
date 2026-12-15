/**
 * The oldest Node.js major `stash` supports. Keep it equal to the `engines`
 * floor in this package's `package.json`.
 */
export const MIN_NODE_MAJOR = 24

/** Whether a `process.versions.node` string meets {@link MIN_NODE_MAJOR}. */
export function meetsMinimumNode(version: string): boolean {
  const major = Number(version.split('.')[0])
  return Number.isFinite(major) && major >= MIN_NODE_MAJOR
}
