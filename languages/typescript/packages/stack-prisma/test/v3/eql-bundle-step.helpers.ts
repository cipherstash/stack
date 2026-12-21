/**
 * Finds the EQL install bundle among the `execute` steps of a migration
 * operation.
 *
 * An upgrade operation from eql-3.1.0 on has three steps. The first records
 * the customer's indexes, the second is the bundle, and the third rebuilds
 * the indexes (see `src/migration/eql-index-rebuild-v3.ts`). The older
 * operations have the bundle as their only step. A test that wants the
 * bundle must find it by content, not by position.
 */

interface OpWithSteps {
  readonly execute?: ReadonlyArray<{ readonly sql?: unknown }>
}

/** Every bundle starts by dropping the schema it is about to create. */
export function isEqlBundleSql(sql: string): boolean {
  return sql.includes('DROP SCHEMA IF EXISTS eql_v3 CASCADE')
}

/** The bundle SQL of every step of `op` that is a bundle, in step order. */
export function eqlBundleSqlOf(op: OpWithSteps | undefined): string[] {
  return (op?.execute ?? [])
    .map((step) => step.sql)
    .filter((sql): sql is string => typeof sql === 'string')
    .filter(isEqlBundleSql)
}

/** The bundle SQL of `op`. Throws unless `op` has exactly one bundle step. */
export function onlyEqlBundleSqlOf(op: OpWithSteps | undefined): string {
  const bundles = eqlBundleSqlOf(op)
  const [bundle] = bundles
  if (bundles.length !== 1 || bundle === undefined) {
    throw new Error(
      `expected one EQL bundle step in the operation, found ${bundles.length}`,
    )
  }
  return bundle
}
