/**
 * The `params` view the SQL runtime hands to `beforeEncode`, for tests that
 * run the middleware without a runtime.
 *
 * Prisma publishes the type and the walk that orders the parameters, and
 * from rc.29 it keeps its own constructor private. This is the same
 * contract: entries in the plan's canonical order, values read through
 * earlier writes, and the plan's own array handed back when nothing wrote.
 */

import type { SqlParamRefMutator } from '@prisma/orm-family-sql/relational-core'
import {
  type AnyParamRef,
  collectOrderedParamRefs,
} from '@prisma/orm-family-sql/relational-core/ast'
import type { SqlExecutionPlan } from '@prisma/orm-family-sql/relational-core/plan'

export interface TestParamRefMutator extends SqlParamRefMutator {
  currentParams(): readonly unknown[]
}

export function createSqlParamRefMutator(
  plan: SqlExecutionPlan,
): TestParamRefMutator {
  const refs: readonly AnyParamRef[] = plan.ast
    ? collectOrderedParamRefs(plan.ast)
    : []
  let written: unknown[] | undefined

  const write = (ref: unknown, value: unknown) => {
    const index = refs.indexOf(ref as AnyParamRef)
    if (index < 0) return
    written ??= [...plan.params]
    written[index] = value
  }

  const mutator = {
    *entries() {
      for (const [index, ref] of refs.entries()) {
        yield {
          ref,
          value: (written ?? plan.params)[index],
          codecId: ref.codec?.codecId,
        }
      }
    },
    replaceValue: write,
    replaceValues(updates: Iterable<{ ref: unknown; newValue: unknown }>) {
      for (const { ref, newValue } of updates) write(ref, newValue)
    },
    currentParams: () =>
      written === undefined ? plan.params : Object.freeze([...written]),
  }
  return mutator as unknown as TestParamRefMutator
}
