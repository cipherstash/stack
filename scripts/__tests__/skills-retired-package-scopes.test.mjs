/**
 * A published skill must not name a package that no longer exists.
 *
 * `skills/*` are published artefacts.
 * `languages/typescript/packages/cli/tsup.config.ts` copies them into the
 * `stash` tarball, and `installSkills()` copies them into a customer's
 * `.claude/skills/`. Nothing compiles a code sample in a skill: not `tsc`,
 * not Biome, and not any suite in this repo. An import that names a retired
 * scope therefore looks like a working one, until a customer pastes it and
 * gets `ERR_MODULE_NOT_FOUND`.
 *
 * The defect has happened: Prisma Next 0.17 retired the whole `@prisma-next/*`
 * scope and replaced it with `@prisma/orm-*`. The upgrade rewrote
 * `skills/stash-prisma/SKILL.md` for the new names. A later merge brought
 * back a section, from a branch cut before the upgrade, that imported
 * `rawSql` from `@prisma-next/postgres/migration`. Neither package name on
 * that line resolves. Every check passed.
 *
 * The rule bans a package, not the scope. The scope wildcard
 * `@prisma-next/*` stays allowed, because a skill sometimes has to say that
 * the scope is retired. `skills/stash-prisma` does that. A concrete member
 * of the scope, `@prisma-next/<something>`, is banned, because it can only
 * be an import. The check therefore catches the real defect and still
 * permits the sentence that warns about it.
 *
 * The check ignores the bare names `prisma-next` and
 * `prisma-next.config.ts`, because the pattern requires the leading `@`.
 * Prisma 8 replaced both, and the skill has to name them to say so.
 */

import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { REPO_ROOT } from './lib/repo-root.mjs'

const SKILLS_DIR = join(REPO_ROOT, 'skills')

/**
 * Package scopes that have been retired, with the replacement to name instead.
 *
 * Add an entry the same day a dependency renames its scope — the window this
 * guard covers is between the rename and the next reader of the skill, and
 * nothing else in the repo is watching it.
 */
const RETIRED_SCOPES = [
  {
    scope: '@prisma-next',
    replacement: '@prisma/orm-* (Prisma Next 0.17 renamed the whole scope)',
  },
]

/** Every `skills/<name>/SKILL.md`, as `{ name, path, text }`. */
function shippedSkills() {
  return readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => ({
      name: entry.name,
      path: join(SKILLS_DIR, entry.name, 'SKILL.md'),
    }))
    .filter(({ path }) => {
      try {
        readFileSync(path)
        return true
      } catch {
        return false
      }
    })
    .map((skill) => ({ ...skill, text: readFileSync(skill.path, 'utf8') }))
}

/**
 * Concrete members of `scope` named in `text`, with the 1-based line of each.
 *
 * The negative lookahead is what separates a package from the scope wildcard:
 * `@prisma-next/target-postgres` is a hit, `@prisma-next/*` is not.
 */
function retiredPackageReferences(text, scope) {
  const pattern = new RegExp(`${scope}/(?!\\*)[a-z0-9][a-z0-9._-]*`, 'gi')
  const hits = []
  text.split('\n').forEach((line, index) => {
    for (const match of line.matchAll(pattern)) {
      hits.push({ line: index + 1, specifier: match[0] })
    }
  })
  return hits
}

describe('shipped skills name no retired package scope', () => {
  const skills = shippedSkills()

  it('finds the skills to check', () => {
    // A zero-length scan passes every assertion below without reading a byte,
    // which is the one way this file could go quiet. `skills/` is a documented
    // part of the `stash` tarball, so a floor is safe to assert.
    expect(skills.length).toBeGreaterThanOrEqual(10)
    expect(skills.map((skill) => skill.name)).toContain('stash-prisma')
  })

  for (const { scope, replacement } of RETIRED_SCOPES) {
    it(`no skill imports from \`${scope}/\``, () => {
      const offenders = skills.flatMap(({ name, text }) =>
        retiredPackageReferences(text, scope).map(
          ({ line, specifier }) =>
            `skills/${name}/SKILL.md:${line} names \`${specifier}\` — use ${replacement}`,
        ),
      )
      expect(offenders).toEqual([])
    })
  }

  it('the scope wildcard itself stays allowed, so the retirement can be documented', () => {
    // `skills/stash-prisma` tells the reader the scope is retired, and must be
    // able to keep doing so. If the rule above ever widens to a bare scope
    // match, this fails rather than the sentence quietly disappearing.
    const prisma = skills.find((skill) => skill.name === 'stash-prisma')
    expect(prisma).toBeDefined()
    expect(prisma.text).toContain('@prisma-next/*')
    expect(retiredPackageReferences(prisma.text, '@prisma-next')).toEqual([])
  })
})
