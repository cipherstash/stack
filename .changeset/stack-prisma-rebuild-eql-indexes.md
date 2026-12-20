---
'@cipherstash/stack-prisma': patch
'stash': patch
---

The EQL 3.1.0 upgrade migration rebuilds the indexes on encrypted columns.

An EQL upgrade drops the `eql_v3` schema and creates it again, and PostgreSQL
drops every index over an `eql_v3.*` function with the schema. Prisma 8 checks
the database against the contract after it migrates, so it refused the upgrade
with `MIGRATION.SCHEMA_VERIFY_FAILED` while such indexes were declared.

The upgrade now does three things in one transaction. It records every index that
depends on the `eql_v3` schema. It installs EQL 3.1.0. It then builds each
index again from the recorded definition. Each index keeps its name,
definition, comment, and statistics targets.

`stash eql upgrade` already worked this way.

- A database that version 1.2 of this package built (EQL 3.0.6) needs no extra
  step for its indexes.
- A database on EQL 3.0.4 or 3.0.5 still needs the extra step in the README.
  The earlier upgrade migrations are published, so they do not rebuild
  indexes.
- The upgrade rebuilds ordinary indexes only. A view, a row security policy,
  or a generated column can also depend on the `eql_v3` schema. The upgrade
  now stops before it changes the database, and its error lists each such
  object. Before, PostgreSQL dropped those objects without a word.
- A table with such an index is locked until `prisma db migrate` finishes.

The README also says what to do when a database more than one EQL version
behind stops with `out of shared memory`. The `stash-prisma` and
`stash-indexing` skills ship in the `stash` package. Both now describe the
new behaviour.
