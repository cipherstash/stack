---
'@cipherstash/stack-prisma': minor
---

Move the bundled EQL v3 migrations to **eql-3.1.0**. Its install SQL changes
the version stamp (`eql_v3.version()` returns `'3.1.0'` and the `eql_v3`
schema comment reads `'3.1.0'`) and the ORE block comparator behind every
ordered ORE operator and the ORE operator class. The comparator now runs a
constant number of operations whatever two values share, closing a timing
leak. Ordering results are unchanged for well-formed values, but a block-ORE
text value with a malformed or mismatched-width term now raises on every
comparison against it. Check your `_ore` text columns before migrating; see
[U-001](../../../../packages/eql/docs/upgrading/v3.1.md#u-001-block-ore-text-comparisons-check-every-term).
No domain, wire format or index term changes.

The bundle also has the other SQL changes of EQL 3.1.0. The
`@cipherstash/eql` changelog lists them. One change can affect a query. A
comparison of an encrypted column with a query operand from another domain
now raises. Before, that comparison returned no rows.

The bundle is now about 3.5 MB. It was about 2.6 MB.

Two artefacts carry the new bundle:

- A new upgrade edge, `20261005T0000_upgrade_eql_v3_3_1_0`, carrying the
  invariant `cipherstash:upgrade-eql-v3-bundle-3.1.0-v1`. Existing databases
  re-install through it on the next `prisma contract emit` or
  `prisma migration plan`, followed by `prisma db migrate`. **`migrate` alone
  is not enough**: only emit and plan copy the new directory into your repo.
- The baseline install migration `20260601T0100_install_eql_v3_bundle`, which
  now bakes 3.1.0 and gains a sixth op, a no-SQL carrier for the new
  invariant, so fresh databases land on 3.1.0 from the single all-additive
  genesis edge and `db init` keeps working.

**A 1.2.x database walks one edge. A 1.0.0 or 1.1.x database walks three.**
1.2.x shipped eql-3.0.6, so `migrate` walks only the 3.1.0 edge. 1.0.0 and
1.1.x shipped eql-3.0.4, so `migrate` walks the 3.0.5, 3.0.6 and 3.1.0 edges in
one transaction, re-installing the bundle three times. As with every EQL
upgrade, each re-install opens with `DROP SCHEMA IF EXISTS eql_v3 CASCADE`:
re-run your grant script. The 3.1.0 edge rebuilds indexes on encrypted columns
itself. The 3.0.5 and 3.0.6 edges do not. So a database that walks three edges
still needs the extra index step in the package README.

**The upgrade needs lock memory.** The 3.1.0 edge holds about 10,800 locks
until `prisma db migrate` commits, and the three-edge walk holds about 30,000.
PostgreSQL with default settings reserves memory for 6,400. If the run stops
with `out of shared memory`, the database is unchanged: set
`max_locks_per_transaction` to `512`, restart PostgreSQL, and run it again.

**Action required, including on 1.2.x: the baseline changed again.** 1.2.0
and 1.2.1 shipped the baseline at eql-3.0.6, and this release changes those
published bytes. 1.0.0 to 1.1.1 shipped it at eql-3.0.4. If your project has a
`migrations/cipherstash/` directory generated against any earlier version,
delete it and regenerate it, **after every existing database has migrated**:

```bash
rm -rf migrations/cipherstash
prisma contract emit
```

This release also moves to Prisma 8, and that upgrade has an order to keep:
sign every existing database before the first `prisma contract emit` or
`prisma migration plan`, or Prisma can neither sign nor migrate it. Follow "Upgrading from Prisma Next
0.17" in the package README first, and do the delete as its last step.

Your database keeps its record of what it applied, so no migration runs twice.
If you skip the delete, a fresh `db init` from a 1.2.x directory refuses with
`Operation cipherstash.upgrade-eql-v3-bundle-3.1.0 has class "data" which is
not allowed by policy.` From a 1.0.0 or 1.1.x directory it refuses on the 3.0.5
edge instead. See "Keeping `migrations/cipherstash/` current" in the package README.

**Why the baseline was re-emitted rather than given a second genesis edge.**
The 3.0.5 and 3.0.6 entries said this trade must be re-argued on adoption
numbers at each bump. Unlike the 3.0.6 re-emit, this one changes a published
baseline. The team chose it on these numbers: `@cipherstash/stack-prisma` had
481 npm downloads in the 30 days to 3 October 2026, and 384 in the last 7 of
those days, 305 of them on the 1.2.0 release day. The append-only alternative,
a second `from: null` genesis edge, would add another permanent copy of the
bundle. That choice was made when 3.1.0 changed only the version stamp. The
other SQL changes came after it. They do not alter the trade, because every
database reaches the same bundle either way.
