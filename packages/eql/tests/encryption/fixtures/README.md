# EQL encryption fixtures

| File | Written by | Regenerated? |
| --- | --- | --- |
| `v4_rows.json` | the Go SDK's `TestV4RowsMatchTheCommittedFixture` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_queries.json` | the by-name dispatch in `tests/v4_types.rs` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_ordered_queries.json` | the by-name dispatch in `tests/v4_order.rs` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_ordered_rows.json` | the Go SDK's `TestV4OrderedRowsMatchTheCommittedFixture` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_ledger_queries.json` | the by-name dispatch in `tests/v4_date_time_numeric.rs` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_ledger_rows.json` | the Go SDK's `TestV4LedgerRowsMatchTheCommittedFixture` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `text_eq_query.json`, `ste_vec_selectors.json` | `tests/text_eq.rs`, `tests/ste_vec_selectors.rs` | yes, see each test, then `pnpm run code:fix` |
| `v4_smallint_rows.json` | the Go SDK's `TestV4SmallintRowsMatchTheCommittedFixture` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `v4_json_rows.json` | the Go SDK's `TestV4JSONRowsMatchTheCommittedFixture` | yes, with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix` |
| `stored_v4_rows_v1.json` | copied from `v4_rows.json` at the next build | **never: frozen** |
| `stored_v4_json_rows_v1.json` | copied from `v4_json_rows.json`: the v1 stored format of the `Json` type | **never: frozen** |

Every file here is Biome-formatted. After regenerating one, by a Rust test
or by the Go SDK's tests, run `pnpm run code:fix` before committing. The
readers compare the parsed JSON, so the layout does not fail them.

`v4_ordered_queries.json` and `v4_ordered_rows.json` are not frozen: their
`op` bytes are the order terms Stack Encrypt writes today, so a change that moves
those bytes regenerates both together (Go writes the rows, Rust writes the
queries, each with `EQL_UPDATE_FIXTURES=1`, then `pnpm run code:fix`). No frozen
`stored_v4_ordered_rows_*` file exists yet; one is cut once the order-term
bytes are final.

## `stored_v4_rows_v1.json` (FROZEN)

`Profile` rows the Go SDK's generated code stored with the `next` build, one
value of every EQL v4 type that build produced. Types made producible since
are sealed into their own regenerable row fixtures (see the table above),
the date, timestamp and numeric types by their own Go model (`Ledger`) into
`v4_ledger_rows.json`; a later frozen file covers them once it is cut.
`v4_rows.json` proves
the Go SDK and Rust agree *today* and is regenerated when the encoding moves.
This file is the opposite: it is never regenerated or edited, so a change
that breaks rows already stored fails instead of being regenerated away.

- `tests/v4_types.rs` (`frozen_rows_the_go_sdk_stored_still_open`) parses
  every stored value as its v4 type and opens it to the row's plaintext.
- `tests/v4_types.rs` (`frozen_rows_open_under_the_rc_prefix`) opens every
  stored value to the row's plaintext with `rc:1:` as the prefix of each `c`.
- `tests/scalars_from_typed_output.rs`
  (`opens_the_frozen_active_column_that_the_go_sdk_stored`) builds the
  typed output of each `active` value and opens it with a declaration.
- `tests/text_search_from_typed_output.rs`
  (`given_the_frozen_rows_that_the_go_sdk_stored`) builds the typed output
  of each `name` value, a `TextMatch`, and opens it with a declaration. A
  declaration seals each plaintext of `name` to the frozen `v`, `i`, and
  `bf`.
- `languages/golang/encrypt/eql_v4_test.go` (`TestFrozenV4RowsStillOpen`)
  seals the rows' plaintexts again and requires the same envelopes and
  terms (everything but each `c`), and opens every committed `c`.
- `languages/golang/encrypt/eql_v4_test.go`
  (`TestV4ValuesUnderTheRCPrefixOpen`) opens every row to its plaintexts
  with `rc:1:` as the prefix of each `c`.

Nothing writes this file and no environment variable redirects any of these
tests to another file. **If any of these tests fails, the change broke stored
data.** Do
not regenerate the file. Fix the change, or, for a deliberate change to the
stored format, add `stored_v4_rows_v2.json` beside this one, keep v1, and
say in the CHANGELOG how v1 rows migrate.

**Formatting is the one exception, for both frozen files.** `pnpm run
code:fix` may change a frozen file's layout, as Biome formats every JSON
file in the repository. Its parsed JSON must never change that way. Every
reader parses the file, so a layout change cannot fail a test.

## `stored_v4_json_rows_v1.json` (FROZEN)

`Setting` rows the Go SDK's generated code stored as the storage-only `Json`
type (`public.eql_v4_json`), in its v1 stored format: a raw document, a
document of a Go type, and a map. Each stored value is `{v, i, c}`, and `c`
holds the document's JSON text in one text leaf. The file follows the same
rule as `stored_v4_rows_v1.json`: it is never regenerated or edited, and
only its layout may change, by `pnpm run code:fix`.

- `tests/v4_types.rs` (`frozen_json_rows_the_go_sdk_stored_still_open`)
  parses every stored value as `Json` and opens it to the row's document.
- `languages/golang/encrypt/eql_v4_json_test.go`
  (`TestFrozenV4JSONRowsStillOpen`) seals the rows' documents again and
  requires the same envelopes (everything but each `c`), and opens every
  committed `c`.

**If either test fails, the change broke stored documents.** Do not
regenerate the file. For a deliberate change to the stored format, add
`stored_v4_json_rows_v2.json` beside this one and keep v1.

The data-plan records Stack Encrypt stores outside EQL are frozen the same
way in `packages/stack-encrypt/tests/fixtures/stored_rows_v1.json`.
