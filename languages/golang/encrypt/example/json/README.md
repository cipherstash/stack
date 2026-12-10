# Typed encrypted JSON document example

This program stores a Go `Profile` struct as one encrypted EQL v4 JSON column.
It finds a row by containment, compares an ordered path, finds a row where one
visit passes two tests, finds a row by one jsonpath predicate, decrypts a whole
profile, and opens only the visit times from another query.

## Run

You need Go 1.26.10 or later, PostgreSQL with the EQL v4 SQL bundle installed, a `DATABASE_URL`
pointing to it, and CipherStash credentials. `stash auth login` writes a
developer profile; the `CS_*` environment variables also work. The example
creates a temporary table, so it does not leave data behind.

From the repository root:

```sh
mise run wasm:guest:build:eql
mise run wasm:auth-guest:build
export DATABASE_URL='postgres://localhost:5432/your_database'
cd languages/golang/encrypt/example
go run ./json
```

For a fresh database, install the `eql-v4-install.sql` asset attached to the
Go module release before running the program. The guest builds are needed in
a repository checkout because its WASM files are not committed. A tagged Go
module version carries them.

## Change the model

The declaration is in `model.go`. `stashgen` writes `customer_stash.go` from
its `stash` tags. After changing the struct or tags, run this from
`languages/golang/encrypt/example`, the example's module, and commit the
changed generated file:

```sh
go generate ./json
```

`Profile` uses `encoding/json` for the document shape. The
`ordered=$.age;$.visits[*].at;$.visits[*].place` tag adds an ordering term
for each of those paths. Because `at` and `place` are ordered members of
each visit, the generated `Fields.Profile.Elements.Visits.Match` tests both
on one visit. The generated `Paths` names them as the JSON nests them:

```go
q, err := Fields.Profile.Elements.Visits.Match(ctx, cipher, encrypt.JSONReadOptions{},
	encrypt.AtPath(Paths.Profile.Visits.Place).Eq("home"),
	encrypt.AtPath(Paths.Profile.Visits.At).Gt(15),
)
// SELECT id FROM customers WHERE eql_v4.json_tree_element_match(profile, $1::eql_v4.query_json_elements)
```

`Paths.Profile.Visits.At` has the Go type of `Visit.At`, `int64`, so
`Gt("15")` does not compile, and neither does a predicate on another
array's member. Ada has a visit at home and a visit after 15, but no one
visit that is both, so only Bea's row matches.

`Fields.Profile.Match` takes a whole filter as one jsonpath predicate and its
variables, as plaintext `jsonb_path_match` does, and binds as one parameter:

```go
q, err := Fields.Profile.Match(ctx, cipher,
	`$."age" < $max && exists($."visits"[*] ? (@."place" == $place && @."at" > $after))`,
	map[string]any{"max": 30, "place": "home", "after": 15}, encrypt.JSONReadOptions{})
// SELECT id FROM customers WHERE profile @@ $1::eql_v4.query_json_predicate
```

The engine compiles the predicate into the operands the other methods give:
the age comparison is `At.Age`'s, and the filter is the visit match above.
It refuses a construct it cannot answer, naming it and its byte offset in the
predicate. The tree is evaluated inside a function, so no index engages; the
per-operator queries are the fast path. Each comparison is of the ordering term, so text
compares case- and accent-folded. A row with more visits than
`JSONReadOptions.WildcardBound` (64 by default) fails the query with SQLSTATE
22023. A containment needle made from a
struct includes every field without `omitempty`, including zero values;
`main.go` uses a map to name only the member being queried.

The prepared subtree read returns one encrypted entry in each database row.
`main.go` scans each entry into an `eql.JSONEntry`. `Open` takes a
`[][]eql.JSONEntry`, one group of entries for each customer. `main.go` reads
one customer, so it passes one group:

```go
defer rows.Close()
var entries []eql.JSONEntry
for rows.Next() {
	var entry eql.JSONEntry
	if err := rows.Scan(&entry); err != nil {
		return fmt.Errorf("scan visit entry: %w", err)
	}
	entries = append(entries, entry)
}
if err := rows.Err(); err != nil {
	return fmt.Errorf("iterate visit entries: %w", err)
}
values, err := read.Open(ctx, [][]eql.JSONEntry{entries})
```

`Open` returns JSON text. `encrypt.DecodeJSON[int64]` decodes each value.

The example's `SELECT` statements cast parameters to EQL's operand types.
The age comparison uses the selector derived from the same ordered path as
its query term. A JSON selector or read token is a capability over a column;
do not log it. Partial reads authenticate returned entries against the
prepared request, but do not prove that the database returned every entry.
