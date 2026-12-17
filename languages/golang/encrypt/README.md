# Stack Encrypt for Go

Searchable, field-level encryption for Go structs under per-value ZeroKMS
data keys. You declare what to encrypt with struct tags; `stashgen` writes the
encrypted type and the functions that encrypt, decrypt and search it; the
`stack-encrypt` Rust engine runs unmodified inside a WASI module embedded in
this package, through [wazero], with no cgo.

The package reference is on [pkg.go.dev]; the generator's reference is
[`cmd/stashgen/README.md`](../cmd/stashgen/README.md).

[wazero]: https://wazero.io
[pkg.go.dev]: https://pkg.go.dev/github.com/cipherstash/stack/languages/golang/encrypt

## Use the SDK

1. Add the generator to your module. This needs Go 1.26.10 or later (or 1.27.3 or later on 1.27):
   those are the first releases whose `crypto/x509` blocks the compromised eMudhra intermediate CAs
   ([CVE-2026-111943](https://github.com/golang/go/issues/82345)).
   The module's `go` line requires 1.26.10, so under the default `GOTOOLCHAIN=auto` an older local Go downloads and switches to 1.26.10.
   A minimum cannot exclude 1.27.0 to 1.27.2, which are also vulnerable: do not build with those.

   ```sh
   go get -tool github.com/cipherstash/stack/languages/golang/cmd/stashgen
   ```

   This resolves to the latest tagged version, which carries the engine
   builds the module embeds; see [Building](#building).

2. Put a `stash` tag on every exported field of the struct, and a `go:generate`
   comment beside it.

   ```go
   //go:generate go tool stashgen -type User
   type User struct {
   	_     struct{} `stash:"context=users"`
   	ID    int64    `stash:"id,passthrough"`
   	Email string   `stash:"email,encrypt_into=TextEq"`
   	Name  string   `stash:"name,encrypt_into=TextMatch"`
   	Age   int32    `stash:"age,encrypt_into=Integer"`
   }
   ```

   `encrypt_into=` names the EQL type the field is stored as. The Go field
   type must match it; see [EQL columns](#eql-columns).
   To choose the type, see [Choose a column type](#choose-a-column-type).

3. Run the generator. It writes `user_stash.go` beside the struct.

   ```sh
   go generate ./...
   ```

4. Commit the generated file.

5. Call the generated functions where you write and read.

   ```go
   client, err := encrypt.NewClient(ctx)
   if err != nil {
   	return err
   }
   defer client.Close()
   cipher := client.Keyset(encrypt.KeysetName("tenant-42"))

   encrypted, err := users.Encrypt(ctx, cipher, people)
   opened, err := users.Decrypt(ctx, cipher, encrypted)
   term, err := users.Fields.Email.Eq(ctx, cipher, "bob@example.com")
   ```

   `Encrypt` and `Decrypt` send one ZeroKMS request for each 500 sealed
   values in the batch, plus one request the first time a keyset is used.
   A query derives its term locally and sends no request of its own; only
   the first use of a keyset, by a query or anything else, loads it from
   ZeroKMS. See [Queries](#queries).

6. Store the encrypted type. Each `encrypt_into` field is one EQL v4 column:
   `eql.TextEq` implements `driver.Valuer` and `sql.Scanner`, so a database
   library binds and scans it as the JSON a `public.eql_v4_text_eq` column
   holds. Install EQL v4 into PostgreSQL first, with the
   `eql-v4-install.sql` attached to the release. A query casts its parameter
   to the column's query type:

   ```sql
   SELECT id, email, name, age FROM users WHERE email = $1::eql_v4.query_text_eq
   ```

   A field tagged `encrypt` or `index=` stores its ciphertext and each term
   as separate byte columns instead; see [What is stored](#what-is-stored).

7. Run the generator again after each change to the struct or to a tag. A
   change to the fields of the struct stops the build until you do.

8. In CI, run the generator and fail when a generated file changes.

   ```sh
   go generate ./... && git diff --exit-code && test -z "$(git status --porcelain)"
   ```

   `git diff` sees only files git already tracks; the `git status` check
   also fails on a generated file that was never committed.

The rest of this file is the reference. [`example/`](example/) is a program
that stores separate byte columns (`index=`) against real ZeroKMS.

## Connect

A `Client` is one ZeroKMS client: its client key, its default keyset, and the
keysets it has loaded since. Make one per process and share it; it is safe
for concurrent use. The guest runs one call at a time, but never holds the
client across a ZeroKMS round trip: a call that needs ZeroKMS hands its
request to the client, which performs it with the client free for other
callers, and then carries on. A call whose context ends while its request
is in flight returns the context's error and leaves the client open.

```go
client, err := encrypt.NewClient(ctx)
if err != nil {
    return err // encrypt.ErrNoCredentials: nothing configured
}
defer client.Close()
```

`ctx` is Go's `context.Context`: the deadline and cancellation for the one
ZeroKMS round trip `NewClient` makes. It has nothing to do with an
*encryption* context, which is what a field is sealed under; that is the
`context=` tag.

Every call takes a `ctx` too, and a call whose `ctx` is cancelled or passes
its deadline fails with the context's error. Only that call fails: one
request giving up never closes the shared client for the others.

- A call waiting for the client (it runs one call at a time) leaves the
  queue when its `ctx` ends, and never starts.
- A call waiting on ZeroKMS has that request cancelled. Its error matches
  both `context.Canceled` or `context.DeadlineExceeded` and `ErrTransport`.
- A call waiting on its auth strategy for a token returns too, with the
  context's error. If the strategy is refreshing a device session, the
  refresh finishes in the background, for up to 10 seconds. The service
  rotates the refresh token when it answers, and dropping that answer
  would leave the strategy unable to refresh.

A client closes itself, and every later call returns `ErrState`, only when
the guest's state is unknown. Either the guest trapped, or a call ran on
for 30 seconds after its `ctx` ended, which means a bug. Nothing can
interrupt such a call, so its own caller waits until it returns. Every
other call returns `ErrState` at once, and `Close` returns it without
waiting for the stuck call. A service that sees `ErrState` from a client
it did not close builds a new one.

Every other setting is a functional option with a default:

```go
client, err := encrypt.NewClient(ctx,
    encrypt.WithCredentials(encrypt.OIDCFederation(crn, provider)),
    encrypt.WithTransport(rt),
    encrypt.WithKeysetCacheSize(64),
    encrypt.WithRequireLockedMemory(),
)
```

### Credentials

`AutoCredentials`, the default, reads the environment first
(`CS_CLIENT_ACCESS_KEY` and `CS_WORKSPACE_CRN` for the token, `CS_CLIENT_ID`
and `CS_CLIENT_KEY` for the key), then the developer profile `stash auth login`
writes, through the [`auth`](../auth) package.

`AccessKeyCredentials` takes the same four values from a struct your program
fills. `NewClient` does not read the environment or the developer profile for
these credentials. Each field has an `env` tag, such as
`env:"CS_CLIENT_ID,required"`. A configuration loader such as
[go-envconfig](https://github.com/sethvargo/go-envconfig) or
[caarlos0/env](https://github.com/caarlos0/env) can fill it:

```go
var creds encrypt.AccessKeyCredentials
if err := envconfig.Process(ctx, &creds); err != nil {
    return err
}
client, err := encrypt.NewClient(ctx, encrypt.WithCredentials(creds))
```

The two keys are `encrypt.Secret` values. `fmt` and `slog` print them as
`[redacted]`, under every verb. Every encoder that uses
`encoding.TextMarshaler` writes them as `[redacted]` too. Those encoders include
the standard JSON and XML packages, and the common YAML and TOML libraries.

Keep the credentials in an exported field of any struct you print or log.
`fmt` prints a value in an unexported field in full.
`ExampleAccessKeyCredentials` in the package tests is a complete program.

`NewCredentials` takes a client id, a client key, and an `auth` strategy
explicitly. `OIDCFederation` exchanges a token from an identity provider for a
CipherStash token. `OIDCFederationWithDetectedWorkspace(provider)` does the
same without a CRN: the workspace is `CS_WORKSPACE_CRN` if it is set, else the
CLI's current workspace, which needs `stash auth login`. No credentials take a
raw token. The client
key is consumed by `NewClient` and wiped, whatever the outcome.

## The cipher

A `Cipher` is the client bound to one keyset, and to any extension of the
context. Every generated function takes one.

```go
cipher := client.Keyset(encrypt.KeysetName("tenant-42")).Extend("tenant-42")
```

`Extend` appends to the context that the tags declare, for every field, in
every call through the cipher: the write, the query and the read. A row
written through `Extend("tenant-42")` opens and matches only through a cipher
with the same extension. No call takes a keyset or a context, so the three
cannot use different ones.

> **Take care**
>
> The context binds each value to its table, its column, the cipher's
> scopes, and any bindings. Without a binding or a `context_field`, a value
> copied to another row of the same table decrypts there with no error.
> There are two ways to tie a value to its row.
>
> **Bind the value to its row ID.** Encrypt and decrypt through
> `cipher.Scope(tenant).Bind(rowID)`. A value sealed this way opens only
> through a cipher with the same scope and binding. A value copied to
> another row does not open under that row's ID.
>
> A cipher with a binding cannot query: every query method refuses it with
> `ErrEncoding`. Query through `cipher.Scope(tenant)`, then open each row it
> finds through the cipher with that row's binding.
>
> **Give the struct a `context_field`** instead of a `context=` tag. The
> field stays queryable, within one context. The value is tied to the
> context its row stores, such as its tenant, rather than to the row
> itself:
>
> ```go
> type Note struct {
> 	Tenant string `stash:"tenant,context_field"`
> 	Text   string `stash:"text,encrypt,index=equality"`
> }
> ```
>
> The field's value is the context every other field is sealed under, a
> label such as `"tenants/acme"`. The field is stored as it is, in the
> clear and unauthenticated like a passthrough field, so the row names its
> own context. A row's sealed values open only under the context the row
> stores: a value copied to another tenant's row does not decrypt there.
> A value copied to another row with the same context does decrypt there.
>
> `Encrypt` and `Decrypt` take each row's context from the row.
> `cipher.Context("tenants/acme")` names the context every row through the
> cipher is under. `Decrypt` then refuses a row stored under another tenant
> with `ErrContextMismatch`, before any key is retrieved. `Encrypt` refuses
> a value whose field says otherwise.
>
> A query on such a type derives its term under the context the cipher
> names, and fails without one. So a query through `cipher.Context("tenants/acme")` finds that tenant's rows.

`Client.DefaultKeyset()` is the keyset a ZeroKMS administrator set for the
client; `Client.Keyset(encrypt.KeysetName(..))` or `Client.Keyset(id)` any
other, loaded on first use. `Cipher.KeysetID(ctx)` resolves it.

### Audit metadata

ZeroKMS logs every data-key request with the identity that made it. To
provide additional context for that log, give the cipher audit metadata:

```go
metadata := encrypt.NewAuditMetadata().
	Text("purpose", "list issues").
	Text("request_id", requestID)
people, err := users.Decrypt(ctx, cipher.Audit(metadata), rows)
```

Every `Encrypt` and `Decrypt` through that cipher sends the facts to
ZeroKMS. So does every read of an encrypted JSON document. Audit metadata is
optional: a cipher without it sends none.

`Audit` adds to the facts the cipher has. A fact replaces one that has the
same key. So a program can state its service once, and add a request ID for
each request:

```go
service := cipher.Audit(encrypt.NewAuditMetadata().Text("service", "billing"))
request := service.Audit(encrypt.NewAuditMetadata().Text("request_id", requestID))
```

To decrypt rows from any keyset, with metadata, pass `client.Audit(..)`
where a `Decrypter` is taken:

```go
metadata := encrypt.NewAuditMetadata().Text("purpose", "export")
people, err := users.Decrypt(ctx, client.Audit(metadata), rows)
```

> **Take care**
>
> - ZeroKMS does not verify the facts. No key depends on them, so do not
>   use them for access control.
> - ZeroKMS writes the facts to its logs. Do not send plaintext, anything
>   derived from plaintext, or secrets. An IP address or a user agent is
>   personal data. The SDK sends only what you pass.

A decrypt does not need the facts the encrypt sent. A decrypt can send
other facts, or none.

A query sends no audit metadata. A query term is derived from the index key
of the keyset, so a query asks ZeroKMS for no data key. A query through a
cipher that has metadata still works. But refused metadata fails every call
through the cipher, a query included.

#### The values of a fact

Each method adds one fact, and its parameter type is the type of the value.
So the compiler refuses a value of another type.

| Method | Value |
|---|---|
| `Text(key, value)` | a `string` |
| `Bool(key, value)` | a `bool` |
| `Int(key, value)` | an `int` |
| `Int64(key, value)` | an `int64` |
| `Float(key, value)` | a `float64` |
| `Time(key, value)` | a `time.Time` |
| `Null(key)` | no value, sent as null |
| `TextList(key, values...)` | a list of `string` values |
| `List(key, list)` | an `AuditList`, for a list of other values |
| `Map(key, metadata)` | a nested `AuditMetadata` |

Convert a value of another type yourself. For a named type such as
`type ID string`, write `string(id)`. For a `[]byte`, send text, such as its
hex form. ZeroKMS reads an integer as an `int64`, so there is no method for a
`uint64`: convert it, or send it as text.

Each method returns new metadata and leaves its own unchanged. A later fact
replaces an earlier one that has the same key. A refusal of the earlier fact
goes with it.

ZeroKMS records each value as you give it, with two exceptions:

- A time is sent as RFC 3339 text in UTC, such as `"2026-11-20T10:00:00Z"`.
  The text keeps the instant to the nanosecond, and not the zone that the
  time was in.
- A float that is not finite is sent as null.

The compiler cannot check three things, because they depend on the value.
The first call through the cipher refuses each one with `ErrEncoding`:

- a key or a text that is not valid UTF-8;
- a time outside the years 0 to 9999, because RFC 3339 has no form for it;
- maps and lists nested more than 32 levels deep.

Printing an `AuditMetadata` shows its keys, quoted, and never a value.

`go test` compiles the examples in this section: see `ExampleCipher_Audit`
and `ExampleClient_Audit`. The example program in `encrypt/example` runs a
decrypt with audit metadata.

In the Rust crate this is `AuditMetadata::new().with(key, value)` and
`.audit(..)`. In the ZeroKMS protocol it is the unverified context of a key
request.

## Reading

`users.Decrypt` takes a `Decrypter`: the `*Cipher`, which refuses a row
another keyset sealed with `ErrForeignKeyset` before any key is retrieved, or
the `*Client`, which opens each row under the keyset that sealed it. The
`*Client` opens only rows that a cipher with no extension sealed; a row
written through `Extend` opens only through a cipher with the same extension.
For a type with a `context_field`, the `*Cipher` from `cipher.Context(..)`
also refuses a row whose stored context is another, with
`ErrContextMismatch`; the `*Client` opens each row under the context it
stores.

## What is stored

A field with `encrypt` and `index=` is a struct with one field for each
output: `Ciphertext` (`encrypt.Ciphertext`, the frozen stack-encrypt leaf),
and `Equality`, `Match`, `Ore` or `Ope` (the term types). A field with
`encrypt` alone has `Ciphertext` only. A passthrough field keeps its Go type.
An `opaque` struct is one `Sealed` field. Every stored type implements
`driver.Valuer` and `sql.Scanner`.

A sealed field outside an opaque struct is one value of one of these types,
or a type defined over one (`type Email string`). To store a field in an EQL
column instead, see [Choose a column type](#choose-a-column-type).

| Go field | Seals as | Indexes it can store | Query methods |
|---|---|---|---|
| `string` | text | `equality`, `match`, `ore`, `ope` | `Eq`, `Matches`, `Lt`, `Lte`, `Gt`, `Gte`, `Between` |
| `[]byte` | bytes | `equality` | `Eq` |
| `bool` | a boolean | none | none |
| `int16`, `int32`, `int64`, `int` | an integer of the field's own width (`int` is 64-bit) | `equality`, `ore`, `ope` | `Eq`, `Lt`, `Lte`, `Gt`, `Gte`, `Between` |
| `uint16`, `uint32`, `uint64`, `uint` | the same, unsigned | `equality`, `ore`, `ope` | the same |
| `int8`, `uint8` (`byte`) | an 8-bit integer | `equality` | `Eq` |
| `encrypt.Int128`, `encrypt.Uint128` | a 128-bit integer | `equality`, `ore`, `ope` | the same |
| `float32`, `float64` | a float of its width | `equality`, `ore`, `ope` | `Eq`, `Lt`, `Lte`, `Gt`, `Gte`, `Between` |
| `encrypt.Decimal` | a decimal: a 96-bit coefficient and a scale up to 28 | `equality` | `Eq` |
| `encrypt.Date` | a calendar date | `equality` | `Eq` |
| `time.Time` | a timestamp, to the nanosecond, in UTC | `equality` | `Eq` |

Each query method needs its index declared. A field of bytes takes no `ore`
or `ope` index: the engine answers no ordering over bytes, so the term
would be stored and never queried, and `stashgen` refuses the declaration
(see [Queries](#queries)).

`encrypt.Date`, `Int128`, `Uint128`, and `Decimal` are aliases of the
types in package `encrypt/value`. Build them with `encrypt.DateOf`, `ParseInt128`, `ParseUint128`,
and `ParseDecimal`. `ParseDecimal` refuses NaN and the infinities.

A `time.Time` opens in
UTC: compare it with `Equal`, not `==`. A decimal opens at the scale it was
sealed with, but a zero has no sign: `-0.00` opens as `0.00`. The zero
`encrypt.Date` is not a date, and `Encrypt` or a query refuses it with
`ErrEncoding`, naming the field; so is a decimal or a `time.Time` outside
vitaminc's range. A sealed field cannot be a pointer, so an optional date has
no sealed form yet: keep it in an opaque struct, or use a sentinel date. Each integer type seals at its own
width, and each width is passed to the order scheme as itself, so an `int16`
field's terms are an `int16`'s. An `int8` or `uint8` field has no order
index: with 256 values, an order term would rank every row among 256, which
a few known rows resolve to the values, as a `bool`'s would say which rows
are true. Equality follows vitaminc's normalisation: an
integer equals itself at every width, decimals compare at any scale
(`1.50 = 1.5`), and a timestamp compares to the microsecond, truncated, never rounded. An order index on
a decimal, date or timestamp is refused for now: the engine derives no
order term for those kinds yet.

A `match` index stores text with no token (an empty string, separator-only
text, or text shorter than the n-gram length of 3 characters) as the empty
filter: a valid value that no query matches, so an optional or short value can
live under `match`. The empty filter tells anyone who can read the column that
the value is one of those. A match *query* of such text is refused with
`ErrTerm`, because an empty filter as a query would match every row. An EQL
`TextMatch` field follows the same rule.

`encrypt.Match` takes the options of Stack Encrypt's match index, by its
names:

| Option | Go | Default |
|---|---|---|
| `tokenizer` | `encrypt.MatchNgram(length)` or `encrypt.MatchStandard()` | 3-grams |
| `downcase` | `encrypt.MatchDowncase(bool)` | `true` |
| `short_words` | `encrypt.MatchShortWords(bool)` | `false` |
| `k` | `encrypt.MatchK(k)`, 3 to 16 | 3 |
| `m` | `encrypt.MatchM(m)`, a power of two from 32 to 65536 | 256 |

EQL's match types use 3-grams, lower case, short words, `k` = 6 and `m` =
2048:

```go
encrypt.Match(encrypt.MatchNgram(3), encrypt.MatchDowncase(true),
	encrypt.MatchShortWords(true), encrypt.MatchK(6), encrypt.MatchM(2048))
```

A stored filter and a query term agree only under the same options, and a
query of a field uses the field's options.

An option given twice, or a nil option, is an error from the declaration's
`Err` when it is built. Stack Encrypt checks each option's value when it
reads the plan. Its refusal names the option, such as the reason `match_k`
for a `k` outside 3 to 16. An `encrypt.Checker` gives that refusal before
any call sends the plan, and so does the first call. `stashgen` does not
write index options yet.

Terms are byte-equal to the ones the Rust crate derives, so a term from
`users.Fields.Email.Eq` compares against a stored term written from any
language. `EqualityTerm.Equal` compares in constant time; `OreTerm.Compare`
and `OpeTerm.Compare` order as the plaintexts; `MatchTerm.Positions` decodes
the token positions.

A database can compare some terms by itself:

- `Equality`: compare with `=`.
- `Ope`: compare with `<`, `>` and `ORDER BY`. The byte order is the
  plaintext order.
- `Ore`: do not compare in SQL. Plain byte order is almost always right, and
  sometimes wrong, with no error. Compare in Go with `OreTerm.Compare`, or
  use an EQL type (`encrypt_into=`), which the database compares correctly.
- `Match`: a row matches when its stored filter holds every position of the
  query's term. Decode both into positions in SQL and compare with `@>`, as
  [Queries](#queries) shows, or in Go with `MatchTerm.Positions`.

## Queries

Each sealed field's entry in `Fields` has one method for each operator the
engine answers on the field: `Eq`, `Lt`, `Lte`, `Gt`, `Gte`, `Between` and
`Matches`. A field has no method for an operator it does not answer, so such
a query does not compile. The generator asks the engine which operators each
field answers, and which index answers each one; it holds no copy of those
rules. To choose a field's column type, see
[Choose a column type](#choose-a-column-type).

| The field declares | Methods | Each returns |
|---|---|---|
| `index=equality` | `Eq` | `encrypt.EqualityTerm` |
| `index=ore` or `index=ope`, on an integer of 16 bits or wider or a string | `Lt`, `Lte`, `Gt`, `Gte` | `encrypt.OreTerm`, or `encrypt.OpeTerm` when the field declares no `ore` |
| the same | `Between(ctx, cipher, lo, hi)` | `encrypt.Range[encrypt.OreTerm]` or `encrypt.Range[encrypt.OpeTerm]`, the two bounds' terms |
| `index=match`, on a string | `Matches` | `encrypt.MatchQuery[T]` |
| `encrypt_into=TextEq` | `Eq` | `eql.TextEqQuery` |
| `encrypt_into=TextMatch` | `Matches` | `encrypt.EQLMatchQuery[eql.TextMatchQuery, T]` |

A method takes the field's own Go type, so `Fields.Age.Lt` on a `uint32`
field takes a `uint32`.

Text orders by its folded form (ADR-0002): case and accents are folded and
`ß` becomes `ss`, under Unicode 16. So `Café`, `cafe` and `CAFÉ` are one
value and tie, `alice` orders before `Zoe`, and `é` orders with `e`, not
after `z`. `Between` is inclusive at both ends and, as SQL's `BETWEEN`,
does not refuse a range whose low bound is above its high bound: such a
range matches nothing. So `Between("b", "A")` matches nothing, since `A`
folds to `a`, below `b`. Text holding a code point Unicode 16 does not assign has no
fold, and its query or write is refused with `encrypt.ErrTerm`.

Floats order as PostgreSQL's `float8` does (ADR-0002): `-0.0` and `0.0` are
one value, and every NaN is one value, above `+Inf`, so `Between(math.NaN(),
math.Inf(1))` matches nothing. A `float32` orders as the `float64` it
widens to.

An order index on bytes is refused: no ordering operator is answered over
bytes, so the term would be stored, where anyone who reads the column can
compare it, and no query could use it. A match index on an index-only field (`index=match` with no `encrypt`)
is refused, because `Verify` checks a match query's rows by decrypting them.

Every query type implements `driver.Valuer`, so it binds as a parameter in
any library built on `database/sql` or pgx. A `Range` binds as two
parameters, `Low` and `High`. On an EQL column a range is one value instead:
package `encrypt/eql` has a range query type per ordered family and order
index (`eql.IntegerRangeOreQuery`, `eql.TextRangeOpeQuery`, ...), the one
operand of `eql_v4.between(column, $1::eql_v4.query_integer_range_ore)`. Keep
the cast to the exact range domain: an uncast `$1`, a `jsonb` parameter, or a
range of another term or family fails with SQLSTATE 42725 ("function ... is
not unique"), unlike the single-bound operators, which resolve an untyped
`$1`. The ordered EQL types are producible, but `stashgen` does not yet
generate a `Between` method or construct these range query values. Their
generated fields expose the four single-bound comparisons.

`Eq`, the orderings and `Between` are exact: the server's answer is the
answer. `Matches` is probabilistic: the server answers with every row whose
stored filter holds the query's bits, which can include rows that do not
hold the query's text. So `MatchQuery` carries two more methods, and an
exact query's type carries neither (on an `encrypt_into=TextMatch` field,
`Matches` returns an `encrypt.EQLMatchQuery`, the `eql.TextMatchQuery`
operand with the same two):

- `TargetLimit(ctx, want, stats)` is how many rows to fetch for `want` of
  them to verify. A field declared with tags states no expected number of
  tokens, so with no measured histogram of the stored filters in
  `encrypt.Stats` the limit is unbounded, and `Limit.FetchOr(page)` fetches
  a page.
- `Verify(ctx, values)` says, for each decrypted value of a page, whether it
  really holds the query's text: one call into the engine for the page, with
  no key.

The example below uses separate byte columns, as [`example/`](example/)
declares its fields (`Email` with `stash:"email,encrypt,index=equality;match"`,
`Age` with `stash:"age,encrypt,index=equality;ore"`), not the `encrypt_into`
`User` of the quick start:

```go
// Positions of a stored filter or a match term, for @>.
const positions = `CREATE FUNCTION match_positions(term bytea) RETURNS int[]
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT coalesce(array_agg(get_byte(term, 2 * i) | (get_byte(term, 2 * i + 1) << 8)), '{}')
  FROM generate_series(0, length(term) / 2 - 1) AS i
$$`

q, err := users.Fields.Email.Matches(ctx, cipher, "alice")
limit, err := q.TargetLimit(ctx, 10, encrypt.Stats{Rows: rowCount})

rows, err := db.QueryContext(ctx, `
	SELECT id, email, email_eq, email_match, age, age_eq, age_ore FROM users
	WHERE match_positions(email_match) @> match_positions($1)
	ORDER BY id LIMIT $2`, q, limit.FetchOr(50))
// scan each row into a users.Encrypted, then
people, err := users.Decrypt(ctx, cipher, encrypted)
emails := make([]string, len(people))
for i, p := range people {
	emails[i] = p.Email
}
verified, err := q.Verify(ctx, emails)
hits := people[:0]
for i, p := range people {
	if verified[i] {
		hits = append(hits, p)
	}
}
```

`Verify` cuts the query's text into tokens again in the engine, with the
field's own tokenizer, so a `MatchQuery` keeps that text for as long as the
program holds the query. Go cannot wipe a string: the text stays in memory
until the garbage collector reclaims it, as the string you passed in does.
A `MatchQuery` never prints it; `fmt`, `slog` and `%#v` show the field and
the size of the term only.

## Errors

The generator and the compiler find a mistake in a declaration, so no call
returns an error for one. A call returns an error for a key, for the network,
or for stored data. Check an error two ways.

`errors.Is` tells you the kind, which is what a program branches on:

- `ErrForeignKeyset`: a `*Cipher` got a row another keyset sealed.
- `ErrContextMismatch`: a `*Cipher` with a `Context` got a row whose
  `context_field` names another context, or a value whose field does.
- `ErrForbidden`, `ErrAuthentication`: a ciphertext that does not open under
  its field's context (ZeroKMS refuses the key, or the AEAD fails).
- `ErrEncoding`: a stored value or a call that does not fit the declaration.
- `ErrUnauthorized`, `ErrNotFound`, `ErrTransport`, `ErrKMS`: ZeroKMS.
- `ErrState`: a call on a closed client: you closed it, or the guest
  trapped or ran on long after a call's context ended (see Connect).
  `ErrMemoryLock`: see below.
- `context.Canceled`, `context.DeadlineExceeded`: the call's `ctx` ended.
  The client is still open.

`errors.As` with a `*Diagnostic` gives you the detail behind a failure the
engine reports: a stable `Code` (`stack_encrypt::foreign_keyset`,
`stack_kms::keyset_not_found`, ...), the one-line `Message` that `Error()`
returns after the kind's text, `Help` saying what to do about it, `Fields` (structured values, by
name) and `Causes` (the errors behind it). Accessors read the values a program
is likely to branch on:

```go
var d *encrypt.Diagnostic
if errors.As(err, &d) {
    log.Printf("%s: %s (%s)", d.Code, d.Message, d.Help)
    if expected, ok := d.ExpectedKeyset(); ok {
        found, _ := d.FoundKeyset()
        log.Printf("cipher is bound to %s; the row was sealed under %s",
            encrypt.KeysetID(expected), encrypt.KeysetID(found))
    }
}
```

`Field` and `Reason` name the field and the problem (`field_missing`,
`unknown_key`, ...) on a refused plan, record or value. An error the client
raises itself carries no `Diagnostic`: a closed client, a guest that did not
return, `ErrMemoryLock`, and an argument refused before it reached the engine.

What an error may contain is fixed. It may carry keyset ids and names, field
names, counts, index kinds, ZeroKMS request kinds and HTTP statuses. It never
carries a plaintext value, key material, a token, ciphertext or term bytes, or
the values of an encryption context. No warning or log line holds a plaintext
value either. A generated type hides its sealed fields when a program prints
or logs it; the struct you wrote does not, and `stashgen -redact` writes
`String` and `LogValue` for it.

## Key material

Every key the guest holds lives in the guest's linear memory, which this
package supplies: reserved once, locked in RAM and excluded from core dumps
where the platform allows, and wiped before it is released. The lock is best
effort (`RLIMIT_MEMLOCK` is 64 KiB on many Linux hosts); `Client.MemoryLocked`
reports it, `Client.MemoryLockError` says why not, and
`WithRequireLockedMemory` makes `NewClient` refuse to start unlocked. See the
package documentation for the full account.

## Choose a column type

Store each encrypted field in an EQL (Encrypt Query Language) column, with
`encrypt_into=`, unless you have a reason to use separate byte columns.
Choose the EQL type by the queries the field needs. Each type stores search
terms beside the ciphertext. The terms show some facts about the values to
anyone who can read the column, such as a database administrator or
someone with a backup. The table says which facts.

EQL types by need, and what each one shows to a reader of the column:

| You need to | Use | What the column shows |
|---|---|---|
| Store a value and read it back, with no query | The type with no suffix, such as `Text` or `Integer` | No search term is stored |
| Find rows equal to a value | An `Eq` type, such as `TextEq` or `IntegerEq` | Which rows hold equal values |
| Find text that contains part of a word | `TextMatch` | The rough length of each value, and which rows have 3-grams or two-letter words in common |
| Compare and sort, on any PostgreSQL install | An `Ord` type, such as `IntegerOrd` or `TextOrd`. It uses order-preserving encryption (OPE) | The order of the values, which rows hold equal values, and how many leading bits two values share |
| Compare and sort, with no order in the stored bytes | An `OrdOre` type, such as `IntegerOrdOre`. It uses order-revealing encryption (ORE), and needs a superuser install | The bytes do not sort in order. Anyone who has the stored values and an EQL install can still find the order and which values are equal |
| Find equal text, compare, sort, and match on one column | `TextSearch` for OPE order, or `TextSearchOre` for ORE order | What its equality, order and match terms show |
| Store a JSON document and read it back whole | `Json` | No search term is stored. The stored value shows the size of the document |
| Query inside a JSON document, by containment, path or order | `JsonSearch` | The structure of the document: which paths each row has, and which rows hold the same value at a path. See [Encrypted JSON documents](#encrypted-json-documents) |

A column shows what all of its terms show together. A text order type, such
as `TextOrd` or `TextOrdOre`, also stores `TextEq`'s equality term. So the column
shows which rows contain equal text, whichever order scheme it uses. The text
order term compares text after case and accents are folded, so `Café` and
`cafe` get the same order term.

### Why EQL columns are the default

EQL columns are the default because the database compares every term in
them correctly:

- A query uses PostgreSQL's own operators: `=`, `<`, `>`, `@@`, and
  `ORDER BY`, with the query parameter cast to the column's query type.
- An ORE term in a byte column cannot be compared in SQL, because its byte
  order is sometimes wrong, with no error. In an EQL column, EQL compares it
  correctly.
- A match query on a byte column needs a SQL function you write yourself, as
  the example in [Queries](#queries) shows. An EQL `TextMatch` column needs
  none.
- Each field is one column, not one column for the ciphertext and one for
  each term.

An EQL column needs EQL v4 installed in the database first, as
[EQL columns](#eql-columns) says. Separate byte columns need no EQL install.
A byte-column field with an `ore` or `ope` index has a generated `Between`
method. A field of an EQL ordered type has generated `Lt`, `Lte`, `Gt`, and
`Gte` methods, and no `Between` method.

### Choose between OPE and ORE order

`IntegerOrd` and `IntegerOrdOpe` store the same OPE term, but they are two
separate types. Each one has its own Go type, its own column type
(`public.eql_v4_integer_ord` and `public.eql_v4_integer_ord_ope`), and its
own query type. So the `encrypt_into=` tag, the column, and the query cast
must all use the same name. Each other `Ord` and `OrdOpe` pair is the same.

The two names say different things:

- `IntegerOrd` means "ordered", whatever the scheme. The name does not tie
  the column to one order scheme in a future migration.
- `IntegerOrdOpe` means "ordered with OPE". Use it when the column must keep
  the OPE term.

`IntegerOrdOre` stores a block ORE term instead. The two schemes differ in
what the stored bytes show, and in what the install needs.

An OPE term's bytes sort in the order of the values:

- Anyone who reads the column, or a copy of it, sees the order of the
  values and which values are equal.
- Two values whose encodings start with the same bits get terms that start
  with the same bytes, one byte for each bit. For a number, the shared bits
  are its sign and then its exponent. For text, they are its first
  characters.
- A plain btree index on `eql_v4.ord_term(col)` serves `<`, `>`, and
  `ORDER BY`. So the `Ord` types work on any install, including one by a
  role that is not a superuser.

An ORE term carries a random nonce:

- Equal values have different bytes.
- The bytes do not sort in the order of the values.
- EQL's comparison functions, such as `eql_v4.lt` and `eql_v4.eq`, take two
  stored values and need no key. So a role that can run SQL on the column
  can find the order of the values, and which values are equal.
- The index on `eql_v4.ord_term_ore(col)` needs the ORE operator class.
  Only a superuser install creates that class. On any other install, the
  installer disables the `OrdOre` and `TextSearchOre` types, and a write to
  one of their columns fails.

So ORE stops the stored bytes from sorting in order. ORE does not keep the
order secret from anyone who has the stored values and an EQL install. For
example, someone with a backup can restore it into a database with EQL
installed, and compare the values there.

### Check the database before you choose an `OrdOre` type

Run `stash eql preflight` before you choose an `OrdOre` or `TextSearchOre`
type. Run it as the role that will install EQL v4:

```sh
npx stash eql preflight --database-url "$DATABASE_URL"
```

If a `stash.config.ts` file in the current directory, or in a directory
above it, sets `databaseUrl` to a fixed URL, the command probes that
database instead of the one `--database-url` names. The command prints a
warning when this happens. So run the command in a directory with no
`stash.config.ts` above it, or check the warning.

Read the `ORE operator class` row of its report:

- `creatable`: the role can create the ORE operator class, so the `OrdOre`
  types will work.
- `not creatable`: the install will skip the class. Use an `Ord` type.
- `unknown`: the command could not find out, for example on a read-only
  replica. Do not read it as either answer.

The command changes nothing. It tries to create an operator family in a
transaction, and then rolls the transaction back. The rest of its report,
and its exit code, are about `stash eql install`. That command installs EQL
v3, so those rows name the `eql_v3` schemas, not `eql_v4`.

## EQL columns

To choose an EQL type for a field, see
[Choose a column type](#choose-a-column-type).

A field tagged `encrypt_into=TextEq` is stored as one EQL value, the JSON
PostgreSQL holds in a `public.eql_v4_text_eq` column, as an `eql.TextEq`
from package `encrypt/eql`. Stack Encrypt writes EQL v4, the `eql_v4` install
of EQL's SQL; the `eql_v3` columns the TypeScript SDK writes hold
cipherstash-client's terms, which these never match. Install EQL v4 into
PostgreSQL first, with the `eql-v4-install.sql` attached to each Go release
(`psql -f eql-v4-install.sql`); `stash eql install` installs EQL v3 only, and
an `eql_v4_*` column needs the v4 domains.

The EQL types the engine produces, and the Go field types each takes:

| EQL type | Go field | Queries |
|---|---|---|
| `TextEq` | `string` | `=`, `<>` |
| `TextMatch` | `string` | `@@` (3-grams and whole two-letter words, case-insensitive; see below) |
| `TextOrd`, `TextOrdOpe`, `TextOrdOre` | `string` | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `TextSearch`, `TextSearchOre` | `string` | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY`, `@@` |
| `Text` | `string` | none: stored and read only |
| `Smallint` | `int16`, or any Go integer type (see below) | none |
| `SmallintEq` | the same | `=`, `<>` |
| `SmallintOrd`, `SmallintOrdOpe`, `SmallintOrdOre` | the same | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Integer` | `int32`, or any Go integer type (see below) | none |
| `IntegerEq` | the same | `=`, `<>` |
| `IntegerOrd`, `IntegerOrdOpe`, `IntegerOrdOre` | the same | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Bigint` | `int64`, or any Go integer type | none |
| `BigintEq` | the same | `=`, `<>` |
| `BigintOrd`, `BigintOrdOpe`, `BigintOrdOre` | the same | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Boolean` | `bool` | none |
| `Real` | `float32` | none |
| `RealEq` | `float32` | `=`, `<>` |
| `RealOrd`, `RealOrdOpe`, `RealOrdOre` | `float32` | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Double` | `float64` | none |
| `DoubleEq` | `float64` | `=`, `<>` |
| `DoubleOrd`, `DoubleOrdOpe`, `DoubleOrdOre` | `float64` | `=`, `<>`, `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Date` | `encrypt.Date` | none |
| `DateEq` | `encrypt.Date` | `=`, `<>` |
| `DateOrd`, `DateOrdOpe`, `DateOrdOre` | `encrypt.Date` | `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Timestamp` | `time.Time` | none |
| `TimestampEq` | `time.Time` | `=`, `<>` (to the microsecond, truncated) |
| `TimestampOrd`, `TimestampOrdOpe`, `TimestampOrdOre` | `time.Time` | `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Numeric` | `encrypt.Decimal` | none |
| `NumericEq` | `encrypt.Decimal` | `=`, `<>` (`1.5 = 1.50`) |
| `NumericOrd`, `NumericOrdOpe`, `NumericOrdOre` | `encrypt.Decimal` | `<`, `<=`, `>`, `>=`, `ORDER BY` |
| `Json` (`eql.JSON`) | struct, map, slice, or `json.RawMessage` | none: the document is one ciphertext, stored and read back whole; see [Encrypted JSON documents](#encrypted-json-documents) |
| `JsonSearch` (`eql.JSONSearch`) | struct, map, slice, or `json.RawMessage` | containment, equality at a path, ordering at declared paths, several members of one array element, selection, subtree reads; see [Encrypted JSON documents](#encrypted-json-documents) |

Any built-in Go integer field takes an integer EQL type (ADR-0002): the field
is sealed at the type's width, and opens back into the field's type. A type
every value of which fits (an `int16` or a `uint16` field for `Integer`, an
`int8` for `Smallint`)
always seals; a wider one (an `int64` or a `uint32` field for `Integer`) is
range checked value by value, and `Encrypt` refuses a value that does not fit
with `ErrEncoding`, naming the field's kind and not the value.
`encrypt.Int128` and `encrypt.Uint128` are not converted, and floats take
exactly their own width.

A `TextMatch` index contains the 3-grams of a value, and each two-letter
word as a whole word. A 3-gram is a run of three characters, such as "mik" in
"Mike". The whole-word token lets you store a two-letter surname such as
"Ng". `Matches` with "ng" finds the rows that contain the word "Ng", such as
"Ng" and "Mike Ng", and not "Nguyen".

A query asks for its two-letter words only when the whole query is one
two-letter word. A query of three characters or more asks for its 3-grams
alone. So "Mike Ng" finds "Mike Ng" and "Mike Nguyen". A name typed in part,
such as "ke Ng", finds its row.

The word token adds one token for each two-letter word in a stored value.
The token is unique to the word. Someone who groups tokens across rows can
tell the rows that contain "Ng" from the rows that contain "Nguyen", and
count them. Without the word token, they see only the 3-gram that both
names share.

Some text cuts no token, such as an empty string or one letter. A
`TextMatch` field stores such text with an empty match filter. No `Matches`
query finds that value, and a `Matches` query of such text is refused. A
`TextSearch` field stores such text the same way. Its `Eq`, `Lt`, `Lte`,
`Gt` and `Gte` queries find the value through its other terms. A `TextSearch` query carries only the term its
operator reads, so `Eq` and `Lt` on one-letter text work and `Matches` on it
is refused; EQL v4 raises if a query lacks the term its operator compares. The number
equality types compare as
PostgreSQL compares the plain types: an integer equals itself whatever its
width, and for floats `-0.0 = 0.0` and `NaN = NaN`; the stored value still
decrypts to exactly what was written. The same holds for the date,
timestamp and numeric types: `NumericEq` normalises the scale, so `1.5` and
`1.50` are equal, and `TimestampEq` compares to the microsecond, truncating
(never rounding) the nanoseconds below it, so two instants in one
microsecond are equal; each still opens as it was written, a
decimal with its scale and a `time.Time` with its nanoseconds, in UTC. A
`time.Time` is sealed as its instant, whatever its location. A zero
`encrypt.Date`, a date outside years -9999 to 9999, an instant outside
`-009999-01-02T01:59:59Z` to `9999-12-30T22:00:00.999999999Z`, and a
decimal with more than 28 digits after the point are refused with
`ErrEncoding`. Ordered dates compare by day, timestamps by the truncated
microsecond, and decimals by value (`1.5` ties `1.50`).

The `Ord` and `OrdOpe` types store an OPE term, which EQL compares as bytes,
and order by ADR-0002's order key: integers by value, floats as PostgreSQL's
`float8` sorts them (`-0.0` ties `0.0`, every NaN is one value after
`+Infinity`), text by its fold (case and accents folded, under Unicode 16).
A field gets `Lt`, `Lte`, `Gt` and `Gte`, and a text field `Eq` too; sort
with `ORDER BY eql_v4.ord_term(col)`. `ord_term` returns a `bytea` domain, so
a plain functional btree index, `CREATE INDEX ON t (eql_v4.ord_term(col))`,
serves `<`, `>` and `ORDER BY` with no operator class. That is why these
types work on an install without superuser rights, where the ORE operator
class is skipped. On a number column SQL's `=` compares
the order term; stashgen writes no `Eq` method for one yet, since the engine
answers `Eq` through an equality term only. A text order type also stores
`TextEq`'s equality term, and `=` reads that, so `Café` and `cafe` are
neither `<` nor `>` each other and not `=` either. Text holding a code point
Unicode 16 does not assign has no order term and is refused. There is no
generated `Between` method on these EQL fields yet, although EQL v4 has
range query domains and `eql_v4.between` for them.

The `OrdOre` types and `TextSearchOre` order by the same key, through a block
ORE term (ore-rs's 6-bit schemes) in place of the OPE term. Each term
carries a random nonce, so EQL v4's own comparator orders them, not their
bytes: sort with `ORDER BY eql_v4.ord_term_ore(col)`, and index with
`CREATE INDEX ON t USING btree (eql_v4.ord_term_ore(col))`. That index needs
the ORE operator class, which only a superuser install creates; elsewhere
the installer disables these domains, and the `Ord` types are the ones to
use. Text whose fold is longer than 1023 bytes, or ends in NUL, has no block
ORE term and is refused, stored or queried.

The catalog in `eql.Types` also lists EQL types the engine does not produce,
with the reason for each; `stashgen` refuses those types with that reason.
The guest builds a producible value: the generated code
imports `encrypt/eql`, which embeds the build of the engine that holds the
EQL types and registers it on import, so the program runs that build and
stores what it returns. `Fields.Email.Eq` returns the `eql.TextEqQuery`
the column's `eql_v4.query_text_eq` operand takes; `TextEq` answers `eq`
alone, and a `TextMatch` field's `Matches` returns an
`encrypt.EQLMatchQuery`: the `eql.TextMatchQuery` operand with `Verify` and
`TargetLimit`. `mise run
wasm:guest:build:eql` builds that guest beside the other.

A cipher with a scope or a binding (`cipher.Scope(tenant).Bind(rowID)`)
seals a struct with an `encrypt_into` field as it seals any other struct.
The scope and the binding come after the column in the field's context.
The EQL value stores the table and the column alone, in `i`, so:

- open the value through a cipher with the same scope and binding;
- query it through a cipher with the same scope and no binding, such as
  `cipher.Scope(tenant)`. A binding is in no query context, so a query
  through a cipher with a binding is refused with `ErrEncoding`. The
  refusal covers every query method, such as `Eq`, `Matches`, and
  `Contains`. The query by the scope alone finds the row. Open the row
  it finds through `cipher.Scope(tenant).Bind(rowID)`;
- read part of a `JsonSearch` document (`Selector`, `Subtree`, `Children`)
  through a cipher with the same scope and binding. The selector or the
  tokens derive under the scope alone, as a query does, and the entries
  open under the scope and the binding. Every row of one `Open` call opens
  under that binding, so a read through a cipher with a binding reads that
  binding's row.

### Encrypted JSON documents

There are two EQL types for a JSON document. `Json` stores it as one
ciphertext in a `public.eql_v4_json` column
(`stash:"settings,encrypt_into=Json"`): nothing inside it can be searched,
and the stored value shows only the document's size. Use it for a document
that is stored and read back whole. `JsonSearch`, described below, stores a
document the database can search. Both take the same Go types. See
[A document with no index](../cmd/stashgen/README.md#a-document-with-no-index).

`JsonSearch` stores a whole JSON document in one `public.eql_v4_json_search`
column, from a struct, map or slice field, or a `json.RawMessage`
(`stash:"profile,encrypt_into=JsonSearch(ordered=$.age)"`). See the
[stashgen reference](../cmd/stashgen/README.md#encrypted-json-documents) and
the [runnable typed-document example](example/json/README.md). A struct is
marshalled with `encoding/json` when it is
sealed and read back into its type when it is opened. Its numbers come back
exactly; the stashgen README lists what `encoding/json` does not keep
(invalid UTF-8, a nil map or slice, a time's zone). Unlike the types above,
a type defined over `json.RawMessage` (`type Doc json.RawMessage`) is
refused; an alias of it (`type Doc = json.RawMessage`) is accepted. One
entry per node is encrypted, so the database can test containment, equality
and ordering at a path, return one node with `->`, and walk a subtree,
without decrypting:

```go
q, err := users.Fields.Profile.Contains(ctx, cipher, map[string]any{"plan": "pro"})
rows, err := db.QueryContext(ctx, `SELECT id FROM users WHERE profile @> $1::eql_v4.query_json`, q)

read, err := users.Fields.Profile.Subtree(ctx, cipher, "$.visits[*].at", encrypt.JSONReadOptions{})
// SELECT e FROM users, eql_v4.json_tree_subtree(profile, $1::text[], 64) AS e WHERE id = $2
// with read.Tokens() as $1; collect each row's entries, then:
values, err := read.Open(ctx, entriesPerRow)
at, err := encrypt.DecodeJSON[int64](values[0][0])
```

A needle or a value is a `json.RawMessage` of JSON text, or any Go value
`encoding/json` writes. A document contains a needle when it holds every
member the needle writes, and `encoding/json` writes a zero struct field
that has no `omitempty`: that field narrows the query to documents holding
the zero. Give a needle struct pointer fields with `omitempty`, or use a
map. `Contains` refuses a needle of the field's own struct type for this
reason. Each value a read opens is JSON text, and `encrypt.DecodeJSON` reads
it into a Go type.

A selection or read opens rows only as answers to the request that prepared
it: the engine derives the selector or the read again from the field, the
path and the cipher's keyset, and refuses a row that is not one it asked
for. It does not prove the database returned every row, or rows of the
database row you meant. `encrypt.JSONTokens` binds as a `text[]` literal,
and a selector or token as `text`; cast each parameter, as above, so
PostgreSQL picks EQL's operator and not `jsonb`'s; a zero one is refused
rather than bound. A token is a capability over its node's subtree in every
row of the column, and a path's keys can be your customer's data, so
`JSONToken`, `JSONTokens`, `JSONSelection`, `JSONRead`, and `JSONChildren`
print and log with the tokens, the selector, and the path redacted. A
`JSONValue` contains the plaintext a read opened, and prints it. A
`JSONChildValue` contains a child's key or index and its value. A
`JSONChildValue` prints and logs redacted, since a key can be your
customer's data. Numbers order as
`float64`, so integers past 2^53 can tie at an ordered path; containment and `EqAt`
compare them exactly. At a wildcard path, `->` returns an unspecified
element of each row, so an ordering over every element is written over
`eql_v4.json_tree_path_query(col, $sel)`, its matches (the stashgen README
shows the SQL).

#### Read the children of one node

`Children` reads one level of a document, without fetching the parent's
whole subtree. It takes three steps.

1. **Your app** calls `Children` with the parent's path, a path with no
   wildcard. `Children` derives the parent's token. A token is a value the
   database uses to find a node's entry. Deriving it asks ZeroKMS for
   nothing.
2. **The database (EQL)** runs `eql_v4.json_tree_children(profile, $1::text)`,
   with `children.Token()` as `$1`. In each row, it finds the parent's
   entry and returns the parent's direct children as encrypted entries. It
   never decrypts anything, and it never receives a key.
3. **Your app** passes the returned entries to `children.Open`. The engine
   checks that each entry is a child of the parent. Then it fetches the
   data keys from ZeroKMS and decrypts each child.

```go
// Step 1: derive the parent's token.
children, err := users.Fields.Profile.Children(ctx, cipher, "$.address")

// Step 2: run this query with children.Token() as $1, and collect every entry.
// SELECT e FROM users, eql_v4.json_tree_children(profile, $1::text) AS e WHERE id = $2

// Step 3: decrypt the entries.
members, err := children.Open(ctx, entries)
for _, member := range members {
	key, _ := member.Key() // "city", "street", ...
	value, err := encrypt.DecodeJSON[string](member.JSON)
}
```

Each child has a key, for a member of an object, or an index, for an
element of an array. The database returns an object's members in a random
order, so the key is how your app tells them apart. A child that is an
object or an array with members does not decrypt alone. Read it with
`Subtree` at its own path.

#### Choosing a JSON query

| To find rows where… | Use | Engages an index |
|---|---|---|
| the document contains a value, has a value at a path, or orders at one ordered path | `Contains`, `EqAt`, `At.<Path>.Lt` and the other orderings | yes: the GIN index for `@>`, a btree on the path's ordering term |
| one element of an array passes several tests (a visit that is at home *and* after 15) | `Elements.<Array>.Match` | no |
| a whole filter holds, written as a jsonpath predicate | `Match` | no |

The last two are evaluated inside a function, which tests every row a scan
gives it. On a large table, put an indexed condition beside them to narrow
the rows first, such as
`WHERE profile @> $1::eql_v4.query_json AND profile @@ $2::eql_v4.query_json_predicate`.

#### Test several members of one array element

At a wildcard path, an `EqAt` and an ordering are each answered by any
element, so a row can pass both through different elements: a visit at home
and another visit after 15. To require one element to pass every test, use
`Match` on the array's accessor under `Elements`. A field has one for each
array whose elements have an ordered member
(`ordered=$.visits[*].at;$.visits[*].place`). The generated `Paths` names
those members, nested as the JSON nests them, and `encrypt.AtPath` makes a
predicate from one:

```go
q, err := users.Fields.Profile.Elements.Visits.Match(ctx, cipher, encrypt.JSONReadOptions{},
	encrypt.AtPath(users.Paths.Profile.Visits.Place).Eq("home"),
	encrypt.AtPath(users.Paths.Profile.Visits.At).Gt(15),
)
rows, err := db.QueryContext(ctx, `SELECT id FROM users WHERE eql_v4.json_tree_element_match(profile, $1::eql_v4.query_json_elements)`, q)
```

A path carries its array and the member's Go type from the document's
struct, so a value of another type, or a predicate on another array's
member, does not compile. For a filter built at run time, name the member
with the array's `Member`:
`users.Fields.Profile.Elements.Visits.Member("place").Eq("home")`. A member
the field does not order is refused with `ErrTerm` before the engine is
asked, and the error names it.

Each comparison is of the member's ordering term, so `Eq` compares text
case- and accent-folded (`"home"` equals `"Home"`), and integers past 2^53
can tie; `EqAt` is exact. A row whose array is longer than
`JSONReadOptions.WildcardBound` (64 by default) fails the query with SQLSTATE
22023 rather than answer over part of the array: set the bound past your
longest array.

#### Filter with a jsonpath predicate (`jsonb_path_match`)

`Match` on the field takes a whole filter as one parameter: a jsonpath
predicate and its variables, the two arguments plaintext
`jsonb_path_match(col, $1, $2)` takes. The engine parses the predicate and
compiles it into a tree of the operands the methods above derive; the Go
side reads none of it.

```go
q, err := users.Fields.Profile.Match(ctx, cipher,
	`$."plan" == $plan && $."age" < $max`,
	map[string]any{"plan": "pro", "max": 40}, encrypt.JSONReadOptions{})
rows, err := db.QueryContext(ctx, `SELECT id FROM users WHERE profile @@ $1::eql_v4.query_json_predicate`, q)
```

`eql_v4.json_tree_match(profile, $1::eql_v4.query_json_predicate)` returns
the same rows, for a client that calls functions rather than operators.

The variables are a map, a struct, or a `json.RawMessage` that writes a JSON
object. **Pass an empty map, `map[string]any{}`, when the predicate has
none.** A nil `vars` does not mean "no variables": it binds as SQL `NULL`, as
it does over plaintext, and the query matches no row.

The predicate may use:

- paths of `$` followed by `.key`, `."quoted key"` and `[*]` steps;
- `==`, `!=`, `<`, `<=`, `>` and `>=` between a path and a variable or a JSON
  literal;
- `exists(path)`, and `exists(path ? (@.a == $x && @.b > $y))` to test
  several members of one array element;
- `&&`, `||` and `!(…)`.

An ordering needs its path in the field's `ordered=`, and so does each member
of an `exists` filter with more than one condition; one that is not ordered
is refused with `ErrTerm`. Anything outside the grammar is refused as a
`*Diagnostic` wrapping `ErrEncoding`. Its `Reason()`, `Construct()` and
`At()` give the reason, the construct in the grammar's words and the byte
offset in the predicate where it starts. None of them includes the
predicate's text or the variables' values.

Each row answers as `jsonb_path_match` does over its plaintext, except in
five cases. The
[stashgen reference](../cmd/stashgen/README.md#encrypted-json-documents)
gives an example and a workaround for each:

- Lax mode does not unwrap an array whose path has no `[*]`: write the `[*]`.
- Nor does it wrap a value that is not an array under `[*]`: keep arrays as
  arrays.
- A string compared with a number is false under `==` and true under `!=`.
- Orderings, and filters with more than one condition, compare folded terms:
  text case- and accent-folded, numbers as `float64`.
- An ordering of a JSON `null` is NULL where jsonpath says false. A `WHERE`
  returns the same rows either way; only selecting the boolean itself shows
  the difference.

A filter with more than one condition reads each array to
`JSONReadOptions.WildcardBound` elements, as the element match does.

## Testing your application

Package `encrypttest` gives a test a client that needs no network and no
CipherStash credentials. Use it in CI that has no route to ZeroKMS.

1. Add the module at the same version as the SDK. It is a module of its own,
   so a program that never imports it never downloads the test builds of the
   engine it embeds.

   ```sh
   go get github.com/cipherstash/stack/languages/golang/encrypt/encrypttest@v0.1.0
   ```

   Use the SDK's version in place of `v0.1.0`. `NewClient` fails the test
   when the two versions differ, because its test builds match one version
   of the SDK.

2. Create the client in the test. It closes when the test ends.

   ```go
   import "github.com/cipherstash/stack/languages/golang/encrypt/encrypttest"

   func TestSaveUser(t *testing.T) {
   	client := encrypttest.NewClient(t)
   	cipher := client.Keyset(encrypt.KeysetName("tenant-42"))
   ```

3. Call your code with it, as you would call it with a production client.

   ```go
   	encrypted, err := users.Encrypt(t.Context(), cipher, people)
   	if err != nil {
   		t.Fatal(err)
   	}
   	// Insert, query with users.Fields.Email.Eq, then read back:
   	opened, err := users.Decrypt(t.Context(), client, encrypted)
   ```

The client runs the same engine and generated code as a production client.
Only the key source differs: each data key derives from a seed, not from
ZeroKMS. An EQL v4 column accepts its values, and its query terms match them.

It fails as a production client fails. A cipher refuses another keyset's
value with `ErrForeignKeyset`. A wrong context fails with `ErrForbidden`.

Every keyset exists, so a test selects any name or id with nothing to
create. A test therefore never sees `ErrNotFound` for a missing keyset.

Every client with the default seed opens what another sealed, in any test
process. `encrypttest.WithSeed` chooses another seed. A seed changes the
data keys, not the search terms. To keep tests apart in a shared table, give
each test its own keyset name.

Never seal real data with it: anyone with the seed derives every key. Import
`encrypttest` only from `_test.go` files, so it stays out of production
binaries. `NewClient` fails the test outside a test binary.

## Building

The package embeds `wasm/stack_encrypt_guest.wasm`, a build artefact of the
Rust crate in [`guest/`](guest/), and package `encrypt/eql` embeds the EQL
build beside it. A tagged version of the module (such as `v0.1.0-alpha.1`, as
`go get` resolves it) carries both builds and the credential guest: the
release workflow commits them to the commit the tag names, so a module that
requires a tagged version needs no Rust toolchain and no build step. A
pseudo-version does not. `go get ...@main`, or any commit rather than a
tag, fetches a tree without the builds; it compiles, and `NewClient` returns
`ErrGuestNotBuilt`.

In a checkout of this repository the builds are not committed: run
`mise run wasm:guest:build` (and `mise run wasm:auth-guest:build` for the
credential guest) before `go test`, and
`mise run wasm:guest:build:deterministic` and
`mise run wasm:guest:build:eql:deterministic` for the test builds that
package `encrypttest` embeds. The hermetic round-trip and fixture tests use
them too. Without the builds `NewClient` returns `ErrGuestNotBuilt` and the
tests skip; `encrypttest.NewClient` fails its test. The `encrypttest`
module's tag at the same version carries the test builds.

`encrypt/encrypttest` and `encrypt/example` are modules of their own, so
`go test ./...` from `languages/golang` does not reach them. `mise run
go:test` tests all three modules.

This package is the reference integration for the engine. How the binding
works, what crosses it and how to build one for another language is the
guide in `packages/stack-encrypt/docs/language-integration.md`.

## Licence

The Go code in this module is MIT-licensed ([`LICENSE`](../LICENSE)). The
WASI guests it embeds are compiled from Rust crates that are not: the
stack-encrypt guest and its EQL build are compiled from `stack-encrypt`,
`stack-kms`, `stack-auth`, `stack-profile` (a dependency of `stack-auth`) and
`stack-guest-abi`, which are licensed under the
[PolyForm Internal Use License 1.0.0](https://polyformproject.org/licenses/internal-use/1.0.0).
Those terms allow use for your internal business operations only. Each
crate's `LICENSE` in the
[CipherStash Stack repository](https://github.com/cipherstash/stack/tree/main/packages)
has the full text.
