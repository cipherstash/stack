# Stack Encrypt

Client-side encryption of values under per-value ZeroKMS data keys, and the
derivation of searchable index terms from the same values. Covers
`stack-encrypt`, `stack-encrypt-derive`, and the WASI guest in
`languages/golang/encrypt/guest` that exposes them to Go.

## Language

**Cipher-directed**:
Encryption driven by the value's shape: the value describes itself once
(vitaminc's `Encrypt`), vitaminc walks it into sealed leaves, and the
caller decides the context, which may be absent.
Nothing declares an index and no output type is involved. One of the two
preferred entry points for a native Rust caller. A language SDK may leave it
out: the Go SDK seals a whole value through a plan, so that every sealed
value has a declared context.
_Avoid_: raw path, low-level path

**Target-directed**:
Encryption driven by the output type: the type being produced (a ciphertext, a
term, a record) declares what it is derived from, which operations produce it,
and which context it demands; execution belongs to the cipher. Rust-only: a
hand-written `EncryptTarget` type, the combinators, and the derive. With
cipher-directed, the preferred entry point for a native Rust caller. A
binding reaches indexes and field-by-field encryption only through a plan
lowered from data, which runs the same engine.
_Avoid_: typed path, high-level path

**Binding**:
The FFI or WASI interface between the engine and a target language: the
guest's exports and the data that crosses them. A user of that language does
not call it.
_Avoid_: SDK, mirror, name binding (that is a keyset name's)

**Language SDK**:
What users of a target language work with day to day. In Go: struct tags, the
generator, and the code the generator writes. It reaches the engine only
through the binding.
_Avoid_: binding, wrapper, mirror

**Declaration**:
A value that says how a plaintext becomes a target: a sink for the walk, a
finishing step, and the context. In Rust it is a value of the `encrypt`
module, such as `ciphertext().index(equality())`. A user of a language SDK
writes one in that language's form.
_Avoid_: schema, config, mapping

**Walk**:
One pass over a value. It reports each scalar, map, and sequence, in order,
to a sink.

**Sink**:
What a walk reports to. A sink stages what an operation needs from the
value.

**Operation description**:
The target's declaration of the ciphertext and term operations, source selections,
and context requirements needed to produce it.
_Avoid_: user-supplied encryption callback, plan (a plan is reusable and
produces a description each time it runs; a description is one run)

**Plan**:
The description of a record that a language binding sends as data: its
fields, and each field's indexes and context. It is the serialized form of
a declaration. The record plan of `dynamic::record` is being deleted; the
one-walk plan says what takes its place.
_Avoid_: schema (that is the source's shape, which a plan does not describe),
mapping, config, target (a plan may name a target type for a field)

**Target**:
A type that decides a field's layout, and so the queries it answers, through
its own `EncryptTarget`: an EQL type, `Encrypted<Terms>`, or a type of the
consumer's. A plan field is either plain verbs (encrypt, index, passthrough)
or one target, never both. Rust-only, since it names a Rust type; a binding's
counterpart is generated code (in Go, the generator's output), which
assembles the same layout from the engine's standard outputs.
_Avoid_: domain (that is EQL's word for a SQL type), registry, kind

**Index**:
A declared derivation of a searchable value from a plaintext — equality,
match, ORE, OPE or JSON — named in a plan. A field carries indexes beside its
ciphertext, or indexes alone, in which case it is written and searched but
never read back unless an index's own output is reversible (the JSON index's
is, because its term has sealed parts; the other terms are one-way). A type on the Rust side, generic over the plaintext, so
an index that does not apply to a type (match on an integer) does not
compile; data at a binding boundary. An index answers queries by source
type: a scalar index answers one, the JSON index answers containment, a
path, and a value at a path. Each index declares the operators it answers
once (`Ore::OPERATORS`), and a field declares at most one index per
operator: `(Equality, Ore)` is allowed, `(Ore, Ope)` is refused when the
plan is built.
_Avoid_: term (that is what an index produces), output, search type, target
(the JSON index replaces the ciphertext but is still an index)

**Ciphertext transcoding**:
Construction or inspection of an encrypted target through its native encrypted
structure, preserving the distinctions between ciphertext, terms, metadata, and
authenticated structural markers.
_Avoid_: plaintext serialization, re-encryption

**Context**:
The value a ciphertext is authenticated under and a term is derived under. A
leaf requires a nonempty context, validated by Vitamin C and owned in a
`CallerContext` (both encodings — what a term is derived under, and what a
record deriving terms threads to every field) or an `AeadContext` (the AAD
encoding alone — what a ciphertext is sealed and opened under; a record
deriving terms hands its ciphertext fields that half of its `CallerContext`);
a `nonempty!("users").with("email")` pair (a table and a column are two
parts, rendered `users/email`), a `NonEmpty::new(value)?` at runtime, or a
bare integer. It becomes the ciphertext's associated data,
the term's PRF context, and the ZeroKMS descriptor of the data key.
_Avoid_: AAD (that is one of its encodings, not the concept), lock context

**Own context**:
The context a field carries itself: `<record context>/<identity>`, where the
identity defaults to the field's name and `identity = ".."` pins it (see
**Identity**). A caller's scopes *extend* it (`(("users", "age"), tenant)`);
it is never discarded. A subtree of a declaration is given one with `under`
(the caller's is then optional) or `extend` (the caller's stays required).
_Avoid_: default context, field prefix

**Path**:
A context component that says what the value is, as plain text: `users`,
then `email`.

**Partition**:
A context component that splits data into groups, such as a tenant ID. The
word takes the place of "scope" in a declaration.

**Bind**:
A context component that ties one ciphertext to one value, such as a unique
ID. A term is never derived under it.

**Scope**:
The word of the derive and of the older combinators. A declaration says
partition.

A part of a context that a query can supply too: the record's name, a
field's name, a tenant. The declared scopes come first, then the caller's.
A scope narrows the data and the queries over it. The **query context** is
all the scopes, and the search terms derive under it. Declared as
`scope(tenant: u64)` for a part the caller passes as `Scope::new(tenant)`,
or `scope(field = "tenant")` for a part stored in the row. Go: `Scope`,
formerly `Extend`.
_Avoid_: extension (the old word), label (that is a key tag fact), tenant
(one example of a scope)

**Binding**:
The word of the derive and of the older combinators. A declaration says
bind.

A part of a context that ties a ciphertext to one row, such as a row ID. A
query does not know it. The **stored context** is the query context followed
by the bindings, in order, and the data key and the AAD derive under it. So a
bound row is found by a query under the scopes alone, and fails to open in
another row. Declared as `bind(row: u128)` for a part the caller passes as
`Bind::new(row)`, or `bind(field = "id")` for a part stored in the row. The
kind of a part is in no derivation: a record with no binding stores the
bytes it always did. Go: `Bind`.

The word has a second meaning in this repository. AGENTS.md calls the FFI
or WASI layer between the engine and a language a binding, and the
conformance README's "bindings" are those. The `record-bindings-v1` profile
tests context bindings, this entry's.
_Avoid_: lock, label, row context, extension

**Context field**:
A field of a value whose value is the context of the value's other fields.
It is stored as a passthrough field, so the record can be opened without
being told the context, and on open each field is checked against it, so a
context field changed in storage does not open. One of a plan's three
context sources.
_Avoid_: key field, tenant column, scope field

**Threaded context**:
The one context a target's declaration tree hands to every operation beneath
it (ADR-0004): a type parameter of `Encryption`, so a target cannot route what
it is handed to one operation and something else to another, and two subtrees
needing different kinds of context do not zip. `under` and `extend` are the
only ways to change it; each covers a whole subtree and is written in the
declaration, and the tree does not tell a record's two fields from a target's
two halves.
_Avoid_: scope (that is one part of a context), shared context, per-operation context

**Descriptor**:
The context, rendered as the string ZeroKMS binds into every data key and
logs per retrieval, rendered from the context's parts: plain text verbatim,
integers by their width, sign-blind (`7u64`, and `7i64` is `7u64`), a list's
parts joined by `/` (`users/email`; a nested list is parenthesised,
`(users/email)/7u64`); text that could read as another form — containing
`/`, `(` or `)`, beginning with `b64:`, a digit or `-` — is `b64:`-escaped,
so one text part can never read as two, and an empty part inside a list is
the bare `b64:`. Rendered by one function, `Descriptor::from_piece`, and
**frozen**: a change re-keys everything. Finer than the encodings for a
pre-encoded `Context` (opaque bytes) and coarser for shapes that render alike
(`7i64` and `7u64`): seal and open must present the context in the same
shape. The descriptor is derived, never authored: nothing takes a descriptor
string from a caller.
_Avoid_: key name, key id, path (that is a `Label`)

**Describe**:
The trait of a value whose parts are a descriptor of its own — the identity
data is keyed under, as opposed to an arbitrary context. An implementor
returns its parts as a `Description`, built from a first part so it is never
empty, and never writes rendered text, so the one renderer keeps distinct
values apart whoever implements it. Open: a consumer's own column or
document type implements it; `Label` does, and EQL's `Identifier` does.
A `Describe` type is also a context, through the same parts
(`to_context` is what its `IntoContext` returns).
_Avoid_: descriptor trait, Descriptor (the rendered string), DescriptorBuilder

**Label**:
The *name* of the data a value is sealed under (`users/email`,
`documents/v2/body`): the first-class `Describe` type, a path of plain
segments, each checked (non-empty; no `/`, `(`, `)`, control or invisible
format characters; not beginning with `b64:`, a digit or `-`), so its `Display` is its
descriptor and parses back losslessly. A context carries a name and,
optionally, a *scope* (a tenant, a row id), and each has one spelling: the
name is a `Label`, a flat list; the scope is `with`, which appends and nests
(`(users/email)/7u64`). Never build a name with `with` or put a scope in a
`Label`. A two-segment label is the context a `struct = ..` derive binds for
a field, so a label opens a row a derive wrote. An EQL consumer names its
data with an `Identifier`, a two-segment label.
_Avoid_: identifier (that is EQL's two-segment case), prefix, column context

**Leaf**:
One sealed scalar in the encrypted tree.
_Avoid_: primitive, scalar output

**JSON tree**:
The stored form of a JSON document that can be searched: one entry for each
node, with selectors and tokens. It is EQL's `JsonSearch`. The code in
`stack-encrypt` calls it the JSON index.

**Opaque JSON**:
A JSON document stored as one ciphertext of its JSON text, with no index. It
is EQL's `Json`.

**Record**:
An output type assembled from leaves derived from one plaintext (a `plaintext
= T` derive).
_Avoid_: composite, struct (the plaintext is the struct; the record is
derived from it), row (that is where a database stores a record)

**Field-by-field record**:
A record whose top-level fields are each sealed under their own context,
`<context>/<field>`, so a field can be stored, read, indexed and queried
without the others. One level: a nested value is a tree under its field's
label, as `encrypt` on a nested value is everywhere else. What a `struct = T`
derive produces and a `fields()` plan declares.
_Avoid_: struct record, columns, row, table

**Passthrough**:
A field or leaf carried through encryption as it is: present in the output
so the value is whole, neither sealed nor authenticated, so a change to it
in storage is not detected. A plan names a passthrough field explicitly; a
field the plan does not name is an error, in either direction.
_Avoid_: plaintext field, skipped field, excluded field

**Stored struct**:
The struct that a program writes for one encrypted value, such as one
column of a database row. `#[derive(EncryptTarget)]` with
`#[stash(plaintext = T)]` writes both ways of it. It is built from the
typed output of its declaration, and gives that output back.

The type of each field says what the field stores: the sealed value, the
path, one term, or one label. With a path, `encrypt_stored` and
`decrypt_stored` run its declaration. With no path, it is the type of an
encrypted field of a stored record.
_Avoid_: record (that is a value with named fields), row (that is where a
database stores the value)

**Stored record**:
A stored struct with one field for each field of a plaintext struct:
`#[stash(record = User, path = "users")]`. Its declaration is a record
with the path of the struct. An encrypted field stores the encrypted form
of the plaintext field of the same name. Its type is a stored struct, such
as `Email`.

A passthrough field stores its plaintext field as it is. The partition
and the bind of a stored record are on the record. So each encrypted
field has the context of the record, then its own segment.
_Avoid_: row (that is where a database stores a stored record),
field-by-field record (that is what the older `struct = T` derive
produces)

**Field alone**:
One field of a record, encrypted, decrypted, or queried without the other
fields (`OnlyField`). It has the context that it has in the whole
record. So a value sealed alone opens as that field of the whole record,
and a field of the whole record opens alone.

`record()` and then `only(field)` declares one by hand. The call
comes after the path, the partition, or the bind of the record, and
before any field. The path of the field is the path that its declaration
states. The derive of a stored record builds one for each encrypted
field, in its field reference.

On the tree route, the output of a sealed field alone has the labels of
the record, then the labels of the field. The typed output of a query of a
field alone has no label (see **Query struct**).

The record can read a partition or a bind from a field. The field alone
takes that value from the caller, as a `given` value.
_Avoid_: column, single field, field handle (that is the dynamic form)

**Query struct**:
The operand of a query, such as the value that SQL compares a column
with. A query struct stores the terms of the query, and may store its
path. A query struct has no sealed value and no label. The stored type
of a field names its query struct for an operator with
`Satisfies<OP, OPERAND>`. So
`encrypt_with(EncryptedUser::EMAIL.query::<op::Eq>(), value)` needs no
type on the `let`.

The query struct states the plaintext of its query, and the declaration
of its query, with `DeclaredQuery`. The plaintext of the query is not
always the plaintext of the field. A range of ages takes a pair of two
ages.

`#[derive(QueryTarget)]` writes both impls, from
`#[stash(plaintext = String, satisfies(op::Eq = Email))]`, and the
visitor of the struct. It writes one `DeclaredQuery` impl for each
`plaintext`. The type of each field says what it stores, as in a stored
struct. The two bounds of a range are marked `#[stash(low)]` and
`#[stash(high)]`.

A query struct is optional. Most programs take the `EncryptedQuery` that
`.typed()` returns.

The module `stack_encrypt::query` contains `Satisfies`,
`DeclaredQuery`, and `FieldQuery`, the query of a field.
_Avoid_: query term (that is one term of a query struct), operand type

**Reader**:
An operation that reads its plaintext through a reference: sealing a
ciphertext, deriving a term, the JSON index, and a query's value. A
declaration has any number of them over one value, and none copies it.
One exception: sealing a borrowed JSON document on a keyset that is not
loaded yet keeps one copy until the keyset arrives, and wipes it.
_Avoid_: borrower, viewer

**Taker**:
An operation whose output is the plaintext itself. `passthrough` is the
only one. In an owned description, the one operation that is handed the
value is the first written; every other operation over that value reads a
borrow of it.
_Avoid_: consumer, owner

**Identity**:
The label segment a field's data is keyed under, fixed when the data is
first written and never changed afterwards. It defaults to the field's
record name and is pinned apart from it once a stored column is renamed, so
the stored name moves and the key does not.
_Avoid_: column name (that is where the data is stored now), context (an
identity is one segment of one)

**EQL type**:
An output type that participates in EQL — a ciphertext or index term stored
for query — and so carries the contract that its context is supplied and
non-empty. EQL integration supplies a concrete identifier; generic target records need not be EQL types.
_Avoid_: searchable type, indexed type

**Term**:
What an index gives for a plaintext under a context. Most terms are
deterministic, one-way values: one for equality, ORE, or OPE; a set of them
for match. A term can have sealed parts. The JSON index gives one term, a
`JsonDocument`: entries whose selectors are derived values and whose
ciphertexts are the nodes, under one data key.
_Avoid_: index (that is the declaration; a term is what it produces), token,
hash

**Query**:
Deriving the query term for a plaintext under a field's plan, with no
ciphertext, to match terms already stored. A query names an operator, and the
plan finds the index that answers it. A query against an index the plan never
declared is refused, so a query cannot silently match nothing.
_Avoid_: probe, search term, lookup, encrypt query (that is the TypeScript
package's method name, not the concept)

**Operator**:
What a query asks of the server — equality, text match — as a unit type
(`op::Eq`, `op::Matches`). Every operator is declared once, with its wire
name: `op::Eq`, the dynamic `Op::Eq` and `"eq"` are three faces of one
operator. An index declares the operators it answers and the query term it
sends for each, and prepares a query once (`Supports::prepare`): what it
refuses, and what the query keeps to check a row. A target type names the
index that answers each operator for it. An operator nothing answers is
refused before any key is requested: at compile time where the plan's type
shows it, when the query is awaited where the plan is data (ADR-0009).
Case belongs to the match index's configuration, not to the operator.
_Avoid_: query type, index (that is what answers the operator), `OpSpec`
(the dynamic enum's old name)

**Field reference**:
The value a typed query of a derived record's field starts from. The
derive emits one per field, as an associated constant named after the field
in upper case (`EncryptedUser::EMAIL`). A field reference names the field, the
context the derive sealed it under, and the field's target type. It also
names the type of the scope the record's caller supplies. The target
type's `Answers` impls give the field reference one method per operator the
field's index answers, checked at compile time.

A query from a field reference takes the record's scope once, by type. It takes no
binding. It derives under the declaration the derive wrote, so it is the
stored term. No plan is written by hand beside the record.

`FieldReference::contexts()` is the record's contexts narrowed to the field, and
`assert_context!` takes a field reference. A field of several indexes answers each
operator through the one index that answers it. A nullable field answers
what a present value answers. A record field's reference reaches the inner
record's field references with `.field(..)`, under the outer field's context.
`#[stash(query = T)]` gives a field reference the type its queries take.

The older `struct = T` derive writes `stack_encrypt::FieldReference`, the
type that the paragraphs above describe. Two types have the name until
that derive is removed.

The second type is `stack_encrypt::output::stored::FieldReference`. The
derive of a stored record writes one as a constant for each encrypted
field, such as `EncryptedUser::EMAIL`. It names the field and builds its
field alone. It is the first argument of `encrypt_with` and
`decrypt_with`, and `query::<Op>()` gives the query of the field.
_Avoid_: field marker (its old name), field handle (that is the dynamic form),
column, accessor

**Declared path**:
A path into a JSON document field that the field's
`#[stash(json(ordered = { "$.age": u32 }, paths = { "$.name": String }))]`
names, with the type of the values at it. An `ordered` path's values carry
an ordering term; a `paths` path is compared with equality alone and adds
nothing to the field's options. The derive parses it at compile time and
gives it a method under the field reference's `at()`, and, for an ordered
member of an array, one under `elements()` (`DeclaredPath`,
`ElementMember`). A path given as text at run time (`at_text_path`) is not
a declared path.
_Avoid_: typed path (that is the target-directed form), static path

**Planned**:
A value under a plan that is data, `Planned::new(&plan, value)`. The
value is a frame under a record plan or a query plan, an `OwnedFrame` or a
`Frame` borrowed from bytes the caller keeps, or a stored row under a
record plan. A target in the owned API's sense, so
`encrypt_into`, `decrypt_from`, and their `_with_context` forms run it.
The caller's scope and bindings are the one context argument, after the
plan's own.

It prints neither its value nor its plan. The frame is a protected
buffer, wiped as it is dropped. A serialised form, what a binding sends
for an operation, is to come (#1594). The Go module still sends a plan
frame and a value frame.
_Avoid_: request, envelope (that is the storage format), record (a
`Planned` can contain a query value)

**Query plan**:
A record plan narrowed to one field and one operator, `plan.query(field,
op)`. It is refused where it is made when none of the field's indexes
answers the operator. So a query plan in hand is one the engine derives a term
for. A query value under it is a `Planned`, and encrypts to the query
term.
_Avoid_: query, index (that is what answers the operator)

**Field handle**:
One field of a plan that is data, for a query: `plan.field(name)`, or
`plan.field_with(name, &resolver)` for a field that names an EQL type. It
has one method per scalar operator and `op(..)` for any operator. Each is
checked against the plan where it is called, then `.scope(..)` and
`.encrypt(&keyset)` follow.

The dynamic counterpart of a field reference. Neither has a `bind` method: a
binding is in no query context.
_Avoid_: field reference (that is the typed form), column

**Query term**:
The value a query sends to the server. It is not the stored term: equality
sends the same HMAC it stores, but a match query is a filter over the query's
value, where the stored term is a filter over the whole stored value. A query term is never
stored, and a query chain never sends a stored term as a query.
_Avoid_: probe, stored term (that is what a write keeps)

**Open**:
Decrypting through a plan: reading back every field of a record that can
come back (sealed and passthrough fields, not index-only ones), each under
the context the plan gave it, or the one value of a one-value plan as its
plaintext type. Decrypt is the cipher-directed counterpart, which takes a
ciphertext and its context with no plan.
_Avoid_: decrypt (for the plan form), unseal, read

**Pending**:
An output whose local work (term derivation, per-leaf sealing plan) is done
and whose ZeroKMS key requests are queued but not sent. Pendings compose
(`zip`, `map`, `all`) so a whole struct or `Vec` settles in one batched call.
_Avoid_: future, promise

**Audit metadata**:
Facts about one call, such as its purpose or a request id
(`AuditMetadata`). ZeroKMS writes the facts to its audit log, beside the
identity that made the request. Audit metadata is optional. A call sends
one map, with every key request that it makes. Attach the map last, with
`.audit(..)`: the result (`Audited`) can only be awaited.

ZeroKMS does not verify the facts. No key depends on them, so nothing may
rely on them for access control. A decrypt can send different facts from
the encrypt. The ZeroKMS protocol calls audit metadata the request's
*unverified context*.
_Avoid_: context, unverified context, label, lock context

**Credential**:
What a caller hands over with a call so that the call's requests are made
as that caller. It is whatever the auth strategy exchanges for a ZeroKMS
token: for `OidcFederationStrategy`, a JWT, most often the end user's.
Attach it last, with `.with_credential(..)`, as audit metadata is
attached: the result (`WithCredential`) can only be awaited, or audited
and then awaited. So one call has one credential. Every request the call
makes is made with it: its key requests, and the load of a keyset it needs
that the cipher has not loaded. A cipher and a keyset hold no credential.
A key source is one of two kinds. One that takes a credential with each
call (`CredentialKeySource`) can only be called with one: a call without
`.with_credential(..)` does not compile. One with an identity of its own,
such as a client with an access key, takes none: `.with_credential(..)`
does not compile.
_Avoid_: user (a credential may be a service's or a job's), token (that is
what the strategy gets in exchange, and what ZeroKMS receives), identity
(that is a value's `Identity` in a context), lock context (that is bound
into the key)

A key source that takes a credential with each call has none at startup.
For such a key source, `init` loads no keyset. The first call on the default
keyset that is awaited loads it, with the credential of that call. A call on a
keyset selected by id or by name loads that keyset only. Until then a
handle on the default keyset is on a keyset that is not loaded: a call
built through it asks for the keyset when it settles.

**Keyset**:
The ZeroKMS key domain a data key is minted under and an index key belongs
to — one per tenant is the common shape. A client may use any number;
`StackCipher` belongs to the client, not to a keyset. Its **id** (a UUID)
is its identity: globally unique, carried in every sealed leaf, never
re-checked.
_Avoid_: dataset, key ring, tenant (a tenant *has* a keyset)

**Keyset cipher**:
`KeysetCipher`, the cipher bound to one keyset, and what every operation
that *mints* binds to — sealing values, sealing records, deriving terms.
An owned handle (a cipher reference plus the keyset's loaded state), cheap
to clone and to hold per request. Decrypting through one is a *constraint*,
not a capability: it refuses a leaf from any other keyset.
_Avoid_: keyset handle (use "handle" only for the object, not the concept),
sub-cipher, tenant cipher

**Cipher reference**:
`CipherRef`: what a `Pending` was built through, and therefore what it is
allowed to do. Built through a `KeysetCipher`, a pending is *confined to*
that keyset: it mints under it and opens leaves from no other. Built
through a `StackCipher`, it mints nothing and opens leaves from any keyset.
A `CipherRef` is the one borrowed value that carries the choice: a
connection and, for a keyset, which one. It is built from a reference to
either cipher, or from an owned `KeysetCipher`. The typed API and the
dynamic interface both take it. Two pendings merge when they agree on a
keyset — which cipher *value* each came from is not part of the rule.
_Avoid_: scope (that is a part of a context), binding (that is a name's),
context (that is the AAD's), opener

**Name binding**:
The cache's record that a keyset name resolved to a keyset id, and when.
A name is a *lookup ZeroKMS answers*, not an identity — ZeroKMS allows
renames — so a binding is trusted only within a window, a keyset holds at
most one at a time, and no binding outlives the id it names.
_Avoid_: alias (the struct is called `Alias`; the concept is a binding),
name cache entry

**Freshness window**:
How long a name binding is trusted before the next selection by that name
asks ZeroKMS again (`DEFAULT_NAME_TTL`, five minutes;
`StackCipherBuilder::keyset_name_ttl`). It bounds how long a rename can go
unnoticed by a running process, the way a resolver's TTL does; `ZERO` makes
every selection by name a round trip. Selection by id has no window.
_Avoid_: cache expiry, staleness (a binding past its window is *stale*, the
window itself is not)

**Resolution ticket**:
A monotonic stamp (`Resolution`) a lookup takes on its way to ZeroKMS and
hands back on insert. Resolutions run outside the cache lock, so answers
land in any order; the ticket is what says which *question* was later, and a
binding follows the later question rather than the earlier arrival.
_Avoid_: generation, version, sequence number

**Watermark**:
The place in the resolution order of the latest answer the cache holds
nothing of to order an older answer against: an entry eviction has dropped,
or ZeroKMS's answer that a name is bound to nothing. Once an entry is gone
there is nothing left to order an older answer for that keyset against, and
a negative answer is held as no binding at all, so no binding is made from
an answer older than the watermark. One watermark for every name, not one
per forgotten name — a cache whose whole contract is a bound must not grow
a record per eviction or per unbound name.
_Avoid_: tombstone, negative cache, evicted binding (it is the entry's
place, not a binding's), eviction watermark (eviction is one of two things
that raise it)

**Foreign keyset**:
A keyset other than the one a `KeysetCipher` is bound to, from that
handle's point of view. Handing it a leaf sealed under one is
`Error::ForeignKeyset`, refused before any key is retrieved — the
guarantee a handler for one tenant asked for by taking a handle.
_Avoid_: wrong keyset, other tenant

## Guest memory (Go host)

**Reservation**:
The guest's whole linear memory, address space of the module's declared
maximum taken once (`mmap PROT_NONE`, `VirtualAlloc MEM_RESERVE`) so the
memory never moves. Growth commits more of it from the front.
_Avoid_: buffer (that is wazero's view of the committed part), allocation

**Commit**:
Making a range of the reservation readable and writable as the guest grows,
and locking it. A commit is what a lock is granted or refused on.
_Avoid_: grow (that is the guest's request; the commit is the host's answer)

**Lock**:
Pinning committed memory in RAM (`mlock`, `VirtualLock`) so it is never
written to swap, and on Linux excluding the reservation from core dumps
(`MADV_DONTDUMP`). "Locked", of a client, means both held.
_Avoid_: pinned, wired

**Lock policy**:
What a refused lock means for a client. *Best effort*, the default: the
refusal is recorded and reported (`MemoryLocked`, `MemoryLockError`) and
the client works on with memory that may be swapped. *Strict*
(`RequireLockedMemory`): `NewClient` fails with `ErrMemoryLock`, and so
does any later call whose growth cannot be locked.
_Avoid_: mode, hard/soft

**Growth refusal**:
Under the strict policy, a commit whose lock was refused and was therefore
given back before the guest saw it. It fails the call that needed it and
leaves the client's lock report unchanged, since nothing unlocked was
admitted. A refusal of the guest's own allocation aborts the guest and
closes the client.
_Avoid_: lock failure (that is the report of memory admitted unlocked)

**Heap fallback**:
A Go slice standing in for a reservation where none can be made: a
platform with no primitive this package uses, or a 32-bit host asked for
wasm's 4 GiB default. It still wipes on growth and release; it cannot be
locked, and the client reports so.
_Avoid_: default allocator (wazero's, which is never used), unlocked mode

