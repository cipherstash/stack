# One walk for a record, and host-built stored types

Status: draft, 1 December 2026, updated 24 December 2026. The decisions in
[Decisions](#decisions) are Dan Draper's. The steps are a proposal.

A design review on 8 December 2026 changed the declaration design.
[A declaration](#a-declaration) states the design as it stands. A section
that this update did not change can still have the older words: "scope",
"binding", "label" for a path, and `zip`.

Dan Draper answered every open design question of step 1.4 on 17 December
2026. [Decisions](#decisions) lists the answers. Each section that they
change says so.

A spike of the encrypt, decrypt, and query paths is in draft PR #2043. That
PR was not for merging. It was closed without merging. The table in [Groundwork](#groundwork) says which
groundwork pull requests exist. Part of step 1.4 is built and merged into
`next`: see [1.4 One walk: declarations](#14-one-walk-declarations).

Code is cited as it stands on `next` at `b939de404`. The answers of 5 and 6
December 2026 cite `next` at `bf69526db`.

## Contents

- [Summary](#summary)
- [Terms](#terms)
- [Decisions](#decisions)
- [Why](#why)
- [The design](#the-design)
- [What was checked](#what-was-checked)
- [Checks to make first](#checks-to-make-first)
- [Crate layout](#crate-layout)
- [Groundwork](#groundwork)
- [Phase 1: the record path](#phase-1-the-record-path)
- [Phase 2: queries](#phase-2-queries)
- [What does not change](#what-does-not-change)
- [Checks that must move with the code](#checks-that-must-move-with-the-code)
- [What this changes elsewhere](#what-this-changes-elsewhere)
- [Not in this plan](#not-in-this-plan)
- [Open questions](#open-questions)

## Summary

Today Stack Encrypt seals a record one field at a time and builds the
record's tree by hand afterwards. A field that is stored as an EQL type is
formatted in Rust by a resolver, for every language. A query comes back in a
form of its own.

After this plan:

- A record is walked once. Each field's ciphertext and terms come from that
  walk, and the result is one `StackCipherText`.
- The tree has a node for a term.
- The tree crosses to Go and TypeScript in the transport codec. Each
  language reads the tree with one deserializer. The deserializer calls a
  visitor.
- A stored type, such as EQL's `TextEq`, is defined in the language that
  uses it. Its visitor builds the stored value from the tree. `eql-codegen`
  writes these types from the EQL catalog.
- Stack Encrypt has no resolver. Its record form and its query form do not
  name EQL. The Go SDK has one encryption guest, not two.
- A query is a tree of terms, read by the same deserializer.
- A target is declared once. That one declaration encrypts it, decrypts it,
  and gives its query terms.
- A value with an index is walked once. Today each operation walks it.
- A plan from a language binding is the serialized form of a declaration
  in Rust. Both read the fields of a record by name.
- A context is built from three kinds of context component: a path, a
  partition, and a bind. The types of a declaration fix their order.
- The two crates have a layout a reader can follow: the three calls at the
  top, and one place for each index.

Rust still does the sealing, the term derivation, and the context binding.
The format of a stored type is written once for each language.

## Terms

| Term | Meaning |
|---|---|
| Stack Encrypt, `stack-encrypt` | The Rust library that encrypts values and derives search terms |
| EQL | Encrypt Query Language: the SQL library that stores and queries encrypted values in PostgreSQL |
| Language binding | The interface between the Rust code and Go or TypeScript |
| Record | A set of named fields encrypted together, such as one database row |
| Plan | The description of a record that a language binding sends as data: its fields, and each field's indexes and context. It is the serialized form of a declaration |
| Target | The type a plaintext is encrypted into, such as `Ciphertext` or an EQL type |
| Walk | One pass over a value. It reports each scalar, map, and sequence, in order, to a sink |
| Sink | What a walk reports to. A sink stages what an operation needs from the value |
| Declaration | A value that says how a plaintext becomes a target: a sink for the walk, a finishing step, and the context. See [A declaration](#a-declaration) |
| Context component | A path, a partition, or a bind: the three kinds of value that a context is built from |
| Path | A context component that says what the value is, as plain text: `users`, then `email` |
| Partition | A context component that splits data into groups, such as a tenant ID. The word takes the place of "scope" |
| Bind | A context component that ties one ciphertext to one value, such as a unique ID. A term is never derived under it |
| Label | A context component that is also written to the stack ciphertext. In text from before 8 December 2026, "label" means a path as text |
| Term | The bytes an index derives from a value, such as an equality term. A record stores terms beside the ciphertext, and a query sends them |
| Leaf | One sealed scalar in the encrypted tree |
| JSON tree | The stored form of a JSON document that can be searched: one entry for each node, with selectors and tokens. It is EQL's `JsonSearch`. The code in `stack-encrypt` calls it the JSON index |
| Opaque JSON | A JSON document stored as one ciphertext of its JSON text, with no index. It is EQL's `Json` |
| `StackCipherText` | The encrypted tree: leaves, maps, sequences, and passthrough values. Step 1.3 adds a node for a term |
| AAD | Additional authenticated data: bytes that a leaf is sealed under and must be opened under. Here they come from the leaf's context and its place in the tree |
| Resolver | The code in `eql-bindings` that builds an EQL type's stored form in Rust today, for every language |
| Deserializer and visitor | In Go or TypeScript, the deserializer reads the tree and calls the visitor for each node. The visitor builds the value |
| Spike | Code written to test the design, in draft PR #2043. It was not for merging. It was closed without merging |
| G1 to G9 | The nine groundwork pull requests. See [Groundwork](#groundwork) |

## Decisions

Decisions by Dan Draper:

- Encryption works as serde does. Any plaintext structure gives one
  `StackCipherText`. A record is a `Map`, and a batch of records is a
  `Sequence` of `Map`.
- One walk of a record reproduces what is stored today. No stored format
  changes. The one exception is the prefix on an EQL value's `c`, below.
- A record's plan implements `EncryptTarget`. The plan builds an interim
  step with the combinators, and the cipher seals that step. Replaced on
  8 December 2026: a plan is the serialized form of a declaration.
- The tree crosses to a language binding in the transport codec.
- Each language defines its stored types, and builds them from the tree with
  a deserializer and a visitor. The resolvers are removed.
- A term is a node of its own in the tree. The node contains bytes only. The
  map key above the node says what kind of term it is.
- A query comes back as a `StackCipherText` too. That is the second phase.
- The public API may change.
- Decrypt needs only what opens. A stored value that has no term still
  decrypts. Decided on 5 December 2026.
- A match filter is built the same way in every EQL type. Text that gives
  no token is stored with the empty filter, in `TextMatch` as in
  `TextSearch`. Decided on 5 December 2026.
- `vitaminc-prf` and `vitaminc-ore` move into this repository. Decided on 5
  December 2026.
- A conversion is declared for one direction at a time: `convert_into` for
  what encrypt returns, and `convert_from` for what decrypt takes. Decrypt
  has an input type of its own. One declaration still gives the fields and
  their contexts for both directions. Decided on 5 December 2026. Replaced
  on 15 December 2026: neither adapter is built. A typed value in Rust is
  built from the tree by a visitor, as in every other language.
- The JSON scheme can move from `stack-encrypt` to EQL at the end of phase
  2, if the standard declarations can declare a JSON document. Decided on 5
  December 2026.
- `zip` leaves a side that opens nothing out of what decrypt takes. A
  declaration says in its type whether it opens, so a term that opens can
  be added later. Decided on 5 December 2026. Replaced on 8 December 2026:
  a term joins a ciphertext with its own adapter,
  `ciphertext().index(equality())`, and not with `zip`. Decided on 18
  December 2026: the name is `equality()`.
- A plan says which of two forms a null takes: a value that is missing
  from the stored record, or a null that is sealed. The two are different
  stored forms. The choice has nothing to do with a database, so the first
  form is named `"omitted"`, not `"sql"`. The second keeps the name
  `"sealed"`. Decided on 5 December 2026.
- On encrypt, a record with no entry for a field is a null for an
  `"omitted"` field, as it is today. For any other field it is an error.
  Decided on 5 December 2026.
- The Go SDK's struct tag becomes `null=omitted`. `null=sql` stays for a
  time as a deprecated spelling. Decided on 5 December 2026.
- A record of a Rust struct is built from closures, with no field names.
  The closure reads the field and gives its type. A plan's record still
  reads fields by name. Decided on 6 December 2026. Replaced on 8 December
  2026: every record joins its fields by name from one walk, and no
  adapter takes a function.
- The Go SDK needs no code generator. It reads the fields of a struct while
  the program runs, as `encoding/json` does. The call is
  `cipher.Encrypt(ctx, users, &rows)`. A stored struct can also have a
  method that says how it is sealed, and the compiler then checks each
  field. Decided on 5 December 2026.
- An SDK mirrors the Rust API as closely as is idiomatic in its language.
  The Go principle "Generate code with a Go tool" is dropped. The rule that
  no call takes a context is dropped too. In Go the encryption context is
  given with `Scope` and `Bind`. Decided on 5 December 2026. Since 8
  December 2026, the word for a scope is "partition". The Go names for a
  partition and a bind are not decided.
- The next EQL release waits until this plan is done. What the plan no
  longer needs is deleted, with no deprecation. Decided on 5 December 2026.
- An EQL value's `c` is written with the prefix `rc:1:`, in place of
  `stack-encrypt:1:`. A reader accepts both, so every stored value still
  opens. Decided on 5 December 2026.
- On decrypt, the stored `i` of an EQL value has to match the plan's label,
  as in the Go SDK today. The label is independent of the name of the
  database column, so a renamed column does not stop old rows from opening.
  Decided on 5 December 2026. Here "label" means the path of the
  declaration, as text.
- On decrypt, a term that the declaration has no index for is ignored. A
  field that the declaration does not name is ignored too, unless the
  declaration asks for it to be refused. Decided on 5 December 2026.
- The form that crosses to a language binding is not frozen. Only the
  stored format is. Decided on 5 December 2026.
- Decrypt opens the fields that a stored record has. The output type
  decides what a missing field means. The record path does not refuse a
  record for a field that is not there. Stack Encrypt does not model the
  database: EQL and an ORM adapter do. Decided on 5 December 2026.

Decisions from the design review of 8 December 2026, and from the answers
up to 15 December 2026. Each is of 8 December 2026 unless it says another
date. [A declaration](#a-declaration) has the detail:

- A context has three kinds of context component: a path, a partition,
  and a bind. A label is not a fourth kind. A label is a component that is
  also written to the stack ciphertext.
- A path is plain text. The declaration always gives it. The caller never
  does.
  - Since 17 December 2026, "plain text" means text, and not bytes, a
    number, or a pair. The check of a segment does not apply the rule of
    the key descriptor. A segment is any text that is not empty.
  - Narrowed on 20 December 2026: a segment also has no control
    character, and no whitespace at its start or end. See the decision of
    20 December 2026 below.
  - The key descriptor keeps its rule for how it prints a segment. So a
    segment that the rule does not allow is escaped in the descriptor. See
    the decision of 17 December 2026 below.
- A partition is a `TenantId`. A bind is a `UniqueId`. In a context, each
  is the pair of its name and its value. More kinds will be added. An
  application cannot add its own yet. Decided on 11 December 2026.
- The components go in one order: paths, then partitions, then binds. A
  type state gives that order as compile errors.
- A partition or a bind needs a path before it. Decided on 11 December
  2026.
- A bind is never in the context of a term or of a query.
- The argument of an adapter says who gives a value: a static value,
  `field(..)`, `given::<T>()`, or `identity("sub")`.
- The caller gives a `given` value on the call, with `.with_partition(..)`
  or `.with_bind(..)`. Decided on 9 December 2026.
- The function `label(..)` marks a label. There is no method form. Decided
  on 13 December 2026.
- A path is a label as a whole, or not at all. Decided on 11 December
  2026.
- A term joins a ciphertext with `ciphertext().index(equality())`, and not
  with `zip`. Decided on 18 December 2026: the name is `equality()`. Built
  in the pull request of #2136: the public `zip` is removed.
- Decided on 18 December 2026: the query of a declaration uses the paths
  and the partitions of the declaration, and no `Label`. `Supports` loses
  `check_label` and the `Label` of `QueryToken` too, and nothing replaces
  them. An EQL type is built from the stack ciphertext by a visitor. The
  table and the column are in that tree, as the label of the path. So no
  index needs the context of a query. The two go when the EQL query
  types are built by a visitor, with the older field query.
- A record is `record().path(..).field(name, declaration)`. Its fields are
  joined by name from one walk. No adapter takes a function.
- A plan is the serialized form of a declaration. The layout of its frame
  is free.
- For a record in a record, the outer record is first in the context.
- The developer adds `#[derive(Encrypt)]` to the plaintext struct of a
  record. The derive attribute is `path`.
- The word for a path, a partition, or a bind is "context component".
  Decided on 13 December 2026.
- The calls on a record go in one order: paths, then partitions, then
  binds, then fields. A partition or a bind on a record is the partition or
  the bind of every field.
- A ciphertext field of a record has a path of its own. A passthrough
  field needs none.
- A declaration says the shape of the value that it takes. `ciphertext()`
  takes a scalar only. Decided on 13 December 2026, and confirmed on 14
  December 2026.
- `Sink` of `recipher-aead` is split, one trait for each shape. Agreed in
  direction on 14 December 2026. Decided on 15 December 2026, with these
  rules:
  - The traits stay in `recipher-aead`. A trait that exists is changed
    before a new trait is added.
  - `MapSink` and `SeqSink` keep their names, and what they mean.
  - `TakesScalar` exists as a marker, and gets the methods for a scalar.
    `TakesNull`, `TakesMap`, `TakesSeq`, and `TakesPassthrough` are new.
    `AnySink` is every capability.
  - One public type, `Checked<S, Shape>`, checks a shape when the code
    runs.
  - `plaintext::Error` gets `wrong_shape`, for a typed refusal.
  - A null is a capability of its own, `TakesNull`. The sink of an
    `Option<T>` target takes a null. If a null were a scalar, that sink
    would be a `TakesScalar`, and `ciphertext()` would decrypt into an
    `Option<User>` until the code ran.
  - `FIXED` becomes `NULL_TYPE`, because it says which type a null stands
    for.
- A value has a trait for its shape. Decided on 16 December 2026. This
  replaces the decision of 15 December 2026 that `Encrypt` has the sink as
  a parameter:
  - `Encrypt` and `EncryptRef` keep their one method, for a sink of any
    shape. `DEPTH` and `NULL_TYPE` stay on them.
  - `Scalar` exists as a marker with no method. It gets a method that
    takes a `TakesScalar`. An `Option<T>` is not a `Scalar`, as today.
  - `ScalarOrNull`, `EncryptMap`, and `EncryptSeq` are new. Their names
    are placeholders. Replaced on 17 December 2026: the names stay, and so
    does `ScalarOrNullOnly`. They are not placeholders. `ScalarOrNull` is
    sealed.
  - The compiler checks the body of each of those methods against a sink
    of one shape. A marker for the shape on today's `Encrypt` is not
    taken: it is a promise, and the compiler does not check it.
  - `Encrypt<S>`, with the sink as a parameter, is not taken. It was built
    for ten crates and stopped at `stack-encrypt`. See
    [A declaration](#a-declaration) for what it cost.
  - So `TakesEntry<V>`, `TakesElement<V>`, and `Dimensions` are not added.
    `Tee` has one walk, as today. `#[derive(Encrypt)]` takes a recursive
    type, as today.
- One word names one thing. Decided on 16 December 2026. A subtree that is
  stored in the clear is a "passthrough" in every name: `TakesPassthrough`,
  not `TakesClear`. A value that is one scalar is a "scalar" in every name,
  not a "leaf".
- The bound at the top of a call is `Encrypts<V>` to encrypt, and
  `Decrypts<T>` to decrypt. Those two names are decided.
- A declaration is `'static`. Decided on 14 December 2026.
- A value from the caller cannot be empty, by its type. Decided on 17
  December 2026. A `given` partition or bind takes the bound that a value
  in the declaration has, `IntoNonEmpty`: an integer, or a `NonEmpty`
  value. So an empty value is a compile error, on encrypt, on decrypt and
  in `expect`. Two refusals of a value from the caller still come after
  the walk. They are open. See
  [The order of the checks](#the-order-of-the-checks).
  - Replaced on 17 December 2026: the compiler refuses a label whose value
    has no stored form, so `label_kind` goes. A context that is too long
    for a key descriptor is still refused after the walk, until #1566.
    The check of a label is built in PR #2131, item 5 of the stack in
    [1.4 One walk: declarations](#14-one-walk-declarations). It was
    merged on 20 December 2026.
- The depth of a type, and the type that its null stands for, stay on
  `Encrypt`. Decided on 16 December 2026. This replaces the decision of 14
  December 2026 that they are in a trait with no sink.
  - Changed for the null on 20 December 2026: a borrow has the null of
    the type that it borrows. `SEALED_NULL` moves to `EncryptNull`, a
    supertrait of `Encrypt` and of `EncryptRef`, and the impl for `&T`
    takes the answer of `T`. Before, the impl for `&T` had an answer of
    its own. So a hand-written type could give a borrowed `None` a
    shorter null than an owned one. `DEPTH` stays on `Encrypt`.
- One rule says how a null of a type is sealed. Decided on 19 December
  2026, and changed on 20 December 2026. Every null is sealed:
  - `NULL_TYPE` becomes `SEALED_NULL`, a `SealedNull`. A typed null, of
    a fixed width, is sealed as long as a value. The null of any other
    type is sealed as the null leaf, one byte. That is as long as a
    sealed `bool`, an empty text, and empty bytes.
    `ValueKind::sealed_null` gives the answer for each kind.
  - Each null requests a key, as a value does. So ZeroKMS cannot count
    the nulls of a column.
  - On 19 December 2026 the rule stored nothing for a null of text,
    bytes, a container, or a JSON document. That was reversed on 20
    December 2026. A null that is not stored requests no key, so the
    audit log of ZeroKMS would show which rows have a value.
  - The amendment to ADR 0001 of `recipher-aead` records why, and what
    it costs.
- A passthrough subtree is a fourth shape, with a sink trait of its own,
  `TakesPassthrough`. The method of that trait takes no value. The method
  returns the sink that the subtree is walked into. Decided on 15 December
  2026.
- A typed value in Rust is built from the tree by a visitor, as in every
  other language. `convert_into` and `convert_from` are not built. Decided
  on 15 December 2026.
- `field(..)` as the giver of a context component is parked. It is a new
  feature, and the rest of the design comes first. Decided on 15 December
  2026.
- The name of a field becomes a type, as a step after the sink traits.
  Agreed on 14 December 2026.

Decisions of 17 December 2026. Dan Draper answered every open design
question of step 1.4. [A declaration](#a-declaration) and
[1.4 One walk: declarations](#14-one-walk-declarations) have the detail:

- **A plan field whose value is a list or a map is not handled.** The
  older plan stores the whole value as one tree under one `c`, as in
  `{tags: {c: [leaf, leaf]}}`. Since PR #2116, `ciphertext()` seals one
  scalar, so no declaration writes that form. The only rows stored
  anywhere are EQL rows. No EQL type stores a list or a map under one `c`:
  an EQL `c` is one sealed leaf.
  - No operation seals a tree. A `ciphertext_tree()` was proposed, and not
    taken.
  - A list in a field is `sequence().each(..)`. A map or a struct in a
    field is a record in a record, when that is built. Until then, a plan
    with such a field is refused when the plan is read.
  - A plan field with no type takes a scalar or a null only.
  - This is a second planned exception to the rule that no stored byte
    changes in step 1.4. The first is a record whose plan has a scope or a
    binding. The cases `tags` and `prefs` of
    `packages/stack-encrypt/tests/fixtures/stored_rows_v1.json` change when
    the plan becomes a declaration.
- **A newtype that derives `Encrypt` has the shape of its inner type.**
  - The derive writes one impl for each shape: `Scalar`, `EncryptSeq`, and
    `EncryptMap`. Each impl has a bound on the inner type, written as
    `for<'a> String: Scalar`. An impl applies only when the inner type has
    that shape.
  - So `struct Email(String)` goes to `ciphertext()`, and
    `struct Tags(Vec<String>)` goes to `sequence()`. The developer writes
    the derive and nothing else: no attribute.
  - This answers issue #2012. PR #2014 is closed. A developer who wrote
    `impl Scalar for Email` by hand for a derived newtype deletes that
    impl.
  - Replaced on 18 December 2026: a derived newtype states the type that
    it wraps once, in `Transparent`, and the shapes follow from blanket
    impls. The derive writes `impl Transparent for Email { type Inner =
    String; .. }`. The derive writes no impl of a shape trait. In
    `recipher-aead`, a shape impl for `&T`, `Box<T>`, or `Pin<T>` goes
    through `Transparent` too.
- **The names `ScalarOrNull`, `EncryptMap`, `EncryptSeq`, and
  `ScalarOrNullOnly` stay.** They are no longer placeholders.
  `ScalarOrNull` is sealed: no crate outside `recipher-aead` implements it.
- **The variants `Ciphertext` and `Passthrough` of `DynamicDeclaration`
  keep their names.** A rename of them alone changes no compiler message.
- **The compiler refuses a label whose value has no stored form.**
  - A labelled `TenantId` or `UniqueId` takes an integer, or text or bytes
    that are not empty. A type of the caller's own cannot be the value of
    a label. A partition or a bind that is not a label still takes one.
  - The name of the trait for this is not chosen. The pull request calls
    it `LabelValue`, and Dan confirms the name there.
  - The compiler goes by the type, not by the context of the value. So a
    type of the caller's own does not compile, even when its context is
    text, bytes, or an integer. Before, such a label was written, and the
    value opened. So did a pair, an `Option`, and a `ContextPiece` in a
    `NonEmpty`. The changelog says what to do.
  - So no public call is refused with `label_kind` after the walk. The
    other refusal after the walk is a context that is too long for a key
    descriptor. That refusal goes with issue #1566.
  - Built in PR #2131, merged on 20 December 2026.
- **A record refuses a stored record whose copies of one label differ.**
  - When a partition or a bind that is a label is on the record, each
    ciphertext field stores a copy of the label. A passthrough field has
    no context, so it stores no copy. To decrypt, the record compares the
    copies before any key is requested. Two values are refused with
    `Error::ContextMismatch`. A labelled partition or bind that one field
    declares is not compared, because only that field stores it.
  - A record with one ciphertext field has one copy, so it has nothing to
    compare. A field moved into it opens, unless the caller calls
    `expect(..)` or the label has its value in the declaration. A field
    that the stored record lacks has no copy. Since 18 December 2026, a
    record opens the fields that are there.
  - A changed label alone already fails with `Error::Aead`, because the
    AAD differs. The check finds a whole field moved from the record of
    another tenant, when the caller gives no value and calls no
    `expect(..)`. The record must have another copy of the label for
    that: in another ciphertext field, or in another element of a
    sequence field.
  - Built in PR #2131, merged on 20 December 2026.
- **`path`, `partition`, `bind`, and `zip` stay methods of `Declaration`.
  `field` and `passthrough(name)` stay methods of `RecordDeclaration`.**
  `RecordDeclaration` is an intentional design: only a record has those
  two methods. Nothing changes. Replaced on 18 December 2026: `zip` is
  removed. `index` and `query` are methods of `Declaration` (#2136).
- **No code moves between modules.** The serde code stays in `context/`.
  `frame_of` and `value_in` stay in `context/label/frame.rs`. The module
  `encrypt/outputs.rs` is a workaround, because `StackCipherText` is a poor
  fit for the outputs of a declaration. This step does not address that.
- **A declaration as data takes an integer of every width that Rust
  takes:** 8, 16, 32, 64, and 128 bits.
  - The reader took 32 and 64 bits only, so `UniqueId(9u128)` had no form
    as data. The function `has_a_form` in `dynamic/declaration/value.rs`
    goes with the change.
  - The JSON form stays. JSON has no width for an integer, so a JSON
    number is read as 64 bits. The `Serialize` impl still refuses to write
    to JSON a value that JSON would read back as another value.
  - Built in PR #2135, merged on 21 December 2026.
    `DynamicValue` reads an integer of every width from a frame. The
    context of a dynamic call and the older plan keep their reader. That
    reader takes 32 and 64 bits only. So no conformance file changes.
    `NotDynamic::Value` is removed. A value whose context has a part with
    no form as data is refused when the data is written. The unit context
    `()` in a tuple is such a part.
- **A path segment does not keep the rule of the key descriptor.**
  - The decision of 8 December 2026 stands: a path is plain text, and the
    declaration gives it. "Plain text" means text, and not bytes, a
    number, or a pair.
  - The code read "plain" as the narrower rule of the key descriptor,
    `Label::check_segment`. The rule refuses a segment that is empty, or
    that begins with `b64:`, a digit, or `-`. The rule also refuses a
    segment with a `/`, a `(`, a `)`, a control character, or an invisible
    character. The docs of `segment!` listed the same rule. That rule was
    never part of the decision for a path. The check of a path segment
    no longer applies it.
  - A path segment is any text that is not empty. So the table `users`
    with the column `2fa_secret` has a path. That pair is an EQL
    identifier today.
  - The key descriptor keeps the rule for how it prints text.
    `Descriptor::is_plain` still calls `Label::check_segment`. Text that
    passes the rule is printed as it is. Other text is escaped with
    `b64:`. So the segment `2fa_secret` is printed as
    `b64:MmZhX3NlY3JldA==`, as the text piece `2fa_secret` is today. The
    segment `a/b` does not print as the two segments `a` and `b`.
  - So no descriptor changes for a context that is accepted today. The
    view of the contexts (`context/display.rs`) keeps the rule too, and
    quotes text that does not pass it.
  - The type `Label` keeps its rule. So does the shared fixture
    `packages/stack-encrypt/tests/fixtures/label_segments.json`, with its
    readers in the Rust tests, the derive, and Go.
  - An EQL identifier is a table and a column. The identifier then maps to
    a path of two segments that is a label.
  - Built in PR #2133, merged on 21 December 2026.
    `segment!` and the data form refuse a segment that breaks the rule of
    20 December 2026 below. The attributes of the older derive keep the
    rule of the key descriptor.
- **A path segment has no control character, and no whitespace at its
  start or end.** Decided on 20 December 2026. It narrows the decision of
  17 December 2026 above.
  - A segment names data, such as a table or a column. It often ends up
    as a PostgreSQL table or column name, or a DynamoDB attribute name.
    PostgreSQL refuses a NUL byte in any name. And `"email "` looks like
    `"email"`, but the two are different contexts. A value encrypted
    under one does not decrypt under the other, and nothing says why.
  - So a segment is text that is not empty. It has no control character
    (`char::is_control`), such as a NUL byte, a tab, or a newline. It does
    not begin or end with whitespace (`char::is_whitespace`). A space
    inside a segment is allowed: `first name` is a segment.
  - `segment!` refuses such text when the program compiles. The data form
    refuses it when the data is read. The rule is
    `PathSegment::check` in `context/path.rs`. The derive crate has a copy
    for `segment!`. Both read the fixture
    `packages/stack-encrypt/tests/fixtures/path_segments.json` in their
    tests.
  - PostgreSQL cuts a name longer than 63 bytes to 63 bytes, with no
    error. That limit is PostgreSQL's, so it is in EQL, not in Stack
    Encrypt: `Identifier::for_column` refuses a table or a column name
    longer than 63 bytes.
- `Scalar` is not sealed. `Shape` gets no `#[non_exhaustive]`. `Checked`
  gets no `Debug`. The impls of the scalar types get no macro.
- **`sequence()` takes no null.** A list that can be null is a field with
  no stored value. That is the `"omitted"` form of a null, as a plan has
  it for a record. That form is built with the null rule of the plan as
  data, for any declaration in a field. Until then, a `None` in a sequence
  field is refused.
- **An operation is what starts a declaration:** `ciphertext()`,
  `passthrough()`, `sequence()`, and `record()`. An adapter takes a
  declaration and returns another one. "It writes one output" describes
  `ciphertext()` and `passthrough()`. It no longer defines the word
  "operation".
- **A build with the `http` feature off.** The doc examples keep
  `StackCipher::with_detected_credentials()`. The docs of that function
  say that it needs the `http` feature, on by default. With the feature
  off, the cipher takes a key source with
  `StackCipher::builder().kms(source)`.

Not decided, and waiting for later work:

- whether `IntoNonEmpty` is open or sealed, if it moves to vitaminc;
- the Go names for a partition and a bind;
- the name of the trait that refuses a label whose value has no stored
  form;
- the rule for an operator in `index(..)`;
- how data that was encrypted under an older scope or binding moves.

Decisions from the spike, made between 2 December 2026 and 5 December 2026:

- A target says how it is encrypted with a declaration: a sink for one walk
  of the value, and a finishing step. The combinators become adapters over
  that one trait, as the standard library's iterator adapters are. A
  declaration is the interim step that the third decision names.
- One declaration of a field seals the field, opens it, and gives its query
  terms.
- A record's plan builds a declaration at run time. The derive writes one
  at compile time. Both use the same adapters.
- `plaintext.encrypt_into::<T>()` is to `EncryptTarget<S>` what `collect` is
  to `FromIterator`. The impl of `EncryptTarget<S>` says which plaintext
  types a target takes.
- The JSON tree is one operation in a declaration.
- Today's combinators are removed when every target has moved:
  `Encryption`, `Decryption`, and `KeysetCipher::run`.
- The encrypt sink has no context. One function derives each leaf's
  additional authenticated data (AAD) from the leaf's place in the tree.
- A value staged for encryption is a `Node<Plaintext>`. Only
  `target::Pending` is called `Pending`.
- `Cipher` is the only cipher trait. A tree is sealed with a closure, as it
  is opened. `AsyncCipher` is deleted.
- The AES-256-GCM cipher moves into `vitaminc-aead`, and
  `vitaminc-normalize` moves into this repository. Nothing here then depends
  on `vitaminc-encrypt` 0.10.
- The AES-256-GCM cipher then moves into `stack-encrypt`, as crate-private
  functions, not a trait. The stored layout of a leaf moves with it.
  `vitaminc-aead` then has no encryption primitive and no key. It has the
  tree format, the walk, and the `Cipher` trait. The move into
  `stack-encrypt` was decided on 5 December 2026, after #2044 had moved the
  cipher into `vitaminc-aead`.
- `cargo deny` and `cargo vet` cover `stack-encrypt` before the cipher moves
  there, so that its AES dependencies stay checked.
- The two crates get the layout in [Crate layout](#crate-layout).
- `encrypt_tree` and `decrypt_tree` are removed. `run_decryption` is
  private.
- The readability refactor of the dynamic record path (#2042) merges first.

**The prefix on `c`.** An EQL value's `c` is a prefix followed by base64 of
the sealed leaf. Today the prefix is `stack-encrypt:1:`
(`packages/eql/crates/eql-bindings/src/encryption.rs:135`). No decision
record chose it, and production data has it.

The prefix becomes `rc:1:` for every value that is written. A reader
accepts both prefixes, so every stored value still opens. The two prefixes
differ from their first character, so a reader cannot mistake one for the
other.

The change is one-way for software that is already released. A reader from
before the change does not open a value with the new prefix. So the change
takes two releases:

1. The first release accepts both prefixes, and still writes the old one.
2. The second release writes `rc:1:`.

A program upgrades every reader to the first release before any writer
moves to the second. No stored value is encrypted again.

## Why

### A record is sealed field by field

A whole value is already one walk: `StackCipherText` implements
`EncryptTarget` for any source
(`packages/stack-encrypt/src/target/operations.rs:1717`). A record is not
one walk. The dynamic record path builds one operation for each field, and
`shape_record` builds the `Map` by hand. Three costs follow:

- **The source is copied.** `into_raw_fields` writes each field's value into
  a frame of its own, so that each field can be walked alone.
- **Types are erased and recovered.** `lift` boxes each field's output, and
  `shape_record` uses `FieldShape` to take the output back out.
- **Terms lose their type.** `shape_record` stores each term as a
  passthrough node of bytes (`bytes_node`,
  `packages/stack-encrypt/src/dynamic/record.rs:713`).

The pieces for one walk exist in `vitaminc-aead`: `Sink`, `Tee`
(`packages/vitaminc-aead/src/plaintext/tee.rs`), `EncryptSink::root`
(`packages/vitaminc-aead/src/encrypt_sink.rs:273`), and `Either`
(`packages/vitaminc-aead/src/typed.rs:856`). The first decision record of
`vitaminc-aead` says "Encrypt-plus-terms is `Tee(EncryptSink, Terms)` with
no special wrapper". Stack Encrypt runs each piece alone, once for each
field.

### A field is described three times, and its value is walked for each operation

A field with an index has three descriptions today:

- its encryption, an `Encryption` built from the combinators
  (`packages/stack-encrypt/src/target/operations.rs:92`);
- its decryption, a `Decryption` (`operations.rs:108`);
- its query, the index's `query_operation`
  (`packages/stack-encrypt/src/target/index.rs:292`).

Only tests check that the three agree.

Each operation also walks the value for itself. `indexed` joins a ciphertext
operation with one operation for each index (`index.rs:1019`), and each of
them reads the plaintext. The spike counted the walks of one value with an
equality index. There were two.

### A stored type is built in Rust for every language

A plan field can name a type such as `TextEq`. A resolver then runs the
type's Rust code and returns finished JSON bytes
(`packages/stack-encrypt/src/dynamic/target.rs:560`,
`packages/eql/crates/eql-bindings/src/encryption/targets.rs:887`). Three
things follow from the resolver:

- every entry point has a second form that takes a resolver;
- the Go SDK builds, embeds, and releases a second guest with the EQL types;
- Stack Encrypt's record form and query form name EQL.

A language cannot define a stored type of its own. A language can only name
a type that Rust has.

### A query has its own output form

`dynamic::query_term` returns a `QueryTerm`
(`packages/stack-encrypt/src/dynamic/query.rs:281`). A `QueryTerm`'s operand
has one of four fixed shapes (`:290`). The answer crosses through serde.
Each language SDK has a second reader for the answer, such as Go's
`parseQueryTerm` (`languages/golang/encrypt/query.go:197`). A query with
more structure than those four shapes has no form to use.

## The design

| Part | Where it runs | What it does |
|---|---|---|
| The walk | Rust, `stack-encrypt` | Visits the record once. The record's declaration gives each field the sinks its plan asks for |
| Sealing | Rust | One key request for the whole call, then one sealed tree |
| The tree | `vitaminc-aead` | `Single`, `Sequence`, `Map`, the two empty markers, `Passthrough`, and a new term node |
| The crossing | `recipher-frame`, with its Go and TypeScript halves | The transport codec. The codec has no stability guarantee, so it can change |
| The deserializer | Go and TypeScript | Reads the transport bytes and calls a visitor for each node |
| The stored type | Go and TypeScript | A visitor that builds the stored value, and a function that returns the sealed leaf to decrypt |

A stored type is three things in the host language:

1. The outputs the type asks for. They become the field's entry in the
   plan. For `TextEq` the outputs are `c` and `eq`.
2. A visitor that reads the field's map and builds the value.
3. A function that returns the sealed leaf from a stored value, for decrypt.
   For a type that stores its context, such as an EQL type's `i`, the
   function first checks that context against the plan's path.

The field's context is the plan's, as it is today. The resolver uses the
plan's scopes and bindings under the field's path
(`packages/eql/crates/eql-bindings/src/encryption/targets.rs:448`). So a
plain field `email` under `users` has the same context as the EQL type
`TextEq` for `users.email`. So the two have the same equality term.

An EQL value stores its context in `i`, and that `i` is built from the
plan's path. On decrypt, the stored `i` has to match the plan's path. A
value whose `i` differs is refused with `ContextMismatch`, as the Go SDK
refuses it today (`packages/stack-encrypt/src/target/context.rs:999`). The
host type makes that check.

The path and the name of a database column are independent. The path
comes from the declaration, such as a Go struct tag. So a column can be
renamed in the database, and old rows still open: neither the path nor
`i` changes.

In the design of 8 December 2026, an EQL identifier is a label of a path:
the path is also written to the stack ciphertext. How the `i` of an EQL
value becomes that label is not decided.

Replaced on 17 December 2026: it is decided in principle. A table and a
column map to a path of two segments, and that path is a label. A segment
is any text that is not empty, so every EQL identifier has a path. Since
20 December 2026, a segment has no control character and no whitespace at
its start or end. An identifier whose table or column breaks that rule
has no path. The key descriptor escapes a segment that its own rule does not allow, such
as `2fa_secret`, as it does today. The code for it comes with the
targets.

Decided on 24 December 2026: an EQL value takes its path from its
declaration, as every other value does. The path must also be a label.
A visitor builds the EQL identifier from that label. The caller does not
give the path.

A changed name in the declaration is a different act. It changes the path,
so old rows stop opening. The Go SDK's guide says not to do it
(`languages/golang/cmd/stashgen/README.md:95`).

A match term is the same only when the plan field asks for the options that
the type fixes. That is why step 1.1 comes first. The experiments checked
equality and match only. The order types, `TextSearch`, and the JSON types
are in the checks to make first.

### A declaration

The design review of 8 December 2026 changed this section. Later answers,
up to 17 December 2026, changed it again. It states the design as it
stands. Each table says what is built.

A declaration is a value that says how a plaintext becomes a target. To
encrypt, it has two steps:

1. **A sink.** The plaintext is walked into it once. The sink returns what
   the target needs: the plaintext tree to seal, and the normalized scalar
   of each term. Nothing is sealed or keyed. The sink has no context.
2. **A finishing step.** It is handed what the sink returned, the cipher,
   and the context that the adapters built. It requests the keys, seals
   the leaves, keys the terms, and builds the target.

The staged value exists only when the walk made it, so the finishing step
has no "not walked" case. A record and a sequence have a place for each
field or element. A source drops what the sink of a child returns, so the
sink of a child writes into its place. A record or a sequence refuses the
walk when a place is still empty at the end.

In the code, the two steps are the trait `EncryptFold`. The step of
decryption is the trait `DecryptFold`.

A declaration is built as an iterator is built. An operation starts one.
Each adapter returns a small struct that is a declaration too.

The operations are `ciphertext()`, `passthrough()`, `sequence()`, and
`record()`. An adapter takes a declaration and returns another one.
Decided on 17 December 2026. "It writes one output" describes
`ciphertext()` and `passthrough()` only. It no longer defines the word
"operation".

A declaration has only data in it. No adapter takes a function. So a plan
from a language adapter is the serialized form of a declaration. The two
are the same thing.

| Kind | Name | What it declares | Built |
|---|---|---|---|
| Operation | `ciphertext()` | Seal the value | Yes |
| Operation | `passthrough()` | Keep the value in the clear | Yes |
| Operation | `json_tree()` | Seal a document as a JSON tree | Yes. Encryption and decryption in PR #2163, and its queries in PR #2166. Both were merged on 24 December 2026 |
| Operation | `sequence().each(a)` | Many values in one call, each one as `a` says | Yes |
| Adapter | `a.index(equality())`, and one for each other index | Derive the index's term, from the same walk as the ciphertext | Yes. The equality index in PR #2137, merged on 21 December 2026. The order indexes, `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`, in PR #2158, merged on 23 December 2026. The match index, `matching()`, in PR #2161, merged on 24 December 2026. The JSON tree is the operation `json_tree()`, and takes no index (#2162) |
| Adapter | `a.path(segment)` | The next path of the context | Yes |
| Adapter | `a.partition(value)` | The partition of the context | Yes |
| Adapter | `a.bind(value)` | The bind of the context of the ciphertext | Yes |
| Operation | `record().path(..).field("email", a).passthrough("id")` | A record. Each field has a name and a declaration | Yes |
| Adapter | `a.under(segment)` | A path before the context of `a`, for a record that is a field of a record | No |

Decided on 18 December 2026: the name of the equality index is
`equality()`. The code has that word for it already: the index type
`Equality`, and Go's tag word `equality`. `op::Eq` stays the name of the
operator.

The code had `a.zip(b)`: both declarations, from one walk, under one
context. A term joins a ciphertext with `index(..)`, and not with `zip`.
A record joins its fields with `field(..)`. So the public `zip` goes when
`index(..)` is built. Built in the pull request of #2136: `zip`, `Zip`,
and `ZipDeclaration` are removed. `Indexed` folds its two sides as `zip`
did.

**The context of a declaration.** A context has three kinds of context
component:

| Component | What it is | The value | A ciphertext is under it | A term is derived under it |
|---|---|---|---|---|
| A path | What the value is. Paths nest | Plain text, written with `segment!(..)`: `users`, then `email` | Yes | Yes |
| A partition | A value that splits data into groups | A `TenantId<T>` | Yes | Yes |
| A bind | A value that ties one ciphertext to one value | A `UniqueId<T>` | Yes | No |

The rules:

- **One order.** The paths are first, then the partitions, then the binds.
  A call out of that order does not compile.
- **A path first.** A partition or a bind needs a path before it. So
  `ciphertext().bind(..)` does not compile.
- **A kind is a type with a name.** `TenantId<T>` is a partition, with the
  name `tenant_id`. `UniqueId<T>` is a bind, with the name `unique_id`. A
  type has one kind. A bare value such as `42u64` is not a partition and
  not a bind. An application cannot add a kind of its own yet.
- **A partition or a bind is a pair in the context:** its name and its
  value, such as `(tenant_id, 42)`. A path is text. So text is always a
  path, and a value from the caller is never read as a path.
- **A segment is any text that is not empty.** Decided on 17 December
  2026. The check of a segment does not apply the rule of the key
  descriptor, `Label::check_segment`. Built, in the pull request of item 6
  of the stack.
- **A segment has no control character, and no whitespace at its start
  or end.** Decided on 20 December 2026. It narrows the decision above. A
  space inside a segment is allowed. `segment!` and the data form apply
  the rule. EQL's `Identifier::for_column` also refuses a name longer than
  63 bytes, PostgreSQL's limit.
- **The key descriptor keeps its rule for how it prints a segment.**
  `Descriptor::is_plain` keeps calling `Label::check_segment`. A segment
  that passes the rule is printed as it is. Other text is escaped with
  `b64:`. So no descriptor changes for a context that is accepted today.
  The type `Label` and the fixture `label_segments.json` keep the rule.
- **Each kind is used once in a context.** The code has one kind of
  partition and one kind of bind today. So a declaration takes one
  partition and one bind for now. More kinds will be added. The order of
  two partitions in a context is not decided.
- **A bind is never in the context of a term.** A bind on a term alone is
  a compile error. A query takes no bind.
- **A value in the clear has no context.** A component on `passthrough()`
  alone is a compile error.

For `.path(users).path(email).partition(TenantId(t)).bind(UniqueId(u))`:

- the context of a term is `((users, email), (tenant_id, t))`;
- the context of the ciphertext is
  `(((users, email), (tenant_id, t)), (unique_id, u))`.

**Who gives a value.** The argument of the adapter says it:

| Argument | Who gives the value | Allowed in | Built |
|---|---|---|---|
| A value, such as `segment!("users")` or `TenantId(42u64)` | The declaration, statically | `path`, `partition`, `bind` | Yes |
| `field(..)` | The declaration, by naming a field of the input | `path`, `partition`, `bind` | No. Parked on 15 December 2026 |
| `given::<T>()` | The caller, on each call | `partition`, `bind` | Yes |
| `identity("sub")` | A claim of the token that the key request is made with | `bind` only, for now | No |

A path is never given by the caller.

With `given::<T>()`, the caller gives the value on the call, with
`.with_partition(..)` or `.with_bind(..)`. The types of the call must match
the `given` components of the declaration. A call that lacks a value does
not compile.

ZeroKMS reads the value of a claim from the token. The client does not
give it. So only ZeroKMS, or a fake key source that mocks it, can serve a
component from an identity.

`field(..)` as a giver is parked. Two things about it are not decided:

- how `field(..)` says its kind. A bind is a `UniqueId`, so `field("id")`
  needs a way to say that the field is a unique ID;
- which fields it can name. At decryption, the value has to be read before
  any key is requested.

**A label.** A label is not a fourth kind. It is a path, a partition, or a
bind that is also written to the stack ciphertext.

The function `label(..)` marks one: `.bind(label(UniqueId(9u128)))`. There
is no method form. A sealed trait lists what `label(..)` takes.

Decided on 17 December 2026: the compiler refuses a label whose value has
no stored form. A labelled `TenantId` or `UniqueId` takes an integer, or
text or bytes that are not empty. A type of the caller's own cannot be the
value of a label. A partition or a bind that is not a label still takes
one.

The trait for this is `context::LabelValue`. Dan confirms the name in the
pull request of item 5 of the stack. The check is built in that pull
request, PR #2131, merged on 20 December 2026. A labelled `TenantId` or `UniqueId` takes an
integer, text in a `NonEmpty`, bytes in a `NonEmpty`, an integer in a
`NonEmpty`, or a `DynamicValue`. So no public call is refused with
`label_kind` after the walk. `frame_of` keeps the refusal, for an outer
context that the crate builds itself.

The compiler goes by the type, not by the context of the value. So a type
of the caller's own does not compile, even when its context is text,
bytes, or an integer. Before, such a label was written, and the value
opened. So did a pair, an `Option`, and a `ContextPiece` in a `NonEmpty`.
Only a label whose context had no form was refused, with `label_kind`.

| | A component that is a label | A component that is not a label |
|---|---|---|
| At encryption | Written to the stack ciphertext, as a node of its own beside the outputs | Written nowhere |
| At decryption | The stack ciphertext alone can give it | The declaration or the caller must give it |
| In a query's output | Never written | Never written |

- The key of the node is `path`, `tenant_id`, or `unique_id`.
- A path is a label as a whole, or not at all. A path with only some
  segments labelled is a compile error. The node has the whole path, as a
  list of its segments.
- At decryption, a declared label that the stack ciphertext lacks is
  refused. A value that differs from the label is refused before any key is
  requested.
- The caller can say the value that it expects of a labelled partition or
  bind, with `.expect(..)` on the call. `expect` is optional. A path has
  none: the declaration gives the path.
- The visitor that builds a typed value decides if that value keeps the
  label.
- A label is not a secret.
- A record with a partition or a bind that is a label refuses a stored
  record whose copies of the label differ. Each ciphertext field stores a
  copy of a label of the record. A passthrough field stores none. To
  decrypt, the record compares the copies before any key is requested,
  and refuses two values with `Error::ContextMismatch`. A label of a
  field's own is not compared. A record with one ciphertext field has
  nothing to compare. A field moved into it opens, unless the caller
  calls `expect(..)` or the label has its value in the declaration.
- That check was decided on 17 December 2026. The check is built in
  PR #2131, item 5 of the stack, merged on 20 December 2026. A changed label
  alone already fails with `Error::Aead`, because the AAD differs. The
  check finds a whole field moved from the record of another tenant, when
  the caller gives no value and calls no `expect(..)`. The record must
  have another copy of the label for that: in another ciphertext field,
  or in another element of a sequence field.
- The check reads each copy that a ciphertext of the record reads: one
  in each ciphertext field, and one in each element of a field that is a
  `sequence()`. The copies are compared as values, not as bytes. A copy
  whose bytes are not a value is left out, and the field that reads it
  refuses it. A batch, `sequence().each(record()..)`, checks each row
  alone.

An EQL identifier is a label of a path. The identifier is in the context of
the query terms. It is also in the output. A table and a column map to a
path of two segments. Decided on 17 December 2026. See also the
decision of 24 December 2026 in [The design](#the-design).

**A field.** A value with a ciphertext and an equality term is one
declaration:

```rust
let email = ciphertext().index(equality()).path(segment!("email"));
```

The result takes a bind, because the ciphertext does. The term is never
derived under the bind.

Built in PR #2137 (issue #2136), merged on 21 December 2026, for the
equality index:

- `index(..)` takes an index that `IndexDeclaration` lists. In that pull
  request it was `equality()`: the index type `Equality` as an operation.
  Today the list also has the order indexes, `ore::<T>()`, `ope::<T>()`,
  and `ore_block::<T>()`, and the match index, `matching()`. An index goes
  on `ciphertext()`, or on a ciphertext with an index, before any path.
  The compiler refuses an index after a path, with the message of
  `TakesAnIndex`.
- The term is derived from the same walk as the ciphertext, under the
  context of a term: the paths and the partitions. The term is written
  after the outputs of the ciphertext, under `IndexSpec::output_key`, `eq`. A
  test compares the term, byte for byte, with the term that the older
  code derives under the same label.
- A term alone, `equality().path(..)`, is a declaration. A term alone
  takes a partition and no bind.
- Decrypt does not read the term, so a value with no term decrypts.
- The term of a field of a record is derived under the paths and the
  partitions of the record too. Fields are separated by their record, so
  the same field in two records has two terms. Decided on 18 December
  2026: this is the design, and not a hazard.

**A record.** A record has its own path. A field does not name the record,
so the same field can go into another record:

```rust
let email = ciphertext().index(equality()).path(segment!("email"));

let user = record()
    .path(segment!("users"))
    .partition(given::<TenantId<u64>>())
    .bind(label(field("id")))
    .field("email", email)
    .passthrough("id");
```

A partition or a bind on a record is a short form. It is the partition or
the bind of every field. So each ciphertext field stores its own copy of
a label of the record. A passthrough field has no context, so it stores
no copy. See "A label" above for the check of those copies.

This example gives the bind with `field(..)`, which is parked. See
"Who gives a value" above.

One more trait is beside `PathDeclaration`, `PartitionDeclaration`, and
`BindDeclaration`:

```rust
pub trait RecordDeclaration: Declaration {
    fn field<D: Declaration>(self, name: &'static str, field: D) -> WithField<Self, D>;
    fn passthrough(self, name: &'static str) -> WithPassthrough<Self>;
}
```

Decided on 17 December 2026: `field` and `passthrough(name)` stay methods
of `RecordDeclaration`, because only a record has them. `path`,
`partition`, `bind`, and `zip` stay methods of `Declaration`. Replaced on
18 December 2026: `zip` is removed. `index` and `query` are methods of
`Declaration` (#2136).

| Rule | How the types give it |
|---|---|
| The order of the calls on a record is paths, then partitions, then binds, then fields | A record takes a field once it has a path. A record with a field takes no path, no partition, and no bind |
| A field goes into a record when it takes the partition and the bind of the record | `.field(..)` has a bound for each. The field must take the partition, and the bind, that the record has |
| A passthrough field has no context | It does not change what the record takes |
| A ciphertext field has a path of its own | `.field(..)` takes a `ciphertext()` only under a path. Two fields with no path would have one context. A passthrough field needs no path |
| A record has a context | A record has no field before it has a path |
| A path is a label as a whole, or not at all | `.field(..)` checks the rule across both declarations. The path of a field is a label when the path of the record is one, and only then |

The fields are joined by name. A walk of a struct gives a map of its
fields. The sink of the record sends the walk of each field to the
declaration of that name. `field("id")` names a field in the same way.

The context of a field starts with the paths of the record. The components
of the field follow, then the partition of the record, then its bind. For
`email`:

- the context of the term is `((users, email), (tenant_id, t))`;
- the context of the ciphertext is
  `(((users, email), (tenant_id, t)), (unique_id, id))`.

A record can be a field of another record. `.field(..)` adds no path.
`under(..)` adds a path before the context of a declaration, so the outer
field says its own path:

```rust
let team = record()
    .path(segment!("teams"))
    .field("lead", user.under(segment!("lead")));
```

The context of `email` is then `(((teams, lead), users), email)`: the outer
record is first.

**The derive.** The developer adds `#[derive(Encrypt)]` to the plaintext
struct of a record. A record joins its fields by name from one walk, so
the plaintext struct must implement `Encrypt`. The derive attribute is
`path`:

- On a record, `path = ".."` is required. It is never inferred, because a
  renamed struct would change the path.
- On a field, the derive sets the path from the name of the field.
  `path = ".."` overrides it.

A newtype that derives `Encrypt` has the shape of its inner type. Decided
on 17 December 2026, and built in PR #2127, item 3 of the order
below. The form was decided on 18 December 2026. The derive writes an
impl of `recipher_aead::Transparent`, for the newtype and for a borrow of
it. That impl names the inner type once, as `Inner`. `recipher-aead` has
a blanket impl of `Scalar`, `EncryptSeq`, and `EncryptMap` over
`Transparent`. Each blanket impl applies only when `Inner` has that
shape. The method of `Transparent` is hidden, so only the derive
implements the trait outside `recipher-aead`.

So `struct Email(String)` goes to `ciphertext()` and to `keyset.encrypt`,
`struct Tags(Vec<String>)` goes to `sequence()`, and a newtype over a
struct goes to a record. The developer writes the derive and no
attribute. A developer who wrote `impl Scalar for Email` by hand for a
derived newtype deletes that impl: a second impl does not compile.

**The shape of a value.** A declaration says the shape of the value that it
takes. The sink traits were decided on 15 December 2026, and the traits of
a value on 16 December 2026.

The change is built, and merged into `next` in three pull requests:
PR #2114, PR #2115, and PR #2116, on top of PR #2106.
[The order of work](#14-one-walk-declarations) says what each has. The
clean-up of the sink traits is built in PR #2129, item 4 of the stack. It
was merged on 20 December 2026.

A spike tested it, as a module of `recipher-aead` on the local branch
`spike/sink-traits-by-shape`. The spike is not merged. It has one file for
the sink traits, and one file for each of three designs of the traits of a
value. Each design has the same few values, and a compile test for each
rule.

The rules for the change:

- The traits stay in `recipher-aead`. The other sections of this document
  name that crate `vitaminc-aead`. That was its name before it moved.
- A trait that exists is changed before a new trait is added.
- `MapSink` and `SeqSink` keep their names, and what they mean.
- `recipher-aead` and `stack-encrypt` are changed as one codebase.
- One word names one thing, in the name of a trait, a method, or a type:
  "scalar", not "leaf", and "passthrough", not "clear".

Before the change, `Sink` was one trait with every shape in it. So a
declaration could not say that it takes only a scalar, or only a map. A
value of the wrong shape was refused when the code ran. Each sink had
methods that only refused.

`Sink` is split, one trait for each shape. A value gets a trait for its
shape:

| Trait or type | Before the change | After the change |
|---|---|---|
| `Sink` | Has every shape | The base: `Ok`, `Error`, `Checked`, and `checked()` |
| `TakesScalar` | A marker with no method, for a sink that builds its value from one scalar | Has `scalar` |
| `TakesNull` | Does not exist | Has `null` and `typed_null` |
| `TakesMap` | Does not exist | Has `map`, which returns a `MapSink` |
| `TakesSeq` | Does not exist | Has `seq`, which returns a `SeqSink` |
| `TakesPassthrough` | Does not exist | Has `passthrough`, for a passthrough subtree |
| `AnySink` | Does not exist | All five. This is what `Sink` is today |
| `MapSink`, `SeqSink` | The sink of the entries of a map, and the sink of the elements of a sequence | The same. The sink of an entry or of an element is an `AnySink` |
| `Checked<S, Shape>` | Does not exist | One public type. It checks a shape when the code runs |
| `plaintext::Error` | Has `source` | Also has `wrong_shape`, for the refusal that `Checked<S, Shape>` gives. It names the two shapes with the enum `Shape`, whose variant for a scalar is `ScalarValue`: a variant named `Scalar` makes the compiler print the full path of the trait `Scalar` in each error |
| `Encrypt`, `EncryptRef` | The method takes any `Sink`. `DEPTH` and `FIXED` are on them | The method takes an `AnySink`. `FIXED` is `NULL_TYPE` |
| `Scalar` | A marker with no method, for a value that is one scalar | Has `visit_scalar`, which takes a `TakesScalar` |
| `ScalarOrNull` | Does not exist | Has `visit_scalar_or_null`. A `Scalar`, or an `Option` of one |
| `EncryptMap` | Does not exist | Has `visit_map`, which takes a `TakesMap` |
| `EncryptSeq` | Does not exist | Has `visit_seq`, which takes a `TakesSeq` |

The names `ScalarOrNull`, `EncryptMap`, and `EncryptSeq` are placeholders.
Replaced on 17 December 2026: those names stay, and so does
`ScalarOrNullOnly`. They are decided. The names `Encrypts<V>` and
`Decrypts<T>` are decided. Those two traits are in `stack-encrypt`.

This is a sketch. The spike has the signatures:

```rust
pub trait Sink: Sized {
    type Ok;
    type Error: Error;
    /// This sink, with the shape checked when the code runs.
    type Checked: AnySink<Ok = Self::Ok, Error = Self::Error>;
    fn checked(self) -> Self::Checked;
}
pub trait TakesScalar: Sink { fn scalar(self, ..) -> Result<Self::Ok, ..>; }
pub trait TakesNull: Sink { fn null(self) -> Result<Self::Ok, ..>; fn typed_null(self, ..) -> Result<Self::Ok, ..>; }
pub trait TakesMap: Sink { type Map: MapSink<Ok = Self::Ok>; fn map(self, ..) -> Result<Self::Map, ..>; }
pub trait TakesSeq: Sink { type Seq: SeqSink<Ok = Self::Ok>; fn seq(self, ..) -> Result<Self::Seq, ..>; }
/// A passthrough subtree. The source walks the subtree into `Passthrough`.
pub trait TakesPassthrough: Sink { type Passthrough: AnySink<Ok = Self::Ok>; fn passthrough(self) -> Result<Self::Passthrough, ..>; }

/// Any shape, at every depth. This is what `Sink` is today.
pub trait AnySink: TakesScalar + TakesNull + TakesMap + TakesSeq + TakesPassthrough {}

/// A value that can be walked into a sink of any shape. As today.
pub trait Encrypt { fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, ..>; }

/// A value that is one scalar, and is present.
pub trait Scalar: Encrypt { fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, ..>; }
/// A `Scalar`, or an `Option` of one.
pub trait ScalarOrNull: Encrypt { fn visit_scalar_or_null<S: TakesScalar + TakesNull>(self, sink: S) -> Result<S::Ok, ..>; }
/// A value that is a map.
pub trait EncryptMap: Encrypt { fn visit_map<S: TakesMap>(self, sink: S) -> Result<S::Ok, ..>; }
/// A value that is a sequence.
pub trait EncryptSeq: Encrypt { fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, ..>; }
```

A value with a shape writes its walk in the method of that shape. Its
`visit` calls that method:

```rust
impl Scalar for u64 {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, ..> { sink.scalar(..) }
}
impl Encrypt for u64 {
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, ..> { self.visit_scalar(sink) }
}
```

The derive writes both impls for a struct: `EncryptMap`, and an `Encrypt`
whose `visit` calls `visit_map`.

The compiler checks the body of `visit_scalar` against a sink that has
`scalar` and nothing else. So an impl of `Scalar` cannot open a map, and
cannot call `null` or `typed_null`. Today `Scalar` is a promise, and an
assertion on `DEPTH` checks it.

One spelling of a null is not checked by the compiler. A stored null is
read back as the value `Physical::Null`, and a source can give that value
to `scalar`, as it does today. A JavaScript `undefined` is that value with
a logical type, so it has no other form. Of the impls of `Scalar`, only
`Raw` can give it, because `Raw` carries a stored value as it is. A sink
that takes no null refuses that value when the code runs.

A value with no shape of its own has `Encrypt` only: a frame, a value in
the data form, a passthrough field, and an `Option` of a struct.

The compiler does not check that `visit` calls the method of the shape.
The derive writes that line, so only an impl that is written by hand can
differ. Each of the two methods is still checked against the sink that it
takes. A sink of one shape still refuses the other shapes when the code
runs.

`ScalarOrNull` has seven impls, all in `recipher-aead`. One is for each
`Scalar`. One is for an `Option` of a `Scalar`, and one for a borrowed
`Option` of one. Four are for a `Protected` or a `ProtectedRef` of such an
`Option`, by value and by reference. The trait is sealed, so no other crate
has an impl.

The impl for an owned `Option<T>` needs `T: Scalar` only. The other five
walk `T` by reference. So each needs `T: EncryptRef` and `&T: Scalar`, and
a `Protected` needs `T: Zeroize` too.

An enum that derives `Encrypt` meets the first two. A derived newtype meets them only when a borrow of its
inner type is a `Scalar`. A borrow of each scalar of `recipher-aead` is
one. So an owned `Option` of such a newtype can be a `ScalarOrNull` when
a borrowed one is not.

The trait must be in the crate that has `Scalar`.
`stack-encrypt` cannot write the impls for a trait of its own: the
compiler refuses them, because `recipher-aead` could make an `Option` a
`Scalar` later.

`ScalarOrNull` is sealed: no crate outside `recipher-aead` implements it.
Decided on 17 December 2026. The seal is built, with the clean-up of the
sink traits. `Scalar` is not sealed.

The sink of a declaration implements only the traits of the shapes that
the declaration takes. The declaration takes a value that has the trait of
that shape:

| Declaration | Its sink implements | The bound on the value | So it takes |
|---|---|---|---|
| `ciphertext()` | `TakesScalar` and `TakesNull` | `ScalarOrNull` | One scalar, or a null |
| A record | `TakesMap` | `EncryptMap` | A struct with named fields, or a map |
| `sequence().each(declaration)` | `TakesSeq` | `EncryptSeq` | A sequence |
| `passthrough()` | Every one of the five | `Encrypt` | A value of any shape |

A value of the wrong shape at the top of a call is a compile error, to
encrypt and to decrypt. The bound on the declaration is `Encrypts<V>` for
the type of the value, or `Decrypts<T>` for the type of the target. The
message names the declaration and the type: "`Ciphertext` does not encrypt
a `User`", or "`Ciphertext` does not decrypt into a `User`". No bound names
a sink.

`sequence()` is an operation, like `record()` and `ciphertext()`. A
sequence takes no path, no partition, and no bind. Each element has the
context of the declaration inside.

`sequence()` takes no null. Decided on 17 December 2026. A list that can
be null is a field with no stored value: the `"omitted"` form of a null.
That form comes with the null rule of the plan as data. Until then, a
`None` in a sequence field is refused.

`sequence()` takes the items of an iterator when the iterator is wrapped in
`Seq`, a type of `recipher-aead` that `stack-encrypt` exports. A bare
iterator is not a sequence. `Seq` is built in PR #2124.

**`Checked<S, Shape>`.** The compiler does not know the shape of the value
of each field of a record, because the fields are joined by name, as text.
So the sink of an entry accepts any shape. A sink of one shape becomes such
a sink with `checked()`.

`checked()` returns a `Checked<S, Shape>`. It wraps the sink `S`. `Shape`
is a marker: for a scalar, for a scalar or a null, for a map, for a
sequence, or for a passthrough subtree. The type accepts what the marker
says, and refuses the rest when the code runs.

The type is public, because every sink names it: the sinks of
`stack-encrypt`, the sinks that the `Decrypt` derive writes, and a sink
that is written by hand.

| Rule | How |
|---|---|
| A field checks its own value | The record gives the value of each field to the sink of that field's declaration, through `checked()`. The record does no check of a value. A wrong shape in a field is refused when the code runs |
| One type refuses a shape | It is `Checked<S, Shape>`. No sink of a declaration has a method that only refuses. No sink of a decrypt target has one |
| The data form uses the same declarations | It walks a value into `checked()` of the sink. So it refuses a wrong shape when the code runs, with the same refusals. A value in the data form has no type for the compiler. That is the reason for this one difference from the static side |
| A declaration says which target types it decrypts into | A declaration implements `Decrypts<T>`, a trait with no method. Each impl has a bound on the sink of the target, such as `T::Sink: TakesScalar` for `ciphertext()`. The decrypt fold returns the opened tree, and the call walks that tree into `checked()` of the sink |
| A declaration is `'static` | It has no borrowed value in it. A sequence, `zip`, and the data form need this. A value that changes with each call is given with `given::<T>()`. A borrowed value is refused where it is given to the declaration. The walk of a value does not need it |
| The depth of a type stays on `Encrypt`. The null of a type is on `EncryptNull`, a supertrait | They are `DEPTH` and `SEALED_NULL`. `SEALED_NULL` was `NULL_TYPE` until 19 December 2026, and was on `Encrypt` until 20 December 2026. The impl of `EncryptNull` for `&T` takes the answer of `T`, so a borrow cannot have a null of its own. The derive reads `DEPTH` to refuse a type that nests too deep. A recursive type has no fixed depth, and the walk checks it |
| A container with a type parameter names no sink | `Vec<T>` has the bound `T: Encrypt`. It walks each element into the sink of the element, which is an `AnySink`. The derive writes the same bound for a struct with a type parameter |
| A null is a capability of its own | `TakesNull` has `null` and `typed_null`. An `Option<T>` is a `ScalarOrNull` only when `T` is a `Scalar`. So `Option<User>` at the top of a record call is a compile error, and `ciphertext()` does not decrypt into an `Option<User>`. A `None` in a field with a ciphertext is sealed as the null that `SEALED_NULL` of its type says. A `None` in a field with a record, or with a sequence, is refused when the code runs |
| A sink keeps its own refusal | `Checked::refusing(sink, ..)` takes the error that the sink gave before the change, such as "expected a sequence". So no error value changes |
| A value by reference has the same form | `EncryptRef` is as it is today. The derive writes the trait of the shape for `&User` as well as for `User` |
| A passthrough subtree is a fourth shape | `TakesPassthrough` has one method. The method takes no value, and returns the sink that the source walks the subtree into. A sink with no use for a passthrough subtree does not implement the trait. The decrypt target of a passthrough field implements `TakesPassthrough` only |

**What `Encrypt<S>` cost.** The decision of 15 December 2026 put the sink
on the trait: `Encrypt<S>`. A value then needed no trait for its shape,
and the compiler checked every walk against its sink. That design was built
for ten crates, on the local branch
`backup/sink-traits-by-shape-encrypt-s`. It stopped at `stack-encrypt`:

- About 49 bounds of the public API of `stack-encrypt` say `S: Encrypt`
  today. Each would name every sink that its path walks into, and some
  would name it for every lifetime.
- A declaration had to be `'static` for the compiler to accept a call.
- Four generic functions walk a value into a sink that holds a closure. No
  bound can name that sink.

In `recipher-aead` it also needed `TakesEntry<V>` and `TakesElement<V>`
for a container with a type parameter, a trait with no sink for `DEPTH`, a
wrapper for a passthrough field, a public sink to wipe a value that was
refused, two walks under a `Tee`, and no derive for a recursive type. The
design of 16 December 2026 needs none of these.

The spike did not cover these:

- `Tee`. It has one walk today, and no trait of this design changes that;
- the decrypt side. It is the same in each design of the spike;
- the code that the derive writes. The spike has impls that are written by
  hand;
- `zip` of two records;
- what happens to `ScalarTarget`. With `Scalar`, it is the compile-time
  check of one shape that `recipher-aead` has today.

The traits are public, so the change is a breaking change. About 115 impls
of a sink trait change. About 191 impls of `Encrypt` or `EncryptRef` change
the bound of their method from `Sink` to `AnySink`, and each one with a
shape gains an impl of the trait of that shape.

**Field names as types.** This is a step after the sink traits. It is not
built. A model outside the tree has it. The names are placeholders.

With the sink traits split, a wrong shape in a field is refused when the
code runs. A field name that is in the record only, or in the value only,
is refused then too. The key of an entry is text, so the compiler cannot
join a field of a struct to a field of the record.

The name of a field can be a type. The derive writes a constant for each
field of the struct, and the record takes that constant in place of the
text:

```rust
let user = record()
    .path(segment!("users"))
    .field(User::EMAIL, email);
```

The type of the constant comes from the name alone, not from `User`. So
the same record takes any struct that has the same field names. The
compiler then refuses four mistakes:

- a value of the wrong shape in a field;
- a field in the value that the record does not have;
- a field in the record that the value does not have;
- one field named twice in the record.

A map with keys that are text, such as a `HashMap`, cannot use this form.
It is checked when the code runs.

Not decided:

- the form of the `.field(..)` call. It must be settled before a release,
  because a change to it later is a breaking change;
- the compile messages. The compiler prints a name as its characters today.

**A plan.** A plan is the serialized form of a declaration. The layout of
the frame is free, as long as the frame can represent every declaration.
The language adapters build the frame, so they change with it.

Two declarations are built as data today: a ciphertext with its context,
and a passthrough. The variants of `DynamicDeclaration` for them keep the
names `Ciphertext` and `Passthrough`. Decided on 17 December 2026.

```json
{
  "ciphertext": {
    "path": { "label": ["users", "email"] },
    "partition": { "tenant_id": 42 },
    "bind": { "label": { "unique_id": 9 } }
  }
}
```

The data calls the same adapters as a declaration in Rust. So the two give
the same context, the same outputs, and the same errors.

Not built, and not decided:

- a record as data;
- `given` as data. The values of the caller are not in the frame. The
  caller gives them with the call, and the data checks their number and
  their types before any key is requested;
- which integers a frame can have in a partition or a bind. A declaration
  takes every width from `u8` to `u128`. A frame read fewer.
  - Replaced on 17 December 2026: decided. A declaration as data takes 8,
    16, 32, 64, and 128 bits, as Rust does. A JSON number is still read as
    64 bits, because JSON has no width for an integer. Built in PR #2135,
    merged on 21 December 2026.

The older plan, in `dynamic/record/`, is not moved to this form yet.
Today it stores a field whose value is a list or a map as one tree under
one `c`. No declaration writes that form. Decided on 17 December 2026, for
when the plan moves:

- a plan field with no type takes a scalar or a null only;
- a list in a field is `sequence().each(..)`;
- a map or a struct in a field is a record in a record. A plan with such a
  field is refused when the plan is read, until a record in a record is
  built.

**One declaration serves three calls.**

| Call | Trait | What the declaration gives | Built |
|---|---|---|---|
| Encrypt | `EncryptionDeclaration` | `declaration.encrypt(value, &keyset)`. A declaration has the trait only when each ciphertext in it has a context. So `ciphertext().encrypt(..)` does not compile | Yes |
| Decrypt | `DecryptionDeclaration` | `declaration.decrypt(encrypted, &cipher)`. Each adapter adds its component to the context, each operation takes its output, and one key request follows. The opened value is walked into the sink of the type that the caller names | Yes |
| Query | `Answers<Op>`. Built as `encrypt::Queries<Op>`: see below | `field.query::<Eq>()` is the declaration of the term that a query sends for `Eq`, under the field's own context. Its output is the term under the index's key. The label nodes of the stored value come first: `path`, then each labelled partition. Decided on 18 December 2026 for the path, and on 19 December 2026 for a partition | The equality index, in PR #2137, merged on 21 December 2026. The orderings, in PR #2158, merged on 23 December 2026: `Lt`, `Lte`, `Gt`, `Gte`, and `Between`. Not for a field of a record |

The query is built on the traits of decision record 0009, with no second
table of which index answers which operator:

- Each index says once which operators it answers, with
  `op::OperatorAnswer`. One row of the crate's table gives the answers of
  an index and of the term that it derives. A test fails when the answers
  differ from the index's `OPERATORS`. An older test fails when
  `OPERATORS` differs from the index's `Supports` impls.
- `index(..)` joins the answers of a declaration's indexes, with `Yes`
  and `No`. A second `Yes` for one operator does not compile, and the
  error names the operator.
  - The order index of every declared type except text answers `op::Eq`.
    So an order index and `equality()` in one declaration do not compile,
    in either order: `ciphertext().index(equality()).index(ore::<u32>())`.
    Only an order index of text takes `equality()` beside it. Its order
    terms fold case and accents, so it does not answer `op::Eq`. Decision
    record 0009 states the rule, in its amendment of 23 December 2026.
- `query::<Op>()` returns the declaration of the query. The declaration
  is the index that answers `Op`, in its query form (`IndexQuery`). The
  query has the same paths and partitions, and no bind. The output of the
  query is a map. The term is under the index's key.
  - Each label node of the stored value comes first, in its order: the
    `path` node, then the node of each labelled partition. Decided on 18 and 19 December 2026: see below.
- The query calls the index's `Supports<Op, In>::prepare` when the value
  is given. Every refusal comes before any key is requested. The query
  then derives the term under the paths and the partitions of the
  declaration, as the stored term is. The query writes the term under
  the index's key. The query calls neither `check_label` nor `query`,
  and builds no `Label`. The bound of the query says that the query term
  of the index is of the type of its stored term.
- A query takes one value, and the compiler checks its type against the
  index in `Supports`. The compiler does not check the type of each
  element of a sequence. So `sequence().each(..)` takes no query.
  `each` takes an `ElementDeclaration`, and a query does not have that
  trait. Every other declaration has it. A query is not a field of a
  record or an index either. The name `ElementDeclaration` is for Dan to
  confirm. Other names considered: `SequenceElement` and
  `EachDeclaration`.
- A function that returns `impl EncryptionDeclaration`, and gives the
  declaration to `each(..)`, names `ElementDeclaration` too. A field of
  a record has the same rule with `FieldDeclaration`.

`op::Answers<Op, In>` is not the trait of the query, for two reasons:

- `op::Answers` names the input type `In`. `query::<Op>()` names the
  operator only. The value comes later, with `encrypt`.
- The `Via` of `op::Answers` is an index. The query is a declaration
  around an index.

So the trait of the query is `Queries<Op>`, in `encrypt/`. The name is
for Dan to confirm. Other names considered: `AnswersQuery<Op>`,
`QueryOf<Op>`, and `HasQuery<Op>`.

A query is derived under the paths and the partitions of the
declaration, and takes every path that the declaration takes. A segment
is text with these three properties:

- it is not empty;
- it has no control character;
- its first and last characters are not whitespace.

A space inside a segment is allowed. So `2fa_secret` is a segment, and
the query of the path `users`, `2fa_secret` sends the term that is
stored under that path.

`Supports::check_label` and `QueryToken` take a `Label`. The two are for
an index whose query value records the column that it queries. The EQL
types read the table and the column from the label. A query of a
declaration does not call them. The query writes the labels of its
context in its tree instead.

Decided on 18 December 2026: a query writes the `path` node when the path
is a label, as a stored value does. An EQL identifier is a label of a
path, and a visitor builds an EQL query value from the tree of the query.
The node has the bytes of the `path` node of the stored value. The node
comes before the term: `path`, then `eq`. A path that is not a label
writes no node.

A stored value also writes a node for a partition that is a label, under
the name of the partition, such as `tenant_id`. The frame of that node
is the value of the partition. The value comes from the declaration, or
from the call with `with_partition`. So a query has the value when it
derives the term.

Decided on 19 December 2026: a query writes the node of each labelled
partition too, as a stored value does. So the query has every label of
its context. A query has no bind, and no `c` node.

The query writes the label nodes with the function of the stored value
(`OuterContext::label_frames`). So the nodes have the same keys, bytes,
and order: `path`, then each partition. They come before the term:
`path`, `tenant_id`, then `eq`.

`Supports` loses `check_label` and the `Label` of `QueryToken` too.
Nothing replaces them. An EQL type is built from the stack ciphertext by
a visitor. The visitor reads the table and the column from the label of
the path in that tree. So no index needs the context of a query. The
two methods go when the EQL query types are built by a visitor, with the
older field query. Until then, the older field query and the EQL types
use them.

Every declaration returns a `StackCipherText`: a map of each node under
its output key. A `ciphertext()` writes `c`. A `passthrough()` writes
`passthrough`. Each label has a node of its own.

**Typed targets.** A typed value in Rust is built from the tree by a
visitor, as in every other language. The visitor decides if the value keeps
a label. Decided on 15 December 2026.

The decision of 5 December 2026 had two adapters that take a function:
`convert_into` for what encrypt returns, and `convert_from` for what
decrypt takes. Neither is built, and neither will be. No adapter takes a
function.

**What the compiler checks.**

- **The order and the kinds of the context components.** The rules that
  the built code has are trait bounds. Each has a compile test with its
  own error text.
- **A context for each ciphertext.** A declaration with no path has no
  `encrypt` call and no `decrypt` call.
- **The values of the caller.** A call must give one value for each
  `given` component, of the declared type.
- **The operator.** A declaration with no index that answers `Eq` has no
  `query::<Eq>()`. Two indexes that both answer one operator do not
  compile either. Built in the pull request of #2136, with a compile test
  for each.

A declaration that is read from data has no Rust type. Each compile error
above is, for the data, an error before any key is requested.

**Older encrypted data.** A context of paths only has the same bytes as
before. A context with a partition or a bind does not. The older scope and
the older binding had a bare value. A partition or a bind is a pair with
its name.

So a value that was encrypted under a scope or a binding does not open
under the new context. The older code still opens it. How the older data
moves is not decided.

## What was checked

Three experiments ran. The first two are on local branches. The third is
draft PR #2043. None of them is for merging. PR #2043 was closed without
merging.

**One walk of a record.** Four tests, with no change to a trait in
`vitaminc-aead`:

| Test | Result |
|---|---|
| A field planned in `Tee(EncryptSink, Terms)` under its own root | The equality term is today's term, byte for byte. Today's `record::decrypt` opens the result |
| One walk of a whole record through a record sink | Every field is planned. No field is copied into a frame first. Today's decrypt opens the result |
| One walk of a batch | Each row is planned as its own root, and each row opens alone |
| A control | A field planned under another field's root does not open |

**Stored types built in Go and TypeScript.** The types are `TextEq`,
`TextMatch`, and their two query types, each written in both languages:

| Check | Result |
|---|---|
| Go's and TypeScript's stored values against Rust's | The same bytes, once `c` is set aside. `c` is sealed under a new key each time. For `TextMatch`, Go sent EQL's match options through a test-only call, because Go's plan cannot send them yet (step 1.1) |
| Rust's decryption of a value Go built | The value opens |
| A plan with no EQL type, on a value Rust built | The value opens, from the leaf inside `c` |
| Query values against Rust's | The same bytes, with nothing set aside |
| TypeScript on a tree the Go guest recorded | The same bytes, under the same test seed |
| Every truncation of a recorded tree | Refused in both languages. None panics or throws |

The Go half needed no change in Rust. A plan field that lists
`outputs: ["c", "eq"]` already comes back as a map with those two keys.

**One declaration for encrypt, decrypt, and query (#2043).** The spike is
built on #2042. The spike's code is in four files of
`packages/stack-encrypt/src`: `target/declaration.rs`,
`target/declaration/open.rs`, `target/declaration/query.rs`, and
`dynamic/record/one_sink.rs`.

Each row compares the declaration with today's code, on the same input.

| Call | Case | Result |
|---|---|---|
| Encrypt | A ciphertext with an equality term | The same term, key requests, and contexts. One walk of the value. Today's combinators make two |
| Encrypt | A Rust struct of two fields | The same term. Each field is under its own context |
| Encrypt | A frame from a binding, through the struct's declaration | The same term. No field is copied first |
| Encrypt | A record of a plan: with a context field, with a label, and with nothing to seal | The same fields, outputs, term, and number of keys. Today's decrypt opens it |
| Encrypt | A JSON document: as JSON text, as a Rust struct, and as a map from a binding | The same selectors and number of entries. Today's decrypt opens it |
| Decrypt | A ciphertext with its term | Opens, with the same key requests and contexts |
| Decrypt | A stored struct | Opens into a Rust struct that derives `Decrypt`, and into a frame |
| Decrypt | A record of a plan, for the same three plans | The same plaintext and number of keys as today's decrypt |
| Query | A field of a struct | The term the record stores, and today's query term |
| Query | A field of a plan | Today's `query_term`, and the term the record stores |

Each of these is refused, in every call it applies to:

- a missing field. The spike refused a field that the declaration does not
  name too. Replaced on 5 December 2026: decrypt ignores such a field, and
  the code of step 1.4 ignores it. Replaced on 18 December 2026: a record
  of a declaration does not refuse a stored record that lacks a field. See
  [A row that comes back in part](#a-row-that-comes-back-in-part);
- a changed context field, and another context;
- a ciphertext moved to another field's place;
- an operator that the field's index has no term for;
- a query of a plan whose context is a field. Today's code refuses it too.

The compiler refuses each of these. Each was tried by hand:

- a pair whose sides name two context types;
- a number, for a target that takes text;
- a record field whose type does not fit the field's target;
- a query of a declaration with no index;
- an operator that the index does not answer;
- two indexes that both answer one operator.

The spike needed two additions to `vitaminc-aead`, and no change to `Sink`,
`MapSink`, or `SeqSink`:

- `Option<S>` is a sink when `S` is one, so a field can have a sink or none.
- `EncryptSink::into(place)` writes its tree into a place the caller lends.

The spike does not cover:

- match terms, order terms, and an operator whose query term is not the
  stored term;
- nulls, batches, and a plan's scopes and bindings with values;
- the JSON queries, and the opening of a JSON document;
- a derive that writes declarations;
- `contexts()` without a run, and the kinds of error. Every refusal in the
  spike is `Error::Aead`.

The spike differs from today's code in four ways. Step 1.4 fixes the first
three:

- **Decrypt refuses a stored field that has no term.** Today's decrypt
  ignores terms. This is wrong: a field with an index would not decrypt
  from its ciphertext alone. The cause is that `Open::retrieve` takes the
  whole stored output, term included
  (`target/declaration/open.rs:69` in the spike). The spike rebuilds that
  output from the stored map, and refuses a map with no `eq`
  (`dynamic/record/one_sink.rs:567`). The term is then never read
  (`open.rs:221`). Step 1.4 changes `Open` to take only the parts that
  open.
- **On encrypt, the value is walked before the context is checked.** Today
  the context is checked first. Decrypt is not affected: the spike checks
  the context before anything opens (`open.rs:196`). Step 1.4 checks the
  caller's context before the walk. See [The order of the
  checks](#the-order-of-the-checks).
- **A typed `JsonPlaintext` is written to text and parsed again.** Today's
  JSON operation reads it in place. The spike also turns a map from a
  language binding into a frame, and then into a `serde_json::Value`
  (`target/declaration.rs:472`). Step 1.4 removes both copies. A typed
  `JsonPlaintext` contains a parsed document. `next` hands that document
  to the JSON tree directly.
- **A function that returns a declaration has to state the type of its
  query term in its return type.** This is open question 24.

### The order of the checks

These are the checks of a context, in the spike and today. Each runs before
a key is requested:

- no scope or binding is empty;
- a field with a term has a scope to derive the term under;
- the key descriptor fits in a ZeroKMS request;
- for a record whose context is a field: the field is present, with a label
  as its value.

With the context components of 8 December 2026, the first check is that
no partition and no bind is empty. The second check is gone: a term needs
a path, and a declaration with no path does not compile.

In the spike's encrypt, `run` walks the value first. These checks run
afterwards, in the finishing step (`target/declaration.rs:231`). The
effects of that order:

- **Security.** When the context is refused, nothing is sealed or returned.
  No key is requested either. This is as today. But the plaintext has
  already been copied into the staged value. The staged value is wiped
  when it is dropped.
- **Speed.** A call that is refused for its context pays for one walk.
  Other calls are unchanged.
- **Correctness.** When both the plaintext and the context are wrong, the
  error is about the plaintext. Today it is about the context.

A context read from a record's field can only be checked after the walk,
because the walk is what reads it. Every other check can come first. So
step 1.4 checks the caller's context before the walk, and checks a context
field after it.

Since 17 December 2026, a value from the caller cannot be empty, by its
type. So the first check is made by the compiler. Two checks of a value
from the caller still run in the fold, after the walk and before any key
is requested. They are open, not decided:

- **The key descriptor fits in a ZeroKMS request.** A partition and a bind
  are still in the descriptor, so a long value from the caller can make it
  too long (`Error::DescriptorTooLong`). This refusal goes when a partition
  and a bind move to key request items (#1566).
- **The value of a label has a form in a frame** (`label_kind`). Text,
  bytes and an integer each have one. A value of a type of the caller's
  own may not.

Replaced on 17 December 2026: both are decided. The compiler refuses a
label whose value has no stored form, so no public call is refused with
`label_kind` after the walk. That check is built in PR #2131, item 5 of
the stack in [1.4 One walk: declarations](#14-one-walk-declarations). It
was merged on 20 December 2026. The check of the key descriptor stays after the walk
until #1566.

### A row that comes back in part

A database query can select some columns of a row. So a stored record can
reach decrypt with some of its fields missing.

Today decrypt goes through the plan's fields
(`packages/stack-encrypt/src/dynamic/record.rs:942`):

- a missing field that is `"null": "sql"` opens as a null;
- any other missing field is refused with `FieldMissing`.

The spike refuses any record whose number of fields differs, with
`Error::Aead` (`target/declaration/open.rs:590`).

The rule for this plan: decrypt opens the fields that are there. The output
has an entry for each of them, and none for a missing field. The output
type then decides:

- A frame for a language binding has the entries that were opened. The
  SDK's generated code decides what a missing one means.
- A Rust type can refuse a missing field, take it as an `Option`, or use a
  type with a state for "not selected". A refusal is a shape mismatch,
  `Error::OpenedType`, not an AEAD error
  (`packages/stack-encrypt/docs/adr/0010-what-a-stored-value-authenticates.md`).

A type that maps a row for an ORM is the place for a "not selected" state.
Stack Encrypt does not define one.

The rule is in the code of a record of a declaration since 18 December
2026 (#2125). The record opens the fields that the stored record has,
and requests a key for those only. The opened map has no entry for a
missing field. A stored record with no field of the record opens to an
empty map, and requests no key. Each row of `sequence().each(record()..)`
follows the rule on its own.

Two refusals still come before any key is requested. A value that is not
a map is refused with `not_an_object`. A field of the declaration that is
there twice is refused with `repeated_key`. A field that the declaration
does not name is ignored, also when it is there twice.

- A struct with `#[derive(Decrypt)]` gets `None` for a missing field of an
  `Option` type. Decided on 19 December 2026. The type of the field
  decides, through a hidden method of `Decrypt` (`missing_field`): an
  alias or a full path of `Option` gets `None` too. The derive refuses
  any other missing field, with `Error::OpenedType`. Before, the derive
  refused a missing `Option` field too.
- A frame has the entries that were opened.
- The older plan's decrypt (`dynamic/record.rs`) is not changed. That
  decrypt still refuses a missing field that is not `"null": "sql"` with
  `FieldMissing`.
- On encrypt, a value that lacks a field is still refused with
  `field_missing`.

**The two forms of a null.** A plan field's `"null"` says which form a
null takes when the field is encrypted
(`packages/stack-encrypt/src/dynamic/record/plan.rs:82`):

| Today's name | New name | The stored form |
|---|---|---|
| `"sealed"` | `"sealed"` | A null is sealed like a value, padded to the width of the field's type. The stored record does not show that the value is a null |
| `"sql"` | `"omitted"` | A null gives no entry. The stored record has nothing for the field |

So a value that is missing is one stored form. A null that was encrypted
is another. That difference is what the plan has to say.

The difference is not about a database, although `"sql"` names one. So the
form that stores nothing is named `"omitted"`.

A plan has no type like Rust's `Option`. A record with no entry for a field
is the way a binding gives no value. So encrypt keeps today's rule
(`packages/stack-encrypt/src/dynamic/record/source.rs:162`):

- for an `"omitted"` field, a record with no entry is a null, so nothing
  is stored;
- for any other field, a record with no entry is refused with
  `FieldMissing`.

The mode is an instruction for encrypt. Decrypt does not need it: an entry
that is there opens, to a null if a null was sealed, and a missing entry
gives nothing.

Today decrypt reads the mode, and opens a missing `"sql"` field as a null
(`dynamic/record.rs:961`). With the rule above, the SDK does that. An SDK
reads the database row itself. So the SDK has the facts: which columns were
null, and which were not selected.

Three comments call part of the plan's form a frozen wire format
(`dynamic/record/plan.rs:104`, `dynamic/kind.rs:11`, and
`dynamic/mod.rs:143`). The plan's form is not frozen, so the comments are
corrected with this change.

Two cases are still refused by Stack Encrypt:

- a record whose context is one of its fields, when that field is missing.
  No other field can open without it;
- a leaf that does not open.

The rule changes two things that a caller gets today. Step 1.4's pull
requests keep behaviour unchanged, so the rule is not one of them. It is a
pull request of its own, after the plan builds its declaration:

- a missing field that is not `"null": "sql"` is no longer refused by the
  record path. The plaintext type still refuses it when the type cannot
  take a missing field;
- a missing field no longer opens as a null. The SDK decides what a
  missing field means.

Neither of the first two experiments checked these:

- The JSON search types, the order terms, and `TextSearch`.
- Null fields, scopes, bindings, and a context field.
- One seal of a tree whose fields have their own key descriptors.
- The conversion of a value to its declared type inside the walk.
- The host-built types on the tree that one walk builds.
- Speed, and fuzzing of the two new deserializers.

## Checks to make first

Three checks decide which types step 1.6 covers, and whether step 1.7 can
remove the resolver. Steps 1.1 to 1.5 do not wait for them.

| Check | What is known |
|---|---|
| A JSON search type built in Go or TypeScript | The hard case. `packages/eql/crates/eql-bindings/src/v4/json_tree.rs` is 1,050 lines, about 880 of them outside tests. Today's tree has nothing to build the type from. See below |
| The order types: `ob`, `op`, and `between` with its two terms | A second kind of term, and a query of two terms. The check needs only today's tree and the experiment's deserializer |
| `TextSearch` | Its filter is the filter of `TextMatch`, with one difference: text that gives no token. See below. The check needs only today's tree and the experiment's deserializer |

Each check is done when the host type builds the bytes Rust builds.

### The JSON check

The JSON check has to change Stack Encrypt before a host type can be tried.
The reason is the route a JSON document takes to a stored type today.

A scalar type has a route through the tree. The type's plan field lists
the outputs the type is made of. `TextEq` asks for `outputs: ["c", "eq"]`, and
the field comes back as a map with those two keys. The host type reads the
map.

A JSON document has no such route:

- **A plan cannot list the JSON tree as an output.** A `json` field has to
  name a target that stores a document, such as `JsonSearch`. A plan that
  lists the index as an output is refused with `JsonIndexPending`
  (`packages/stack-encrypt/src/refusal.rs:923`,
  `packages/stack-encrypt/src/dynamic/kind.rs:116`).
- **The target builds the stored value in Rust.** The JSON tree code returns one
  document: a key header `h`, the entries `sv`, and the containment
  projection `q`. Rust's EQL type is that document's JSON with `v` and `i`
  added (`packages/eql/crates/eql-bindings/src/v4/json_tree.rs:481`). The
  resolver returns the result as finished JSON bytes. The document is never
  a node of the tree.
- **A JSON operator needs the target too.** A query reads the index's
  options from the field's target, and a field with no target has none
  (`packages/stack-encrypt/src/dynamic/query.rs:833`).

So the check has two parts, in this order:

1. Stack Encrypt admits the JSON tree as an output of a plain `json` field,
   and returns the document in the tree. The check has to say what form the
   document has there. No node of today's tree fits a document. A document
   is not one sealed leaf with terms beside it: each entry in `sv` has a
   ciphertext of its own (`json_tree.rs:125`).
2. A Go or TypeScript type builds the stored value from that form, and the
   check compares the value with Rust's.

If the JSON check fails, step 1.6 still covers every other type. Step 1.7
and phase 2 then wait, and this plan is revised with what the check found.

### The `TextSearch` check

`TextSearch` and `TextMatch` build a filter the same way. Both use EQL's
match options (`packages/eql/crates/eql-bindings/src/encryption.rs:472` and
`:517`), and both write the positions as the same list (`:443`). The two
filters have one JSON schema
(`packages/eql/crates/eql-bindings/src/v4/mod.rs:126`).

The types differ only for text that gives no token: empty text, one letter,
or separators alone.

| Type | Text that gives no token |
|---|---|
| `TextMatch` | Refused with `EmptyTermText` (`encryption.rs:434`) |
| `TextSearch` and `TextSearchOre` | Stored with an empty filter (`encryption.rs:498`) |

The rustdoc gives a reason (`v4/mod.rs:104`). `=` and `<` still find a
search value through `hm` and its order term. A `TextMatch` value with an
empty filter is a row that no operator can find.

That difference is wrong. A match filter is built the same way in every EQL
type, whatever other terms the type has. A rule that depends on the other
terms would tie the match operator to them. A query would then have to
combine two terms, and that breaks the usual pattern of an EQL query.

The one rule is that both types store the empty filter. Stack Encrypt
already stores such text that way
(`packages/stack-encrypt/src/sem/mod.rs:1357`). The refusal is in
`eql-bindings` alone.

The rule changes no query. EQL finds a stored filter only when it contains
the query's filter. A query that Stack Encrypt builds never has an empty
filter: the query refuses text that gives no token (`v4/mod.rs:113`). So no
such query finds a stored empty filter.

A query operand built by hand needs a second change. Before G8, an
`eql_v4.query_text_match` operand with `"bf": []` was accepted, where the
search query domains raise on such an operand. With stored empty filters,
that operand would find the `TextMatch` values that store one. So G8 also
makes `query_text_match` raise on an empty filter. A match query's filter
is then never empty, in any type and from any producer.

G8 of the groundwork changes the Rust types, so the host types have one
rule to copy. The check then covers a value that is built from three
terms.

## Crate layout

`stack-encrypt` and `recipher-aead` are hard to follow today. The numbers
are from branch `spike/one-sink`, where `recipher-aead` was still named
`vitaminc-aead`.

| | `stack-encrypt` | `recipher-aead` |
|---|---:|---:|
| Source files | 68 | 35 |
| Lines of code and docs | 45,700 | 9,400 |
| Public top-level modules | 18 | 8 |
| Names re-exported at the crate root | 97 | 63 |
| Pairs of top-level modules that use each other | 14 | 5 |

In `stack-encrypt`, `target` uses 12 of the other top-level modules, so
there is no order to read the crate in. One word names several places:
`contexts.rs`, `target/context.rs`, and `dynamic/context.rs`. One index is
in three modules: the equality index is in `target/index.rs`, `op/mod.rs`,
and `sem/mod.rs`.

### The rules

Each rule is a test that can be applied to any file.

1. **The three calls are top-level modules:** `encrypt`, `decrypt`, and
   `query`. The first file of each has the call a reader is following.
2. **A type is with its data. Its methods are with the call they
   provide.** The `KeysetCipher` struct is in `cipher/`. Its encrypt methods
   are in `encrypt/mod.rs`, its decrypt methods in `decrypt/mod.rs`, and its
   query methods in `query/mod.rs`. Today its methods are in seven `impl`
   blocks in six files.
3. **The declaration design is laid out as `core::iter` is:** a `traits/`
   folder, an `operations/` folder, and an `adapters/` folder with one file
   for each adapter.
4. **One index is in one place:** its entry point, its term, and the
   operators it answers. The `.index(..)` adapter and the traits that an
   index implements are in `encrypt`. `encrypt` names no concrete index.
5. **A module uses only the modules below it.**
6. **A test block longer than about 300 lines moves to a sibling
   `tests.rs`.**
7. **The derive's output names one module, `__private`.** The derive has 78
   paths into `target::` today. With one module, a later move does not
   change the derive.

### `stack-encrypt`

```
lib.rs          the crate docs: the three calls. 29 names at the root.

encrypt/        a plaintext becomes encrypted
decrypt/        an encrypted value becomes a plaintext
query/          a typed query becomes an encrypted query term

index/          each index: its entry point, its term, what it answers
operator/       the operators a query can ask (Eq, Lt, Matches, ..)
cipher/         the client, its keysets, the key requests of one call, and
                the AES-256-GCM functions that seal and open a leaf
sealed/         what is stored: Ciphertext, StackCipherText, the sealed leaf
                and its stored layout
context/        every context type
value/          the plaintext types this crate adds

dynamic/        what a language binding calls: frames in, frames out,
                and the plan that describes a record as data

error/          Error, and the refusals of a caller's input
__private       the names the derive's output uses (hidden)
```

That is 11 public modules.

```
encrypt/
  mod.rs        the keyset's encrypt methods, EncryptInto, run
  traits/
    declaration.rs   Declaration
    fold.rs          EncryptFold
    encryption.rs    EncryptionDeclaration
    target.rs        EncryptTarget<S>
  operations/
    ciphertext.rs    ciphertext(), with its finishing step
    passthrough.rs   passthrough()
  adapters/     one file each: path, partition, bind. Each file has the
                trait that says which declaration takes its adapter.
                Later: index, record, under
  call.rs       EncryptCall: the values that the caller gives
  targets.rs    EncryptTarget for Ciphertext and StackCipherText
  collections.rs  Vec<S> into Vec<T>, and Option<S> into Option<T>

decrypt/
  mod.rs        the keyset's and the cipher's decrypt methods, DecryptFrom
  traits/       DecryptFold, DecryptionDeclaration, DecryptSource
  call.rs       DecryptCall: the values that the caller gives, and expect
  targets.rs    DecryptSource for Ciphertext and StackCipherText
  collections.rs  Vec<T> into Vec<P>, and Option<T> into Option<P>

query/
  mod.rs        FieldQuery and its encrypt call, Answers,
                the keyset's JSON query methods
  checks.rs     what a query is refused for, before any term exists
  field_reference/   mod.rs, json.rs, predicate_checks.rs

index/
  mod.rs        Index, Indexes, IndexSpec, Encrypted<Terms>, indexed()
  supports.rs   which operators an index answers
  equality/     equality(), Equality, EqualityTerm
  matching/     matching(), MatchIndex and its token filters, MatchTerms;
                tokenize.rs
  order/        ore(), ope(), ore_block(): Ore, Ope, OreBlock, their terms
  json/         the JSON tree: JsonTree, its walk, its seal, its queries.
                Where json_tree() goes is an open question
  term_error.rs

cipher/
  mod.rs  builder.rs
  keyset.rs     KeysetCipher: the struct, how it is made, its state
  keyset_cache.rs
  pending/      Pending: mod.rs, combine.rs, request.rs, dispatch.rs, future.rs
  audit.rs  credential.rs  randomness.rs
  aes/          seal() and open() for one leaf, the nonce, and the two
                backends: aws_lc.rs and rust_crypto.rs

sealed/         ciphertext.rs, tree.rs, leaves.rs, transcode.rs, leaf_layout.rs
context/        mod.rs, input.rs, descriptor.rs, label.rs, display.rs, testing.rs
                path.rs, partition/, bind/, label/, given.rs, outer.rs:
                the context components
value/          mod.rs, json.rs, blob.rs

dynamic/
  mod.rs  record.rs
  plan/         mod.rs, kind.rs, target.rs, declaration.rs, check.rs,
                source.rs, error.rs
  query/        mod.rs, json.rs, field_handle.rs
  term.rs  json.rs  frame_context.rs  cipher_directed.rs
  declaration/  a declaration that is read from data

error/          mod.rs, refusal.rs, found.rs
```

Three points about `encrypt/`:

- **The entry points are in `mod.rs`.** They are `keyset.encrypt`,
  `keyset.encrypt_with_context`, `value.encrypt_into`, and
  `value.encrypt_into_with_context`. `encrypt_tree` is the same call as
  `encrypt_into_with_context::<StackCipherText>`, so it is removed.
  `encrypt_tree` is used in 80 places, so removing it is a pull request of
  its own.
- **An index's entry point is with its index.** `equality()`,
  `matching()`, and `ore()` are each in a folder of `index/`, with all of
  the code of that index. The `.index(..)` adapter and the traits that an
  index implements stay in `encrypt`. So `encrypt` names no concrete
  index, and a new index adds no file to it. The standard library does the
  same: the iterator over a string's characters is in `core::str`. Where
  `json_tree()` goes is an open question.
- **The impls for the built-in targets are in `targets.rs`.** The
  standard library keeps `FromIterator for Vec` with `Vec`, because `Vec`
  is above `iter`. Here `Ciphertext` is below `encrypt`: the `ciphertext()`
  operation names the type it builds. An impl beside the type would make
  `sealed` and `encrypt` use each other.

`decrypt/` is small, because the adapters are shared. Each adapter's file in
`encrypt/adapters/` has its `DecryptFold` impl too.

The operators are a top-level module, renamed from `op`. They cannot be
inside `query/`. Each index says which operators it answers, so `index` uses
the operators, and `query` uses `index`.

### `recipher-aead`

```
lib.rs          the verbs and the Cipher trait. About 26 names at the root.

plaintext/      how a value describes itself
  mod.rs        Encrypt, EncryptRef, Scalar, Sink, SeqSink, MapSink
  kinds.rs  value_kind.rs  path.rs  depth.rs
  sources/      std.rs, date.rs, decimal.rs, timestamp.rs, uuid.rs
  adapters/     tee.rs, lent.rs, either.rs, option.rs
encrypt/        mod.rs: encrypt(); sink.rs: EncryptSink; shape.rs
seal/           mod.rs: Cipher, Node::seal, open_with; node.rs: Node
decrypt/        mod.rs: decrypt(); walk.rs; target.rs: Decrypt, FromScalar;
                sinks/: one file for each sink
leaf/           mod.rs: scalars as bytes; tags.rs
frame/          as today
aad.rs
```

`typed.rs` (1,647 lines) is the decrypt side. It is split into `decrypt/`.

The AES cipher and the stored layout of a leaf are not in this tree. They
moved to `stack-encrypt` in step 1.4.

### The order of the modules

A module uses only the modules to its left:

```
context, value  <  sealed  <  cipher  <  operator  <  encrypt, decrypt  <  index  <  query  <  dynamic
```

An index implements the traits of `encrypt`, so `index` is to the right of
`encrypt`. `error` is the exception: every module may use it.

| | Today | After |
|---|---:|---:|
| `stack-encrypt`: pairs of modules that use each other | 14 | 1 |
| `recipher-aead` | 5 | 2 |

The pair that stays in `stack-encrypt` is `error` and `index`.

### The crate root

A name is at the root of `stack-encrypt` if a typical program needs it for
one of five things:

- to build a client;
- to call encrypt or decrypt;
- to name what it encrypts into;
- to pass a context;
- to handle an error.

| Group | Names |
|---|---|
| The client | `StackCipher`, `StackCipherBuilder`, `KeysetCipher`, `kms` |
| The calls | `EncryptInto`, `DecryptFrom`, `Pending` |
| What a program encrypts into | `Ciphertext`, `StackCipherText`, `Encrypted`, `OpaqueBlob` |
| Traits for a program's own types | `EncryptTarget`, `DecryptSource`, `Encrypt`, `Decrypt` |
| Contexts | `Label`, `CallerContext`, `IntoContext`, `NonEmpty`, `nonempty!` |
| Secrets | `Protected`, `Controlled` |
| Audit and credentials | `AuditMetadata`, `Audited`, `WithCredential` |
| Errors | `Error`, `ErrorPayload`, `diagnostic` |
| Other | `VERSION` |

That is 29 names. The other 68 of today's 97 are reached through a module:

| Goes to | Names |
|---|---|
| `index::` | `Equality`, `Match`, `Ope`, `Ore`, `OreBlock`, `Json`, `Index`, `Indexes`, `IndexSpec`, `TermSet`, `Orderable` |
| `query::` | `FieldReference`, `FieldQuery`, `BetweenQuery`, `Needs`, `QueryInput`, `Ready`, `ScopeInput` |
| `context::` | `Descriptor`, `Describe`, `Description`, `LabelError`, `Context`, `ContextPiece`, `IntoAad`, `IntoPrfContext`, `PrfContext`, `MaybeEmpty`, `EmptyError`, `nonempty_bytes!`, and the nine types that show contexts |
| `cipher::` | `NoKms`, `WithKeySource`, `WithAuthStrategy`, `KeySource`, `OwnIdentity`, `CipherRef`, `PendingFuture`, `Request`, `Responses`, `AuditValue` |
| `sealed::` | `SealedValue`, `LeafBytesError`, `CipherText`, `Node`, `PassthroughFrame` |
| `decrypt::` | `DecryptField`, `Decryptable` |
| `value::` | `BlobError`, `OpaqueEncode`, `OpaqueDecode` |
| `dynamic::` | `PlanError`, and the re-exports `Buffer`, `ProtectedRef`, and `AsProtectedRef` |
| No re-export | `EncryptRef`, `ScalarTarget`, `DecodeError`, `Unspecified`. A program takes them from `recipher-aead` |
| Deleted with today's combinators | `Encryption`, `Decryption` |

`Buffer`, `ProtectedRef`, and `AsProtectedRef` come from
`vitaminc-protected`. The functions a binding calls take them, so `dynamic`
re-exports them. A binding's author then gets the matching version with no
second dependency.

### Renames

| Old | New | Reason |
|---|---|---|
| The `target` module | Removed | "Target" is a glossary word for a type. The module has 13 files on about six subjects |
| `sem` | `index` (done on `next`) | The glossary has "index" and "term". It has no "SEM" |
| `op` | `operator` | The whole word |
| `contexts` | `context::display` | It shows contexts |
| `json/derive.rs` | Four files in `index/json/` | In this crate "derive" means the macro |
| `typed`, `encrypt_sink`, `container`, and `walk`, in `recipher-aead` | `decrypt`, `encrypt::sink`, `seal::node`, and `decrypt::walk` (done on `next`) | Each new name says what the file has |

### What the layout costs

- **Public paths change.** `sem::*` and `json::*` moved on `next`, to
  `index::*` and `index::json::*`. `field_reference` becomes
  `query::field_reference`. `eql-bindings` uses all three.
- **The root loses 68 names.**
- **Both designs exist for a time.** Today's combinators stay in
  `target/operations.rs` until they are deleted. New index code goes into
  `index/`, never into `target/`. Step 1.4 did not follow this layout at
  first. It put the operation of each index in `encrypt/operations/`, and
  the index types in `target/index.rs`. #2161 moved the match index to
  `index/matching/`. A layout pull request moves the rest, after the work
  in flight is pushed.

## Groundwork

These pull requests do not change how a record is encrypted. Only G8
changes a result that a caller gets.

Each is labelled G, for groundwork, and a number. G1 to G9 have merged
into `next`. Issue #2073 tracks this plan, with an issue for each item.

| | What | Issue and pull request |
|---|---|---|
| G1 | The readability refactor of the dynamic record path | #2042, merged |
| G2 | The AES-256-GCM cipher moves into `vitaminc-aead` | #2044, merged |
| G3 | `vitaminc-normalize` moves into this repository | #2052, merged |
| G4 | Long test blocks move to `tests.rs` files | #2064, #2055, merged |
| G5 | The layout of `vitaminc-aead` | #2065, #2061, merged |
| G6 | The layout of the shared modules of `stack-encrypt` | #2066, #2062, merged |
| G7 | `vitaminc-prf` and `vitaminc-ore` move into this repository | #2067, #2057, merged. `cargo vet` needs three crates covered |
| G8 | `TextMatch` stores the empty filter for text that gives no token | #2068, #2054, merged |
| G9 | The prefix on `c` becomes `rc:1:`, and a reader accepts both prefixes | #2069, #2056: the reader, merged. The writer follows a release later |

**G2, the AES cipher.** `vitaminc-aead` gets the parts of `vitaminc-encrypt`
0.10 that this repository calls, behind an `aes` feature. The pull request
also makes these changes:

- The leaf format types become private to `vitaminc-aead`. The deprecated
  `Aad` and `AadPiece` names are removed.
- The AES backend no longer frees a copy of the plaintext without wiping
  it. A seal that fails wipes its buffer.
- A compiler flag chooses the RustCrypto backend for tests on a native
  target. A Cargo feature did this before. CI runs the workspace's tests
  with every feature on, so a feature would have changed the backend for
  every test.
- CI runs the tests of `vitaminc-aead` on `wasm32-wasip1`. That is the
  target of the Go guests.
- `aws-lc-rs` gets an audit in the `cargo vet` store, and the publisher of
  `aws-lc-sys` is trusted.

The cipher does not stay in `vitaminc-aead`. Its only caller outside tests
is `stack-encrypt`. For each leaf, `stack-encrypt` builds an `Aes256Cipher`
from that leaf's data key (`leaf_cipher`,
`packages/stack-encrypt/src/cipher.rs`). So `stack-encrypt` wraps a one-key
cipher inside a cipher of its own. Its own cipher picks a key for each
leaf.

Each new `Aes256Cipher` also seeds a random number generator from system
entropy, once for each leaf. Step 1.4 moves the cipher into `stack-encrypt`.

**G3, `vitaminc-normalize`.** The crate comes with its git history, at the
code of its 0.10.0 release, as `vitaminc-aead` did
(`docs/plans/2026-11-14-move-vitaminc-aead-into-the-stack.md`). The move
changes no library code. One test changes, because it read the Debug output
of an error that `vitaminc-aead` prints differently here.

The crate's own changes are not in this step. They follow from the
`vitaminc-aead` changes in the first pull request of step 1.4, so they go
there. Every user of the API that changes is in this repository.

#2052 also added the crate to the `cargo vet` and `cargo deny` store.

**G4 to G6, the layout.** Each is a move with no change in behaviour:

1. The long test blocks.
2. `vitaminc-aead`.
3. `error`, `context`, `value`, and `sealed`.
4. `cipher/`.
5. `index/`, renamed from `sem`.
6. `__private`, with the derive.

The rest of the layout comes with step 1.4: `encrypt/`, `decrypt/`,
`query/`, and `dynamic/plan/`.

**G7, the two crates of terms.** Equality terms are derived with
`vitaminc-prf`. The order term sink is in `vitaminc-ore`.

Both crates come with their git history, at the code of their 0.10.0
release, as G3 did. This repository uses both at 0.10.0 from crates.io
today (`Cargo.toml:172`). Both depend on `vitaminc-aead` and
`vitaminc-normalize`. Those two crates are already here.

The order schemes `clww-ore` and `ore-rs` come from `cipherstash/ore.rs`
and depend on both crates. So the `[patch.crates-io]` table of each
workspace that resolves them adds both, as it does for `vitaminc-normalize`.
The EQL timing generator pins `vitaminc-ore` at `=0.10.0`
(`packages/eql/tests/timing/ore_block_v2/ctgen/Cargo.toml:20`), so its
table changes too. The `cargo vet` and `cargo deny` store covers both
crates.

The move changes no library code. The changes to their sinks come with
step 1.4.

**G8, one rule for a match filter.** `TextMatch` stores text that gives no
token with the empty filter, as `TextSearch` and `TextSearchOre` do. The
three types then have one filter type, `BloomFilter`. The type
`SearchBloomFilter` is removed: it has not been in a release. A match query
of such text is still refused.

In EQL v4's SQL, `query_text_match` raises on an empty filter, as the
search query domains do.

G8 is the one groundwork item that changes a result. A Go program gets
`ErrTerm` today when it stores such text in a `TextMatch` field. After G8,
the value is stored.

## Phase 1: the record path

| Step | What | Depends on |
|---:|---|---|
| 1.1 | Go's plan carries match options (#2070, #2058) | Nothing |
| 1.2 | The tree codec takes any leaf (#2071, #2060) | Nothing |
| 1.3 | A term node, and a length on a passthrough node | #2003, 1.2 |
| 1.4 | One walk: declarations | The groundwork. A plan's declaration writes term nodes once 1.3 is in |
| 1.5 | A deserializer and a visitor in Go and TypeScript | #2003, 1.3 |
| 1.6 | The stored types in each language | 1.1, 1.5, and each type's check above |
| 1.7 | The resolver removed | 1.6 done for every EQL v4 type |
| 1.8 | The Go SDK without a generator | 1.6 |

PR #2003 moves vitaminc's two Go packages into this repository. Both are
public:

- `languages/golang/encrypt/frame` is the codec. It has
  `MarshalCipherText`, `UnmarshalCipherText`, and the storage profile.
- `languages/golang/encrypt/value` is the value types.

Every Go step here is written against `encrypt/frame`. Step 1.5 adds the
reader and the visitor to it. vitaminc's `vcencrypt` is to be deleted.
After that, nothing outside this repository reads the tree.

### 1.1 Go's plan carries match options

The match options decide the filter, and the tree does not record them. EQL
fixes its own: 3-grams, downcase, short words, `k` = 6, and `m` = 2048
(`packages/eql/crates/eql-bindings/src/encryption.rs:398`). A bare `"match"`
in a plan means `k` = 3 and `m` = 256. For the text "Ada Lovelace" that is
59 positions against 27. So the type that reads a filter must be the type
that asks for it.

Rust's plan accepts the options in an object form
(`packages/stack-encrypt/src/dynamic/record/plan.rs:1055`). Go's plan
cannot send them, for two reasons:

- Go has no option to give. `MatchOption` is an interface with no
  implementation, and `encrypt.Match` ignores its arguments
  (`languages/golang/encrypt/term.go:53` and `:63`).
- `Plan.Wire()` writes each output as a string
  (`languages/golang/internal/record/record.go:544`).

The step makes three changes:

- Go's public API defines the match options.
- Go's plan model keeps the options and writes the object form.
- The comment on `MatchOption` is corrected. The comment says the guest
  derives a query under the defaults only. The experiment showed that the
  query call uses the plan's options.

Issue #1673 proposes one analyzer pipeline in place of the fixed option
struct. This step sends whatever form the plan has when the step is built.

Done when a Go plan with EQL's options gives the filter Rust gives, under
one test seed, with no test-only call.

### 1.2 The tree codec takes any leaf

`encode_ciphertext` asks for `Leaf: AsRef<[u8]>`
(`packages/recipher-frame/src/transport.rs:200`). A `SealedValue` is a
struct of four fields. So the Go guest first copies the whole tree into one
whose leaves are byte strings (`map_leaves`,
`languages/golang/encrypt/guest/src/ops.rs:702`). The guest also works out
the encoded length a second time (`:743`).

| Part | Today | After |
|---|---|---|
| Leaf bound | `AsRef<[u8]>` | A trait with two methods: the leaf's length, and writing the leaf. Every `AsRef<[u8]>` type has the trait, so callers compile unchanged |
| `SealedValue` | Copied to bytes in a second tree | Writes its four fields into the output |
| Encoded length | Worked out again in the guest | Exported by the codec |
| Decode | Leaves as byte strings, then converted in a second step | The caller gives a function that reads each leaf |

A prototype exists. The codec's tests and the cipher module's tests pass
with the prototype, and the bytes are unchanged.

One part needs design. In the prototype, a leaf that the caller's function
refuses comes back as the codec's single error. The guest reports the leaf's
own error today (the `leaf` class in
`conformance/stack-encrypt/raw-frames-contract.md`). The real version needs
an error with two cases.

Done when the Go guest has no `map_leaves` and no length function of its
own, and the raw-frame conformance cases pass unchanged.

### 1.3 A term node, and a passthrough length

**The term node.** `CipherText<Leaf, P>`
(`packages/vitaminc-aead/src/container.rs:32`) has a new variant for a
term's bytes. In the transport codec a term is a new kind, `0x08`. That is
the next free kind. A `u32` length and the bytes follow the kind.

The node does not record what kind of term it is. The map key above the
node, such as `eq`, says that. This is the rule today (`IndexSpec::output_key`,
`packages/stack-encrypt/src/target/index.rs:127`).

What the node gives every reader:

- A term stops looking like plaintext. Today a term and a passthrough field
  are the same kind of node. Only a passthrough can contain plaintext.
- A reader can tell a term by its kind. Record decrypt does not change in
  this plan. It takes the `c` and `passthrough` outputs by the plan's keys
  today (`packages/stack-encrypt/src/dynamic/record.rs:381`).
- A reader takes a length and then the bytes.

A new kind of term needs no change to the codec in any language. The limit
is that nothing in the tree refuses a type that reads the wrong entry. The
stored types are generated from one catalog and compared with Rust's bytes.
That comparison is the check that catches a wrong read.

**The passthrough length.** A passthrough node is
the frame of its value, written as it is, with no length
(`packages/recipher-frame/src/transport.rs:16`). The frame format has 26
tags. A reader has to walk that format to find the end of the node.

Go can use its own value decoder for that once the codec is in
`encrypt/frame`. TypeScript has no frame decoder in the host language,
because values cross through Rust. A `u32` length before the frame lets any
language skip a passthrough node.

Changes:

- `vitaminc-aead`: the variant, and what each sink and reader does with it.
  Two parts need care:
  - A term is not a sealed leaf. Two rules count every node that is not a
    passthrough as sealed: `check_shape`
    (`packages/vitaminc-aead/src/seal.rs:293`) and `sealed_any`
    (`packages/vitaminc-aead/src/walk.rs:146`). Both have to leave out a
    term too. Otherwise a container of terms alone passes the rule that
    refuses a container with no sealed leaf.
  - `walk` (`packages/vitaminc-aead/src/walk.rs:162`) leaves a term node
    out. A term is an entry of a map. The sink is not given that entry.
    `walk` tells the sink a map's length first, so it counts the entries
    that are not terms. A term at the root, or as an element of a sequence,
    is refused as malformed.
- `recipher-frame`: the new kind and the length, in both directions. The
  encoder still refuses what the decoder would refuse.
- `stack-encrypt`: `shape_record` writes a term node in place of
  `bytes_node`. The Rust `Visitor` has a new method for a term's bytes,
  described below.
- `languages/golang/encrypt/frame/ciphertext.go`: the same two changes. The
  SDK's hand-written mapping reads the new node until step 1.5 replaces
  that mapping.
- `languages/typescript/packages/recipher-js/value-napi/src/ciphertext.rs`:
  `node_to_js` matches every variant of `CipherText` (`:193` to `:225`), so
  it has to handle the new one. The package's CI runs when `vitaminc-aead`
  changes.

**The Rust `Visitor`.** The visitor already has five methods that each take
a typed term: `equality`, `matching`, `ore`, `ope`, and `ore_block`
(`packages/stack-encrypt/src/target/transcode.rs:96`). The typed term
readers call those methods (`:194` to `:215`). Nothing in the tree calls
them, and they stay as they are.

The new method takes a term's bytes. Only the tree's reader calls it
(`:182`). The new method's default refuses, as the default of every other
method does.

This plan adds no conversion from a tree's bytes to a typed term. The types
that read a term from a tree are in Go and TypeScript. A Rust type that has
to read one needs that conversion first.

No stored data changes. The transport codec's own documentation says "This
encoding has no stability guarantee". The storage profile encodes values,
not trees.

Done when Rust and Go agree on the new bytes in the shared corpora, and
every existing record test passes with terms as term nodes.

### 1.4 One walk: declarations

Every target is declared with a `Declaration`
([A declaration](#a-declaration)). A record's plan builds one, and the
derive writes one. Encrypting a record is three steps: one walk of the
source into the declaration's sink, one key request, and one pass. The pass
seals the leaves and keys the terms.

**The pull requests.** Each one stacks on the one before it. Items 1 to
4 are built and merged into `next`. On 17 December 2026, the rest of the
step became a stack of twelve pull requests. "The order of the rest of the
step" below lists them.

1. **One walk for a value.** Built in PR #2090, merged.
   - The encrypt sink has no context.
   - A staged value is a `Node<Plaintext>`.
   - A tree is sealed and opened by closure.
   - `AsyncCipher` and the other APIs that the spike removed go here.
   - The AES-256-GCM cipher moves into `stack-encrypt` as crate-private
     functions. One seals a leaf under a key and an AAD. The other opens
     one. The backend is still chosen by the target, so there is no trait.
     `recipher-aead` loses its `aes` feature and its `aes` module.
   - The stored layout of a leaf moves with it. That is `LocalCipherText`,
     the writer, the reader, `WIRE_VERSION`, the AAD derivation `for_leaf`,
     and the nonce generator. The stored bytes do not change.
   - The nonce generator is seeded once for each call, not once for each
     leaf.
   - The JSON tree code (`packages/stack-encrypt/src/json/derive.rs`) moves to
     the new functions. Two tests outside `stack-encrypt` build an
     `Aes256Cipher` too: the EQL test `opaque_json_bytes.rs`, and the test
     crate of the recipher-js value bridge. Neither calls AES after this
     pull request. Both seal and open through Stack Encrypt, with the test
     key source of the `test-support` feature. A check of the bytes inside
     a leaf moves into the tests of `stack-encrypt`.
   - Before this pull request, `cargo deny` and `cargo vet` cover
     `stack-encrypt` (#1842). Otherwise aws-lc-rs, aws-lc-sys, and
     aes-gcm leave the only graph the two tools check, and the audits
     recorded in G2 apply to nothing.
   - The pull request changes the public API of `stack-encrypt`.
     `eql-bindings` names a `stack-encrypt` version, so that version reaches
     crates.io before `eql-bindings` is published with it.
2. **The trait and its adapters.** `Declaration`, `ciphertext()`,
   `passthrough()`, and the adapters, in `encrypt/`. The adapters are
   `path`, `partition`, and `bind`, with `given` and `label`. Today's
   combinators stay where they are. The caller's context is checked before
   the walk ([The order of the checks](#the-order-of-the-checks)). PR #2106,
   merged, has this step and the next one.
3. **Decrypt.** `DecryptFold` and `DecryptionDeclaration`, in `decrypt/`.
   The declaration that encrypted a value decrypts it. Each operation
   takes its own output, so an encrypted value with no term decrypts. The
   same pull request has one declaration as data: a ciphertext with its
   context. A typed value is built by a visitor, with no conversion
   adapter. See [A declaration](#a-declaration).
4. **The record.** `record()`, `field(name, declaration)`, and
   `passthrough(name)`. PR #2106, merged, has these three. Not built: a
   record in a record, and a record as data. `field(..)` as the giver of a
   context component is parked.
5. **Each index as a declaration:** its operation, and the operators it
   answers (`Answers`). A term joins a ciphertext with `index(..)`. The order is equality, order, match, and the JSON
   tree. A typed `JsonPlaintext` is handed to the JSON tree directly, as on
   `next`. It is not written to text. A map from a language binding is not
   turned into a frame first. See open questions 26 and 28.
   - The equality index is built in PR #2137, merged on 21 December 2026:
     `index(..)`, `equality()`, and `query::<Op>()`, on the traits of
     decision record 0009. See [A declaration](#a-declaration). The
     public `zip` is removed. Order, match, and the JSON tree follow, each
     in a pull request of its own.
   - The order indexes are built in PR #2158, merged on 23 December 2026:
     `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`, each returning
     an `OrderIndex` of its scheme and the type `T`. Each term
     is the term of the older index of the same scheme, byte for byte. A
     test compares them for each `Orderable` type, and a declaration
     derives the frozen order terms of `stored_rows_v1.json`. A
     declaration takes one order index. Two order indexes give one
     compile error. A declaration takes the equality index beside an
     order index of text only. For any other type, `op::Eq` is answered
     by the order index: see the rule in "A declaration".
   - An order index names the type of its value, because the term
     depends on it. The compiler checks the value at the top of a call:
     it must be a `T` or a reference to one, so an `Option` does not
     compile. An integer literal takes the type `T`. The compiler does
     not check a field of a record or an element of a sequence. There,
     the scalar is converted to `T`, as a record plan converts a value to
     the type of its field. A scalar that does not convert is refused
     with `Reason::FieldType`. A null has no order term, so the index
     writes none. The ciphertext still seals the null.
   - `IndexQuery` takes every operator of an exact index, with the
     index's `Supports` impl as its bound. The query calls `prepare`, and
     builds no `Label`, as for `op::Eq`. `query::<op::Lt>()`, `Lte`,
     `Gt`, and `Gte` take one value. A query of `op::Between` takes a pair
     of bounds of one type. It writes "the same map, with a sequence of
     two terms" (Phase 2.1). The two terms are the bounds of the older
     `RangeQuery`, in its order. See open question 48.
   - The match index is built in PR #2161, merged on 24 December 2026:
     `matching()`, a `MatchIndex` of 3-grams with no token filter. Its
     methods set the options: `with_tokenizer`, `with_filter` (with
     `downcase()` or `short_words()`), `with_bloom_filter`, and
     `with_expected_tokens`. A query is made from its declaration, so a
     stored term and its query share their options. The terms are the
     terms of the older index, byte for byte. A declaration derives the
     frozen match terms of `stored_rows_v1.json`. A declaration of text
     takes the equality index, one order index, and the match index.
   - The match index takes text only. The sink tokenizes the text, so a
     refusal comes before any key is requested. A null has no
     match terms. A query of `op::Matches` sends the filter of the older
     query: its term is not the stored term. `with_result_verifier` gives
     the `MatchVerifier` that checks a decrypted row.
   - The JSON tree is built in PR #2163, merged on 24 December 2026: the
     operation `json_tree()`, for encryption and decryption. Its declaration type is
     `index::json::JsonTree`, with the methods `ordered(paths)` and
     `unsealed_root()`. It is not an index beside a ciphertext, so it
     takes no index. The output of `json_tree()` is the whole stored JSON
     tree under `json`, then an entry for each label of its context. A
     test under a cipher with a fixed seed shows that
     it is the tree of the older code.
   - The queries of the JSON tree are built in PR #2166, merged
     on 24 December 2026. `query::<Op>()` on `json_tree()` gives a
     `JsonTreeQuery<Op>`, for `op::Contains`, `op::ContainedBy`, and
     `op::AtPath` of `op::Eq`, `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, or
     `op::Between`. A path and `()` ask for a JSON `null`. Each query sends
     the bytes of the older query of a document field.
   - A `serde_json::Value` or a `JsonPlaintext` given to the call is read
     in place. A struct or a map at the top of a call is in `AsJson`. A
     `JsonPlaintext` in a field of a record reaches the sink as its JSON
     text. The sink parses the text once, and the text is wiped.
   - A struct and a map from a language binding are walked into the
     document. The sink refuses a scalar that JSON has no kind for (open
     question 27). An absent value at the root stores no document, as the
     older code does. A document decrypts into a `serde_json::Value`, a
     `JsonPlaintext`, or its JSON text.
6. **The targets.** The built-in targets and the targets of
   `eql-bindings` return a declaration from `EncryptTarget<S>`.
   - Changed on 24 December 2026: the decision on the path of an EQL
     value, in [The design](#the-design), changes this step. How the step
     changes is not decided yet.
7. **The derive** writes a struct's record: `record()`, with a named
   field for each field of the struct. The plaintext struct has
   `#[derive(Encrypt)]`. A derived newtype has the shape of its inner type:
   built in PR #2127, before this one.
8. **The plan** is the serialized form of a declaration. The dynamic
   record path encrypts, decrypts, and queries through it. This step may
   take two or three pull requests.
   - Decided on 17 December 2026: a plan field with no type takes a scalar
     or a null only. The null rule of the plan applies to any declaration
     in a field.
9. **Removals and clean-ups.**
   - Today's combinators are deleted.
   - `encrypt_tree` and `decrypt_tree` are removed, and `run_decryption`
     becomes private.
   - The root has its 29 names.
   - The smaller clean-ups: the `CipherText` alias, the `E` parameter,
     `KnownLogical`, and `UnknownLogicalId`.
   - `decrypt_through` and `open_opaque`, merged if they are one function.
   - The first decision record of `recipher-aead`, and the changelogs.

**The sink traits.** The change in
[The shape of a value](#a-declaration) comes after PR #2106, and before
step 5. It changes `recipher-aead` and every crate that has a sink or a
value type. Each index of step 5 adds a sink, so the change is smaller
before that step. It has four parts:

1. **A spike in the tree.** Done on 15 December 2026, as a model beside
   the real traits. [The shape of a value](#a-declaration) has what it
   found.
2. **The change with no change of behaviour.** The traits and every impl
   change, in the root workspace and in the detached workspaces. Every
   sink takes what it took before, through `Checked<S, Shape>`. No stored
   byte changes, and no conformance corpus changes. This part is PR #2114,
   merged, on top of PR #2106. It changed about 190 impls of `Encrypt` or
   `EncryptRef` that are written by hand, and about 115 of a sink trait.
   A type with `#[derive(Encrypt)]` changed with the derive.
3. **The guarantees.** This part is two pull requests:
   - **The value at the top of a call.** `Encrypts<V>` and `Decrypts<T>`
     are added, with a compile test and a message for each rule. The sink
     of a record takes a map only. This is PR #2115, merged, on top of
     PR #2114. It changes no stored byte. The sink of `ciphertext()` is
     not changed in it. So a ciphertext that is a field of a record, or
     that is in the data form, still seals a struct or a list as a tree.
   - **The sink of `ciphertext()`, and a sequence.** The sink of
     `ciphertext()` takes a scalar or a null only, and
     `sequence().each(declaration)` is added. The two go together. A
     ciphertext that refuses a list leaves a list with no declaration,
     until a sequence exists. This is PR #2116, merged, on top of
     PR #2115.
4. **The clean-up.** What the split makes redundant is removed. Built in
   PR #2129, merged on 20 December 2026.
   - `ScalarOrNull` is sealed, through a private supertrait. A compile
     test has the message for an impl in another crate. `Scalar`,
     `EncryptMap`, and `EncryptSeq` stay open.
   - The first decision record of `recipher-aead` has an amendment of
     18 December 2026. It shows the traits of each shape. The old text
     stays.
   - No sink lost a method. Three sinks implement the trait of a shape
     only to refuse that shape. Each takes a set of shapes that no marker
     of `Checked<S, Shape>` names, so each keeps its methods. Dan decided
     on 18 December 2026 to add no marker for them. A marker would be a
     new public name in `recipher-aead`, with no user but these three
     sinks. The three sinks:
     - `Slot` reads the value of a label in `stack-encrypt`. `Slot` takes
       a scalar and a sequence. The scalar is text, bytes, or an integer.
       `Slot` refuses a null, a map, and a passthrough. So a label has no
       null value. `Slot::null` hands the null to `scalar`, and `scalar`
       refuses it.
     - `ValueSink` in `stack-guest-abi` and `JsonText` in the value bridge
       of `recipher-js` take every shape except a passthrough.
   - The checks of `DEPTH` on each `Scalar` type stay. The compiler does
     not check that the `DEPTH` of a hand-written impl agrees with its
     shape.
   - The docs of `Sink` say that a sink of one shape implements the trait
     of that shape only. The changelog entry of the split says the same.

Each part writes its own entries under `[Unreleased]` in the changelogs
of the crates that it changes. Part 2 wrote entries for `recipher-aead`,
`recipher-derive`, `recipher-frame`, `recipher-normalize`, and
`stack-encrypt`. Part 2 wrote no entry for `vitaminc-ore`, because its
changelog has no `[Unreleased]` section. `stack-guest-abi` has no
changelog.

Part 2 is large and changes no behaviour. Part 3 is small and changes
behaviour.

**The order of the rest of the step.** Decided on 17 December 2026. The
rest of step 1.4 is a stack of pull requests on top of `next`, with one
issue for each. Each issue is a sub-issue of #2085:

| | What | Done |
|---:|---|---|
| 1 | `Seq`, a wrapper type that makes an iterator a sequence (#2123) | Merged on 19 December 2026, in PR #2124 |
| 2 | Docs: this document gets the decisions of 17 December 2026 (#2125) | Merged on 19 December 2026, in PR #2126 |
| 3 | A derived newtype has the shape of its inner type (#2012) | Merged on 20 December 2026, in PR #2127 |
| 4 | The clean-up of the sink traits, with the seal of `ScalarOrNull` (#2128) | Merged on 20 December 2026, in PR #2129 |
| 5 | Labels: the compiler refuses a label whose value has no stored form, and a record refuses copies of one label that differ (#2130) | Merged on 20 December 2026, in PR #2131 |
| 6 | A path segment is any text that is not empty (#2132), with no control character and no whitespace at its start or end (decided on 20 December 2026). The pull request separates the two uses of the rule of `Label::check_segment`: the check of a path segment, and how the key descriptor prints text. The check of a path segment stops applying the rule: in `context/path.rs`, in the data form (`dynamic/declaration/path.rs`), and in `segment!` (its copy of the rule is in the derive crate). Both apply the rule of 20 December 2026 instead. EQL's `Identifier::for_column` refuses a name longer than 63 bytes. `Descriptor::is_plain`, the view of the contexts, `Label`, `label_segments.json`, and the attributes of the older derive keep the rule. So no descriptor changes for a context that is accepted today | Merged on 21 December 2026, in PR #2133 |
| 7 | A declaration as data takes an integer of every width (#2134) | Merged on 21 December 2026, in PR #2135 |
| 8 | Each index as a declaration, joined with `index(..)`: item 5 of the list above (#2136, #2138, #2160, #2162) | The equality index merged on 21 December 2026, in PR #2137. The order indexes merged on 23 December 2026, in PR #2158. The match index merged on 24 December 2026, in PR #2161. The JSON tree merged on 24 December 2026: its encrypt and decrypt in PR #2163, and its queries in PR #2166 |
| 9 | The targets, and the derives: items 6 and 7 of the list above | PR #2168 (issue #2164) built a path from the caller. PR #2172 (issue #2171) built a declaration for each built-in target on top of it. Both were closed on 24 December 2026, without merging. Their issues were closed as not planned. The decision of 24 December 2026 means that an EQL value does not take its path that way |
| 10 | The plan as data: item 8 of the list above | No |
| 11 | The older code and the Go module move to the declaration, and the removals: item 9 of the list above | No |
| 12 | The checks that no pull request has run yet: mutation tests on the changed lines, the Kani proofs, and Miri | No |

**What a plan's declaration needs beyond the spike:**

| Piece | Today | In a declaration |
|---|---|---|
| Equality terms | `normalized(value)` alone, for one scalar (`packages/stack-encrypt/src/index/mod.rs`) | `equality()`. Built (#2136): its sink keeps the normalized scalar, and its fold derives the term through the same PRF |
| Order terms | `order_terms(target, value)` alone (`sem/mod.rs:1935`) | An operation with the sink `Terms::by(Order::new(target))`. Built (#2138): `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`. The sink takes the target of the declared type `T`, converts the scalar to it, and keeps the order encoding. The fold derives the term through the scheme of the index |
| Match terms | No sink. `MatchTerms` takes text | `matching()`. Built (#2160): its sink tokenizes the text and stores the tokens in a wrapper that wipes them. The fold derives the terms from the tokens |
| A query term that is not the stored term | The index's `query_operation` | The `Query` type of `Supports<Op, In>`. The bound of `query::<Op>()` names that type. For `Eq` and the orderings the query sends the stored term, and calls no `Supports::query` (#2136, #2138). `between` sends the stored terms of its two bounds (#2138). The match query sends the filter of the tokens of its query, and `with_result_verifier` gives its `MatchVerifier` (#2160) |
| The declared type | `check_field` reads the whole value and converts it before sealing | A sink in front of the others |
| Key descriptors | One descriptor for every key in a tree (`packages/stack-encrypt/src/target/core.rs:105`, and `:161` on open) | A descriptor for each field. The spike has it. The ZeroKMS protocol already takes one for each key (`packages/stack-kms/src/payload.rs:7`) |
| Nulls, and a field with no entry | Handled for each field | A rule of the field's declaration. A null list is an omitted field: a field with no stored value. `sequence()` takes no null. Decided on 17 December 2026 |
| A field whose value is a list or a map | Stored as one tree under one `c` | A list is `sequence().each(..)`. A map or a struct is a record in a record, and is refused until that is built. A plan field with no type takes a scalar or a null only. Decided on 17 December 2026 |
| A batch | A sequence of records | A declaration for a sequence, with each row its own root |
| A plan's scopes and bindings | In the context of each field | Partitions and binds of the declaration. The caller gives each `given` value with the call. A scope or a binding was a bare value, and a partition or a bind is a pair with its name. So a record sealed under a scope or a binding does not open under the declaration. How that data moves is not decided: see "Older encrypted data" in [A declaration](#a-declaration) |
| The kinds of error | A refusal names its field and its reason | The walk's errors have to keep both. The spike has one error |

Two parts stay as they are and join the record's one key request:

- **The JSON tree's own walk.** It derives selectors and tokens under the
  index key (`packages/stack-encrypt/src/json/derive.rs:848`), so it needs
  the keyset. It runs in the finishing step of `json_tree()`, over the
  document that the sink staged.
- **A field that names a stored type**, until step 1.7 removes the
  resolver.

Removed from the dynamic record path: `into_raw_fields`, `lift`,
`FieldShape`, the hand-building in `shape_record`, `compose`, and
`FieldValues`.

Every one of these pull requests:

- keeps stored bytes unchanged. The fixture tests, and the Go tests that
  open records sealed before the change, pass unchanged. There are two
  exceptions, as the table above says:
  - A record whose plan has a scope or a binding. Its context changes when
    its plan becomes a declaration.
  - A plan field whose value is a list or a map. The cases `tags` and
    `prefs` of `packages/stack-encrypt/tests/fixtures/stored_rows_v1.json`
    change when the plan becomes a declaration. Decided on 17 December
    2026;
- runs the full check list, not only the tests. The list is `cargo fmt`,
  clippy, doc examples, and rustdoc. The list also has the Go guests with
  `go test`, the EQL crates, the fuzz builds, and mutation testing on the
  changed lines;
- runs the AES tests on both backends.

Done when:

- the record conformance suites pass with their expected files unchanged;
- a record sealed before the change opens after it, and the reverse. A
  record whose plan has a scope or a binding does not, until the move of
  older data is decided. Nor does a record with a plan field whose value
  is a list or a map;
- the tests that count key requests still count one for a batch;
- no field's value is copied into a frame of its own;
- a value with an index is walked once. A child of a container with a type
  parameter, under a `Tee`, is walked twice. That cost was measured, and it
  is within the noise;
- a stored value that keeps only its ciphertext decrypts;
- a declaration lists its contexts without a run, as `contexts()` does
  today;
- a declaration in Rust and the same declaration as data give the same
  context, the same outputs, and the same errors;
- a plaintext given by value is wiped, also when the call is refused;
- a context that is refused is refused before the plaintext is walked,
  unless the context is read from a field of the record. An empty value
  from the caller does not compile. Two refusals of a value from the
  caller still come after the walk, and are open: a context that is too
  long for a key descriptor, and a label with no form in a frame. See
  [The order of the checks](#the-order-of-the-checks).
  - Replaced on 17 December 2026: a label with no stored form does not
    compile. Only a context that is too long for a key descriptor is
    refused after the walk, until #1566;
- every target has one declaration, and nothing uses `Encryption` or
  `Decryption`;
- in a record of several fields, a leaf moved to another field's position
  does not open;
- a field sealed under one descriptor or lock context does not open under
  another.

The last two are refusals. Without them, a field sealed and opened under the
wrong field's context passes every other item on the list.

### 1.5 A deserializer and a visitor in Go and TypeScript

Each language gets one reader of the tree's transport bytes. The reader
calls a visitor and builds no tree of its own.

The visitor has one method for each of the seven kinds of node. The kinds
are a sealed leaf, a sequence, a map, the two empty markers, a passthrough,
and a term. A type embeds a default that refuses every kind, and writes only
the methods for the shapes it stores.

A visitor reads a map's entries in order. The reader skips an entry that the
visitor does not read. The reader refuses a repeated key.

| | Go | TypeScript |
|---|---|---|
| Where | `languages/golang/encrypt/frame`, the public package of the codec | `languages/typescript/packages/recipher-js/src`, in TypeScript |
| Who can use it | Any Go module: the SDK, `encrypt/eql`, and a type that is written outside this repository | The package and the EQL extension |
| Failures | Two errors: malformed bytes, and a shape the type does not store | The same two, as a result value. Nothing throws |
| The way back | #2003 has the function. See the names below | A small encoder, for the tree a decrypt sends |

**Names.** Each part has one name in every language. Each language writes
the name in its own style. Rust has every part today but the method for a
term node, so Rust's words are used
(`packages/stack-encrypt/src/target/transcode.rs:36` to `:156`, and
`packages/recipher-frame/src/transport.rs:198` and `:261`). The Go names,
the TypeScript names, and the name `term` are proposed.

| Part | Rust | Go | TypeScript |
|---|---|---|---|
| The interface that a type implements | `Visitor` | `Visitor` | `Visitor` |
| The methods for the six kinds of node that exist today | `sealed`, `sequence`, `map`, `empty_sequence`, `empty_map`, `passthrough` | `Sealed`, `Sequence`, `Map`, `EmptySequence`, `EmptyMap`, `Passthrough` | `sealed`, `sequence`, `map`, `emptySequence`, `emptyMap`, `passthrough` |
| The method for a term node (new in step 1.3) | `term` | `Term` | `term` |
| The elements of a sequence | `SequenceReader` | `SequenceReader` | `SequenceReader` |
| The entries of a map | `MapReader` | `MapReader` | `MapReader` |
| From bytes to a visitor | `decode_ciphertext` | `DecodeCipherText` | `decodeCipherText` |
| From a tree to bytes (the way back) | `encode_ciphertext` | `EncodeCipherText` | `encodeCipherText` |

The names in the experiment and in #2003 differ from these in three places:

- The experiment named the two readers `SeqAccess` and `MapAccess`, in Go
  and in TypeScript.
- #2003 names Go's two functions `MarshalCipherText` and
  `UnmarshalCipherText`.
- The experiment named the TypeScript functions `decode` and `encode`.

The names of the two errors are not in the table. The naming of errors is
a separate piece of work.

**Go's reader and visitor are public.** A stored type implements the
visitor, so the visitor is the interface that a new type is written
against. `encrypt/eql` is the first package to use it. Other packages are
likely to use it later.

- **Why `encrypt/frame`.** The codec for the tree is in that public
  package. With the reader beside the codec, one package reads the tree.
  The experiment had a package of its own, `encrypt/transcode`. A second
  package is not needed.
- **Why not an `internal` package.** Go lets only code inside
  `languages/golang` import a package under `languages/golang/internal`.
  `encrypt/eql` is inside. A type in another module is not.
- **Why not `gensupport`.** That package is for code that `stashgen` writes.
  The package's documentation says that a program never imports it
  (`languages/golang/encrypt/gensupport/gensupport.go:3`).
- **No internal type in an exported name.** A type outside the module has to
  name everything that the visitor's methods take. `encrypt/frame` imports
  the standard library and `encrypt/value` alone.
- **The cost.** The visitor becomes public API of the Go module. A new kind
  of node adds a method to the interface. So the interface has one
  unexported method that only the default has. Every type then has to
  embed the default. A new kind of node breaks no type: the default
  refuses it. gRPC's Go code does the same.

**TypeScript needs the tree first.** Today the package gives TypeScript one
opaque `Ciphertext`, for a single value
(`languages/typescript/packages/recipher-js/crate/src/ciphertext.rs:34`). No
call returns a record's tree.

So the TypeScript half of this step starts with two native calls:

- one that returns a record's tree as transport bytes;
- one that takes a tree back, for decrypt.

PR #1776 adds records to the package in another form, through
`dynamic::Planned`, with each result built in Rust. That PR closes without
merging. TypeScript records are built on the tree from the start.

Rules for both:

- **One parser for each language.** Outside tests, Go decodes the tree in
  one place (`languages/golang/encrypt/records.go:94`, through a wrapper).
  After #2003, the function that call reaches is `UnmarshalCipherText` in
  `encrypt/frame`. That function becomes a visitor on the new reader, or it
  is removed when the caller moves.
- **Hostile input.** The bytes come from the guest. Both directions are
  still treated as input an attacker can reach, as the Rust codec treats
  them. The reader refuses every truncation, a repeated key, a tree deeper
  than `MAX_DEPTH`, an unknown kind, and bytes left over.
- **No plaintext in an error.** An error names the failure. An error never
  contains a value or the kind of a decrypted value.
- **TypeScript runs everywhere the SDK does.** The reader is plain
  TypeScript, so the native build and the wasm build share it. The reader
  does not use Node's `Buffer`.

Done when the three codecs pass one shared corpus of trees and refused
inputs, and the Go and TypeScript readers are fuzzed.

### 1.6 Stored types in each language

`eql-codegen` already writes Go's EQL types from the catalog
(`languages/golang/encrypt/eql/eql_gen.go`). For each language and each
type, `eql-codegen` now also writes:

- the outputs the type asks for, with their options;
- the visitor that builds the stored value;
- the function that returns the sealed leaf;
- the query types. In this step a query type is a function of a term's
  bytes, because a query still comes back as a `QueryTerm`. Phase 2 makes it
  a visitor.

A small hand-written part in each language has what every type shares:

- the base64 of `c`, and its prefix. The prefix comes from the EQL catalog
  that `eql-codegen` reads. A reader accepts both prefixes (G9);
- the hex of an equality term;
- the list of positions in a match filter. A match term is its positions as
  little-endian `u16` values
  (`packages/stack-encrypt/src/sem/mod.rs:933`).

One rule moves to the host type, because the guest no longer has the type:

- **The stored `i`.** On decrypt, the host type checks the stored `i`
  against the plan's label, and refuses a value whose `i` differs. See
  [The design](#the-design).

Empty match text needs no rule in the host type. After G8, every match type
stores it with an empty filter. A plain plan returns the same.

Rust's own types in `eql-bindings` stay. Rust programs use them, and they
are the reference. A conformance suite compares each language's value with
Rust's, for every type, under the test key source. The suite compares `c` by
opening it.

The order of work is the scalar text types, the order types, `TextSearch`,
then the JSON search types. The experiment covered two of the scalar text
types.

**No list of types to ask for.** Today the list of EQL types comes from
the resolver (`packages/stack-encrypt/src/dynamic/target.rs:563`). Go's
`Checker.Targets` asks the guest for the list
(`languages/golang/encrypt/checker.go:73`), and `stashgen` reads it from
there (`languages/golang/stashgen/engine.go:102`).

After step 1.7, no resolver answers, and nothing needs one. The EQL package
of each language has every concrete type that EQL defines, each with its
visitor. A program names a type by using it. Step 1.8 says how a Go program
does that.

A type is done when its generated Go and TypeScript types pass the
conformance suite. The step is done when every type whose check passed is
done.

### 1.7 The resolver removed

This step starts when step 1.6 is done for every EQL v4 type.

Removed from `stack-encrypt`:

- `TargetResolver`, the second form of every dynamic entry point, and
  `Verb::Target`. That is about 730 lines of
  `packages/stack-encrypt/src/dynamic/target.rs`.
- The `resolver` parameter of `field_operators`, `check_query`,
  `query_term`, `verify`, and `target_limit`
  (`packages/stack-encrypt/src/dynamic/query.rs:534`, `:815`, `:1093`,
  `:1196`, and `:1248`). The branch of `target_limit` for an EQL type's
  match options is removed too.
- The record's `eql` output key (`EQL_KEY`,
  `packages/stack-encrypt/src/dynamic/record/plan.rs:25`), and the refusal
  `NoEqlNode`.
- The `"eql"` form of a query's answer (`query.rs:392`), and the SQL domain
  in the answer. Both exist because a resolver returns finished EQL JSON.

Issue #2033 asks for the `eql` key, the refusal, and the query form to be
renamed. This step removes all three. Under this plan the TypeScript SDK
never reads the `eql` key, because its types ask for plain outputs.

Two mentions of EQL stay in `stack-encrypt`. This plan does not change them,
and #2033 says to leave both:

- The JSON query operands. They serialize to EQL's `eql_v4.query_json_*`
  forms (`packages/stack-encrypt/src/json/query.rs:403` and `:434`). Open
  question 31 asks whether the JSON scheme moves to EQL. That move would
  remove this mention too.
- The module `eql_simulator` (`packages/stack-encrypt/src/lib.rs:739`), a
  test copy of EQL's read functions.

Removed elsewhere:

- The resolver files of `eql-bindings`, about 2,300 lines: `resolver.rs`,
  `targets.rs`, and `query.rs` under `src/encryption/`. Two of them are
  public modules. See "What this changes elsewhere".
- The Go guest built with the EQL types, and its test build. A Go release
  then carries three guests, not five.

Done when all of these are true:

- every EQL v4 type has a generated type in Go and TypeScript that passes
  the conformance suite;
- the Go PostgreSQL tests pass on one guest;
- `stack-encrypt` builds with no resolver.

### 1.8 The Go SDK without a generator

Today a Go program tags a struct and runs `stashgen`. For one test struct
of 12 sealed fields, the generator writes about 360 lines
(`languages/golang/encrypt/internal/testusers/profile_stash.go`). They are
a stored struct, two functions, and a value with the query methods.

A generator cannot tag a struct that another tool writes. PR #1716 is a
second generator, of 11,213 lines, for a program that uses sqlc. Its
description says: "there is no struct for stashgen to tag". Issue #1307
asks for the same thing for protobuf messages.

**The design.** A stored struct is written in Go. Each sealed field has an
EQL type from the EQL package, and that type says how the field is
encrypted:

```go
type User struct {
    ID    int64
    Email string
    Age   int32
}

// What the database library reads and writes. sqlc can write it.
type UserRow struct {
    ID    int64
    Email eql.TextEq
    Age   eql.IntegerOrd
}

var rows []UserRow
err := cipher.Encrypt(ctx, users, &rows) // one key request
err = cipher.Decrypt(ctx, rows, &users)
```

The SDK reads the two structs' fields while the program runs, with Go's
reflection. `encoding/json` works the same way.

A value that changes with the caller, such as a tenant, is given with
`cipher.Scope(..)` or `cipher.Bind(..)`, as today
(`languages/golang/encrypt/cipher.go:70`). Since 8 December 2026, the
word for a scope is "partition". The Go names are not decided.

**The stage of each check.** Go cannot compare the fields of two structs
when it compiles. So these mistakes are found when the code runs:

- a plaintext field of the wrong type for its EQL type;
- a field that one struct has and the other lacks. A plaintext field with
  no stored field is refused, so a value is never dropped.

A check function finds them earlier. A program calls it in a test or at
startup, for each pair of structs.

**The compiler's checks, as an option.** A stored struct
can have one method that says how it is sealed from its plaintext struct.
The developer writes it, with one line for each field:

```go
func (r *UserRow) SealFrom(u User, s *eql.Sealer) {
    r.ID = u.ID
    s.TextEq(&r.Email, u.Email)
    s.IntegerOrd(&r.Age, u.Age)
}

rows, err := encrypt.Encrypt[UserRow](ctx, cipher, users)
```

The compiler then refuses a field of the wrong type, and a struct that is
not sealed from the one given. This form is a function, because a Go method
cannot have a type parameter. `encoding/json` has the same pair: reflection
by default, and `json.Marshaler` for a type that writes its own.

**What was checked.** Three small sketches compiled and ran on Go 1.26.10:
one with reflection, one with the method, and one that lists each column.
None of them encrypts. Each shows the shape of a call and which mistakes
the compiler finds.

**The trial.** Before the SDK changes, the design is built for `TextEq` and
`TextMatch`, the two types of the experiment. It is run with a program that
uses sqlc, and compared with PR #1716.

**Not designed yet.** See the open questions:

- where a stored struct declares its context, and each field's identity;
- how a query names a column, with no generated value to call;
- nulls, a record whose context is one of its fields, a struct sealed as
  one value, and a JSON document with declared paths;
- what happens to `stashgen` and to programs that use it today.

Done when a Go program encrypts, decrypts, and queries with no generated
code, and the trial with sqlc passes.

## Phase 2: queries

| Step | What |
|---:|---|
| 2.1 | The dynamic query path returns a `StackCipherText` |
| 2.2 | Query types read it with a visitor, in each language |
| 2.3 | `QueryTerm` and each SDK's second reader are removed |
| 2.4 | The JSON scheme moves to EQL, if the JSON check allows it |

Phase 2 needs steps 1.3, 1.5, and 1.7. After step 1.7 no resolver builds a
query, so the answer has one form to change. Phase 2 does not need step
1.4. Step 1.4 changes how a query term is derived: from the field's own
declaration. Phase 2 changes the form the answer crosses in.

### 2.1 The dynamic query path returns a tree

`dynamic::query_term`
(`packages/stack-encrypt/src/dynamic/query.rs:1093`) returns a tree of
terms. A query has no sealed leaf, so its tree is term nodes, maps, and
sequences.

| Today's operand | As a tree |
|---|---|
| One term | A map with one entry: the index's key, and a term |
| A range, `lo` and `hi` | The same map, with a sequence of two terms |
| Text, and a list of text (the JSON operators) | Not settled. See the open questions |

The operator, the fidelity, and the index leave the answer. All three describe
the plan, not one query. An SDK already asks for them in a separate call,
`field_operators`. Go parses that answer in `parseOperators`
(`languages/golang/encrypt/checker.go:295`). The SQL domain and the `eql`
encoding left the answer in step 1.7, with the resolver.

The form allows a query far larger than today's. A query of 131,072 tokens
was built by hand and read in TypeScript in two forms:

| Form | Size | Time to read |
|---|---:|---:|
| One node for each token | 1.84 MB | 40 ms |
| One term that contains every token | 1.05 MB | 0.3 ms |

Both forms pass through the same deserializer. Which form an index uses is a
choice for that index's design, not for this plan.

### 2.2 Query types read it with a visitor

A query type is a visitor, as a stored type is. In Rust a query type is
already a target: `TextEqQuery` derives `EncryptTarget`
(`packages/eql/crates/eql-bindings/src/v4/text.rs:457`). Step 1.6 generated
each query type as a function of a term's bytes. `eql-codegen` now writes
each one as a visitor. Two checks that use today's answer stay as calls:
`target_limit` and `verify`.

### 2.3 The fixed shapes are removed

Removed:

- `QueryTerm`;
- `Operand` and its four shapes;
- Go's `parseQueryTerm`;
- the generated code that takes only a term's bytes
  (`languages/golang/encrypt/gensupport/field.go:121`).

**No deprecated `QueryTerm` in Go.** A deprecated form, built from the new
tree, was considered for Go. It would have kept an old generated file
compiling. Step 1.8 has no generated files, so Go's `QueryTerm` is removed
with no deprecated form, as Rust's is. These facts were weighed:

- A program cannot call `Cipher.QueryTerm` itself. The method takes a plan
  type from an `internal` package
  (`languages/golang/encrypt/query.go:153`).
- A generated file calls `Term`, `Range`, and `NullTerm` in `gensupport`
  (`languages/golang/encrypt/gensupport/field.go:121`, `:131`, and `:143`).
  Each returns a term's bytes.
- A generated file names the version of its layout
  (`languages/golang/encrypt/gensupport/gensupport.go:35`). A file from
  another layout does not compile.

Removing `QueryTerm` is not a small change. `QueryTerm` and its operand are
public. Outside tests, 12 Rust source files name `QueryTerm` today: seven in
`stack-encrypt`, two in `eql-bindings`, and three in the Go guest.
`packages/eql/crates/eql-codegen/src/targets.rs` names it too, and so do six
files of the Go SDK. Three conformance suites read the operand.

Done when each SDK has one reader for records and queries, and the query
conformance suites pass on the new form.

### 2.4 The JSON scheme moves to EQL (possible)

This step is a possibility. It happens only if the standard declarations of
`stack-encrypt` can declare a JSON document: each node as a term with a
sealed leaf beside it. The JSON check finds that out
([The JSON check](#the-json-check)).

Today the scheme is in `packages/stack-encrypt/src/json/`: the JSON tree,
the stored document, and the query terms. Each entry of a stored document
has a ciphertext of its own
(`packages/eql/crates/eql-bindings/src/v4/json_tree.rs:125`). Its selectors
and tokens are derived under the index key
(`packages/stack-encrypt/src/json/derive.rs:848`).

What moves to EQL:

- the JSON tree and its options;
- the stored document and the JSON query terms, with their EQL forms;
- `eql_simulator`, the test copy of EQL's read functions.

What the move gives:

- `stack-encrypt` names no EQL JSON query form. Step 1.7 leaves two
  mentions of EQL in `stack-encrypt`, and this step removes both.
- The JSON type is built in Go and TypeScript in the same way as every
  other stored type.

What the move costs: the scheme's leakage design would be in EQL. That
design includes the selectors and the order of entries. The other indexes
stay in `stack-encrypt`, so a review of the indexes reads two places.

Done when `stack-encrypt` has no `json` module, and the JSON conformance
suites and the PostgreSQL tests pass unchanged.

## What does not change

- **Stored bytes of the EQL types.** The sealed leaf, every EQL value, every
  term's bytes, and the prefix on `c`. A change to the stored bytes of an
  EQL type is a defect. Only the EQL types constrain compatibility: one
  customer uses this code, and only through EQL. #2085 lists the planned
  exceptions: a scope or a bind, in a plan or a derived record, and a plan
  field whose value is a list or a map.
- **Where the security is.** Rust does the sealing, the term derivation,
  and the context binding. A host type formats bytes that Rust gave it.
- **The number of key requests.** A call makes one, for any number of rows
  and fields.
- **What a stored value authenticates.** A map's membership and a
  sequence's order are still not bound. A passthrough field is still not
  authenticated.
- **How a Rust target is written.** The `eql-bindings` types stay. Their
  paths change with the layout. The derive writes a declaration after step
  1.4, item 7 (#2079).

## Checks that must move with the code

| Check | Step | What happens |
|---|---|---|
| `conformance/stack-encrypt/v1/record-raw-frames-v1.cases.json` | 1.3 | Its cases are transport bytes, so they are regenerated |
| The `ciphertext_malformed` section of `conformance/recipher-aead/value-conformance.json` | 1.3 | Has new cases for the new kind and the length |
| Go's `FuzzUnmarshalCipherText` and its seeds, which #2003 adds | 1.3, 1.5 | Covers the new reader |
| The record suites' expected files | 1.4 | Must not change |
| The tests that count key requests | 1.4 | Must not change |
| A shared corpus of trees and refused inputs | 1.5 | New. Run by Rust, Go, and TypeScript |
| Refusal tests for one field of a record of several fields | 1.4 | New: a leaf under another field's root, and a wrong descriptor or lock context |
| A stored-type conformance suite against Rust | 1.6 | New. It covers the two refusals that move to the host type |
| A drift check for the generated TypeScript types | 1.6 | New, like `types:check` for Go (`.github/workflows/test-eql.yml:768`) |
| `scripts/__tests__/go-release-artifact.test.mjs` | 1.7 | It expects five guests (`:166`). The number becomes three |
| `scripts/__tests__/stack-exchange-conformance.test.mjs` and `scripts/__tests__/go-binding-test.test.mjs` | 1.7 | Both require the task `wasm:guest:build:eql:deterministic` (`:378` and `:124`) |
| The EQL guest builds in `.github/workflows/tests-golang.yml` | 1.7 | Removed (`:246` and `:249`) |
| The suites that read a query's operand | 2.3 | Move to the tree form |
| The mutation gate on `stack-encrypt` | 1.4 | New sinks and adapters need tests that fail under each mutant |
| The compiler-message snapshots in `packages/stack-encrypt/tests/ui` | 1.4 | Regenerated. A declaration gives other messages than an `Encryption` |
| A compile-fail test for each rule the compiler checks | 1.4 | New: one context for each target, the plaintext's type, and the operator. The spike tried each by hand |
| The heap tests of `stack-encrypt` and EQL | G2, 1.4 | Must pass on both AES backends, with no free excluded |
| `supply-chain/recipher-aead` | G2 | The `cargo vet` store and `deny.toml` cover the AES backends |
| The supply-chain checks of `stack-encrypt` (#1842) | 1.4 | New, before the AES cipher moves there. They cover aws-lc-rs, aws-lc-sys, and aes-gcm |
| The tests of the AES cipher, the wasm32 job, and the backend flag `vitaminc_aead_rust_crypto` | 1.4 | Moved to `stack-encrypt` with the cipher. The flag is now `stack_encrypt_rust_crypto` |

Issue #2004 is the differential fuzzing of the Go codec against the Rust
codec. After step 1.3, that fuzzing covers the new node.

## What this changes elsewhere

- **The TypeScript SDK plan**
  (`docs/plans/2026-11-22-recipher-typescript-sdk.md`). That plan's EQL
  extension becomes TypeScript types with visitors, with no extension inside
  the cipher. A query value comes from the query type, not from the `domain`
  of a `QueryTerm`. The plan says that a `match` index takes no options.
  That is no longer true for a type that fixes them.
- **The Go SDK.** `encrypt/eql` no longer embeds a guest. The release
  workflow's list of guests changes in step 1.7, and so does the
  description of the guests in `AGENTS.md`.
- **The `eql-bindings` crate.** Step 1.7 removes its public modules
  `encryption::query` and `encryption::targets`. `targets` is public on
  `main` too. The crate is published at one version with the other four EQL
  artefacts. See the open questions.
- **The SDK design principles** (`docs/sdk-design-principles.md`).
  Principle 1 says that nothing is rebuilt from parts, and that an SDK
  "holds no copy of the engine's rules". The same principle lets an SDK
  assemble a wire format in the host language "only when a cross-language
  test compares the bytes". This plan uses that for every stored type. The
  stored-type conformance suite is the test.

  Two refusals also move from Rust into generated host code: empty match
  text (`EmptyTermText`,
  `packages/eql/crates/eql-bindings/src/encryption.rs:420`) and the stored
  `i`. Both refusals are rules of the EQL types. Each language then has a
  copy, so the conformance suite has to cover both.
- **Decision records.** This plan needs a record of its own. Its number is
  reserved: ADR 0015 of `stack-encrypt`. No other record takes that
  number. That record
  changes what six records of `stack-encrypt` describe
  (`packages/stack-encrypt/docs/adr`):
  - the target model (0003);
  - one context for each target, threaded through the declaration tree
    (0004). The rule stays. The context becomes an associated type of a
    declaration, where it is a type parameter of `Encryption` today;
  - how a binding enters (0007, with its amendment for the EQL guest);
  - the query term (0009);
  - the owned records and their `split` (0012);
  - the source modes of an operation (0014).

  The first decision record of `recipher-aead` described `AsyncCipher` and
  the sink that has a context. Both went in step 1.4. The record has an
  amendment of 23 December 2026 that says so.
- **The targets of `eql-bindings`, and the derive.** The `eql-bindings`
  types that implement `EncryptTarget`, by hand or through the derive, and
  the 78 paths in `target::` that the derive's output names. Step 1.4
  changes both.
- **The older plans.** This plan replaces in part the designs of the API
  plan (`docs/plans/2026-10-24-stack-encrypt-api-plan.md`), the packaging
  plan (`docs/plans/2026-10-25-stack-encrypt-packaging.md`), the
  conformance plan (`docs/plans/2026-10-31-stack-encrypt-conformance.md`),
  and the context examples
  (`docs/plans/2026-10-24-stack-encrypt-context-examples.md`).
- **The language integration guide**
  (`packages/stack-encrypt/docs/language-integration.md`). It documents
  `Planned`, `Planned::with_resolver`, `TargetResolver`, and the exports
  of the Go guest. The record plan is being deleted, with `Planned`. Step
  1.7 removes `TargetResolver` and the second form of every dynamic entry
  point. So the guide changes with item 8 of step 1.4, and with step 1.7.
- **Public paths.** The layout moves `sem`, `json`, and `field_reference`,
  and takes 68 names off the root. See [Crate layout](#crate-layout).
- **Draft PR #2031.** That PR builds typed records that cross through
  serde. This plan did not choose that form. The PR was closed without
  merging.

## Not in this plan

- A plan for a nested record. One walk makes it possible. Today a plan
  names top-level fields only.
- The developer API of the TypeScript SDK. A sketch exists, and it belongs
  to the TypeScript SDK plan. In the sketch:
  - a record is an object of fields;
  - an EQL type goes by its catalog name;
  - a field that is not an EQL type is made with a builder.
- The naming of errors and refusals.
- The Python SDK.

## Open questions

1. Context rules: do a record's context rules belong in `stack-encrypt` or
   in the cipher's data model? Answered: in `stack-encrypt`, in the
   adapters of a declaration (`under`, `under_field`, and `context_from`).
   The spike changed no sink trait. Since 8 December 2026, the adapters
   are `path`, `partition`, and `bind`. `field(..)` reads a value from a
   field.
2. Passthrough: does a passthrough node get a length? Answered: yes, a
   `u32` length before the frame, as step 1.3 describes.
3. A term outside a record: what does opening a tree do with a term node
   when no plan says to skip it? Answered: `walk` leaves it out. A term
   opens nothing, as decided for decrypt. A term at the root of a tree, or
   as an element of a sequence, is refused as malformed.
4. The stored `i`: does the host type check it on decrypt, or is the check
   dropped? Answered: the host type checks it against the plan's label, as
   the Go SDK does today. See [The design](#the-design).
5. `eql-codegen`: where does it read each type's outputs, its match
   options, and the prefix on `c`? Answered: from the catalog,
   `eql-domains`. The outputs are there already. The match options and the
   prefix move there from two constants in `eql-bindings`
   (`packages/eql/crates/eql-bindings/src/encryption.rs:398` and `:135`).
   `eql-bindings` and the generated Go and TypeScript types all read them
   from the catalog.
6. The derive: does a static record move to one walk too, after phase 1?
   Answered: yes, in step 1.4. The derive writes a declaration, as a plan
   builds one.
7. Text in a query: what is the tree form of a JSON operator's answer?
   Answered, for a selector and a token: a term node with the raw bytes
   in it. A list of tokens is a sequence of term nodes. Today the answer is
   base64 text that binds as SQL `text` or `text[]`
   (`packages/stack-encrypt/src/dynamic/query.rs:302`). The host type
   writes the base64 and decides how the value binds. The element predicate
   and the path predicate are whole EQL objects. Their form waits for the
   JSON check and step 2.4.
8. Go's visitor: is it in `encrypt/frame`, beside the codec, or in a
   package of its own? Answered: in `encrypt/frame`. Does the interface
   also make every type embed the default? Answered: yes. The interface
   has one unexported method that only the default has. A new kind of node
   then does not break a type that is written outside this repository.
9. The crates of the term sinks: when do they move? Answered:
   `vitaminc-normalize` moved in G3. `vitaminc-prf` and `vitaminc-ore`
   move in G7.
10. Draft PR #2031: does it close? Answered: yes, without merging. Issue
    #2029 stays open until step 1.5 lands. The deserializer and the visitor
    of that step solve the problem that the issue describes.
11. The readability refactor of the dynamic record path: does it merge
    before step 1.4? Answered: yes, as #2042, and step 1.4 stacks on it.
12. The type catalog: where does an SDK read the list of EQL types once no
    resolver answers? Answered: it does not read a list. The EQL package of
    each language has every concrete type that EQL defines, each with its
    visitor. That is the design of this plan.
13. `eql-bindings`: is the removal of its public modules `encryption::query`
    and `encryption::targets` a major release of the five EQL artefacts?
    Answered: no. No release has the two modules: `eql-bindings` 3.0.6 has
    no `encryption` module. The next EQL release waits until this plan is
    done, so the modules are deleted before any release has them.
14. PR #1776: does the TypeScript half of step 1.5 build on its record path
    or replace it? Answered: it replaces it. #1776 closes without merging,
    and step 1.5 builds TypeScript records on the tree from the start. The
    issues that #1776 was to close, #1813 and #1803, stay open until then.
15. `QueryTerm` in Go: does Go keep a deprecated `QueryTerm`, built from the
    new tree, after step 2.3? Answered: no. A deprecated form was for
    generated files. Step 1.8 has none. `QueryTerm` is removed in Go with
    no deprecated form.
16. `Cipher`'s methods that take a plan: do they change in step 1.4?
    Answered: step 1.8 stops exporting them. Only generated code calls
    them, and step 1.8 has none. Six
    methods beside `QueryTerm` take a `*record.Plan` from `internal/record`:
    `Verify`, `TargetLimit`, `Contexts`, `Seal`, `Open`, and `JSONOpen`
    (`languages/golang/encrypt/query.go:305`,
    `languages/golang/encrypt/records.go:48`). A program outside the module
    cannot name that type, so only generated code calls them. Step 1.4
    rewrites the path behind `Seal` and `Open`. The Go SDK's principle 7
    says that no method that a user touches is called a plan or returns
    one. This question came from #2003.
17. `EncryptTarget`: does the record's plan still implement it? Answered:
    the third decision stands. The plan builds a declaration from the
    combinators, and the cipher runs it. Replaced on 8 December 2026: a
    plan is the serialized form of a declaration.
18. The main calls: how are the keyset's `encrypt` and `decrypt` overloaded
    through traits, so that one method serves a scalar, a tree, and a
    record? Answered: `EncryptTarget<S>` chooses the declaration for
    encrypt, and `DecryptSource<P>` chooses it for decrypt. Each stored type
    has an impl for each plaintext type it opens to.
19. Decrypt's type check: what tells the compiler that a target opens to a
    given plaintext type? Answered: `DecryptSource<P>`, as today
    (`packages/stack-encrypt/src/target/conversion.rs:74`).
    `P::decrypt_from(stored, &cipher)` compiles only when the stored type
    is `DecryptSource<P>`. Today the trait returns a `Decryption`. In step
    1.4 it returns the decrypt half of the type's declaration. The spike
    has no such trait: its decrypt takes any plaintext type.
20. A stored record with no term: does decrypt ignore the missing term?
    Answered: yes. Decrypt needs only what opens. Step 1.4 changes `Open` so
    that it never reads a term.
21. The order of the checks: does the context have to be checked before the
    plaintext is read? Answered: yes, for the caller's context. A context
    read from a field of the record is checked after the walk, because the
    walk reads it. See [The order of the checks](#the-order-of-the-checks).
22. `contexts()`: how does a declaration report its contexts without a run,
    as `Encryption::contexts` does? Answered: it stays, as a requirement of
    step 1.4. Each adapter that sets a context reports it, as each
    combinator does today
    (`packages/stack-encrypt/src/target/operations.rs:148`). The spike does
    not have it.
23. The owned mode: how does a declaration wipe a plaintext it is given by
    value? Answered: it stays, as a requirement of step 1.4. A plaintext
    given by value is wiped once the walk has read it, and also when the
    call is refused. Today `SourceMode` does this
    (`packages/stack-encrypt/src/target/source.rs:52`). The spike has no
    rule for it.
24. Return types: is a long return type acceptable for a declaration written
    by hand? Answered: yes, without the position marker. In the spike, a
    function that returns a declaration states its query term's type as
    `Answers<Eq, Right<Here>, Query: Declaration<Output = EqualityTerm>>`.
    `Right<Here>` tells the compiler which side of a `zip` has the index
    for `Eq`. Step 1.4 removes it. Each index says, in its type, whether it
    has an index for each operator, and `zip` reads that from its two
    sides. The return type is then `Answers<Eq, Query = ..>`, as a function
    that returns `impl Iterator` states `Item`. A prototype compiled. Each
    index has one line for each operator, written out, with no macro.
    Since 8 December 2026, a term joins with `index(..)`, and not with
    `zip`. The rule for an operator is not designed again yet.
    Built on 18 December 2026 (#2136), with the traits of decision
    record 0009. Each index states its answer to each operator once,
    with `op::OperatorAnswer`, in the row that states its term's
    answers. `index(..)` joins the answers. A function that returns a
    declaration states its query as
    `Queries<op::Eq, Query: EncryptionDeclaration>`, with no position
    marker.
25. `field(..)` and `entry(..)`: is it enough that a derive writes both
    from one name? Answered: no. In the spike the compiler does not check
    that the closure and the name mean the same field. A hand-written
    declaration could get them wrong. A struct's record is built from
    closures, with no names. Replaced on 8 December 2026: a record joins
    its fields by name from one walk, and `field(name, declaration)` is
    the one call. See [A declaration](#a-declaration).
26. The JSON tree's walk: does it become a sink? Answered: a sink is the
    aim, and the JSON check decides. In the spike the sink stages the whole
    document, and the tree's own walk runs in the finishing step. A sink
    could stage each node's path, kind, and canonical bytes, and leave only
    the keyed work to the finishing step. Step 2.4 needs that shape. If the
    check finds that a sink does not work, the document is built once as it
    is walked. The question comes back at step 2.4.
27. JSON from a walked value: what does the JSON tree do with a scalar
    that JSON has no kind for? A date and bytes are two examples. Answered:
    it refuses the value. The JSON tree takes JSON kinds only, and the
    caller converts anything else first. A document read back is then the
    same value that went in.
28. JSON with no copies: how does the declaration read a document without
    copying it first? Answered, in two parts.

    A typed `JsonPlaintext` contains a parsed document. It is handed to the
    JSON tree directly, as on `next`, and the tree reads it in place.

    Its walk is not used for this. The walk gives the document's JSON text.
    That text is the opaque form, as decision record 0013 in
    `packages/stack-encrypt/docs/adr` says. The spike used the walk, so it
    parsed that text again.

    A Rust struct or a record from a language binding becomes a document
    as question 26 says. The spike turned a binding's map into a frame
    first.
29. The stored layout of a leaf: is `sealed/` the right module for it in
    `stack-encrypt`, or does it sit with the AES functions in `cipher/aes/`?
    Answered: `sealed/`, with the other stored types. The nonce generator
    is not part of the stored layout, and stays in `cipher/aes/`.
30. The two tests outside `stack-encrypt` that build an `Aes256Cipher`:
    what do they seal with once the cipher is crate-private? Answered:
    Stack Encrypt. Neither test calls AES.

    The EQL test for opaque JSON opens each leaf itself today, and rebuilds
    the leaf's authenticated data by hand to do it
    (`packages/eql/tests/encryption/tests/opaque_json_bytes.rs:136`). It
    decrypts through Stack Encrypt in place of that. A check of the bytes
    inside a leaf belongs in the tests of `stack-encrypt`.

    The test crate of the recipher-js value bridge builds an AES cipher
    with a fixed key. It uses Stack Encrypt's cipher with a test key
    source. The `test-support` feature of `stack-encrypt` has
    `FakeDataKeySource` (`packages/stack-encrypt/Cargo.toml:163`), and the
    recipher-js language binding already turns it on for its tests.
31. The JSON scheme: does it belong in EQL, not in `stack-encrypt`?
    Answered: it can move at the end of phase 2, as step 2.4, if the
    standard declarations of `stack-encrypt` can declare a JSON document.
    The JSON check finds that out.
32. Text that gives no token: which rule do `TextMatch` and `TextSearch`
    share? Answered: both store the empty filter, as `TextSearch` does
    today. No query that Stack Encrypt builds finds that filter, and a
    query of such text is still refused. The other rule is that both refuse
    such text. That rule would refuse an empty string in a `TextSearch`
    field. Today `=` and `<` can find such a string. G8 changes the Rust
    types.
33. A hand-built match query with an empty filter: does
    `eql_v4.query_text_match` raise on `"bf": []`, as the search query
    domains do? Answered: yes. G8 adds the raise to the generated SQL of
    EQL v4.
34. `convert_from` and a term: can a term's empty part be left out of what
    `convert_from` returns? Answered: yes. `zip` leaves out a side that
    opens nothing, and a term that opens later has a part. A prototype
    compiled, and its closure types were inferred. Step 1.4 has to apply
    the same rule to `Option`, `Fields`, `under`, and the query lookup.
    Since 8 December 2026, no adapter takes a function. Settled on 15
    December 2026: `convert_from` is not built. A visitor builds a typed
    value.
35. A row that comes back in part: how does decrypt open some fields of a
    record and not others? Answered: decrypt opens the fields that are
    there, and the output type decides what a missing field means. See
    [A row that comes back in part](#a-row-that-comes-back-in-part).
36. A null column and a column that was not selected: how does a stored
    record tell them apart? Answered: it does not. The SDK reads the row,
    so the SDK knows.
37. An entry that the declaration does not name: does decrypt ignore it?
    Answered, in two parts. A term that the declaration has no index for is
    always ignored. A field that the declaration does not name is ignored
    by default. A declaration can ask for it to be refused. The name of
    that adapter is not chosen.

    Today's decrypt ignores both
    (`packages/stack-encrypt/src/dynamic/record.rs:901`). A stored field
    that the plan does not open is ignored. So is an output of a field that
    the plan does not open, such as a term. The spike refuses a field that
    the declaration does not name.

    serde is the comparison. A derived `Deserialize` ignores a field that
    the type does not name, and `#[serde(deny_unknown_fields)]` on the type
    refuses one. So serde is lenient unless the type asks. A declaration
    cannot hand an entry that it does not open to the output type. So the
    choice has to be made on the declaration, not on the output type.

    A term that the declaration has no index for is a separate case. A
    field keeps its old term after its index is removed. If decrypt refused
    that term, the old rows could not be read.
38. Encrypt and a field that is not there: does encrypt seal the fields
    that a record has, as decrypt opens them? Answered: no. Encrypt keeps
    today's rule. A record with no entry for a field is a null for an
    `"omitted"` field, and an error for any other field.
39. The name of the null form that stores nothing: what replaces `"sql"`?
    Answered: `"omitted"`.
40. The Go SDK's tag: does `null=sql` in a struct tag become
    `null=omitted` too? Answered: yes, and `null=sql` stays for a time as a
    deprecated spelling. The tag is in programs that use the SDK
    (`languages/golang/stashgen/declaration.go:78`). A field takes the tag
    whether or not it is stored as an EQL type.
41. The new prefix on `c`: is it rolled out in one release or in two?
    Answered: two. A reader that is already released does not open a value
    with the new prefix. The first release accepts both prefixes and still
    writes the old one. The second release writes the new prefix. A program
    can then upgrade every reader before any writer changes.
42. `stashgen`: does the Go SDK keep its code generator once the stored
    types are built in Go? Answered: the SDK no longer needs one. See step
    1.8. Parts of this plan were written for generated code, and change
    with it: the layout version in step 2.3, and questions 15 and 16. Four
    facts led to the answer:

    - `stashgen` runs before the program compiles, so it cannot call a Go
      type. It needs each type's name, plaintext, and outputs as data.
      `eql-codegen` already writes a table of them
      (`languages/golang/encrypt/eql/eql_gen.go:20`), and nothing reads it
      today.
    - `stashgen` asks the guest for the operators of each field, so it has
      no copy of those rules
      (`languages/golang/stashgen/engine.go:102`). Nobody has tried that
      with a host-built type.
    - A type that is written outside the EQL package has no path through
      `stashgen`. The generator is a separate program, so it cannot import
      the program's own package.
    - `Checker.Targets` is a public method that returns the guest's list of
      types (`languages/golang/encrypt/checker.go:73`). Step 1.7 leaves the
      guest with no list.
43. `stashgen` after step 1.8: is it removed, or kept as an optional tool
    that writes the method of step 1.8? What does a program that uses
    generated code today have to change?
44. A stored struct's context in Go: where is it declared, and where is
    each field's identity? Today both are in struct tags that `stashgen`
    reads.
45. A query in Go with no generated code: how does a program name a
    column, and get only the operators that the column's type has? One
    sketch has a column value for each EQL type, with a method for each
    operator.
46. The Go design principles: which other principles change with step
    1.8? Principles 6, 7, 9, and 10 of the Go SDK each describe generated
    code (`docs/sdk-design-principles.md`). The file and its decision
    record change in a pull request of their own.
47. A struct's record and the adapters for a whole record: how do
    `context_from` and a batch work for a record that is built from
    closures? Such a record is not itself a sink. The prototype did not
    cover either.
    Replaced on 8 December 2026: a record is not built from closures.
    `field(..)` gives a context component from a field of the record.
48. The call of a query of `op::Between`: what value does `encrypt` take?
    `Supports<Between, (S, S)>` names a pair of bounds. But
    `EncryptionDeclaration::encrypt` took `V: Encrypt`, and no pair is an
    `Encrypt`.
    Answered on 21 December 2026, in the pull request of #2138: `encrypt`
    takes no `V: Encrypt`. `Self: Encrypts<V>` is its bound. A record used
    the old bound to wipe a value that it refuses before the walk. That
    refusal is now in `Encrypts::stage`. That method takes the value, and
    wipes a value that it refuses. So the call is
    `query::<op::Between>().encrypt((18u32, 65u32), &keyset)`.
49. Where does `json_tree()` go in the layout? The rest of the JSON tree is
    in `index/json/`. Its operation is in `encrypt/operations/` today. Not
    decided.
