# One walk for a record, and host-built stored types

Status: draft, 1 December 2026, updated 2 January 2027. The decisions in
[Decisions](#decisions) are Dan Draper's. The steps are a proposal.

This plan states the design. The work is tracked in GitHub issues, under the
tracking issue #2073. The steps of the design are in
[Phase 1](#phase-1-the-record-path) and [Phase 2](#phase-2-queries).

Code is cited at commit `b939de404` or `bf69526db` of `next`. At those
commits, `recipher-aead` had its older name, `vitaminc-aead`.

## Contents

- [Summary](#summary)
- [Terms](#terms)
- [Decisions](#decisions)
- [Why](#why)
- [The design](#the-design)
- [What was checked](#what-was-checked)
- [Checks to make first](#checks-to-make-first)
- [Crate layout](#crate-layout)
- [Phase 1: the record path](#phase-1-the-record-path)
- [Phase 2: queries](#phase-2-queries)
- [What does not change](#what-does-not-change)
- [Checks that must move with the code](#checks-that-must-move-with-the-code)
- [What this changes elsewhere](#what-this-changes-elsewhere)
- [Not in this plan](#not-in-this-plan)
- [Open questions](#open-questions)

## Summary

The design replaces an older interface with three problems. A record is
sealed one field at a time. Its tree is built by hand afterwards. A
field that is stored as an EQL type is formatted in Rust by a resolver, for
every language. A query comes back in a form of its own.

In this design:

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
- A value with an index is walked once.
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
| Label | A context component that is also written to the stack ciphertext |
| Term | The bytes an index derives from a value, such as an equality term. A record stores terms beside the ciphertext, and a query sends them |
| Leaf | One sealed scalar in the encrypted tree |
| JSON tree | The stored form of a JSON document that can be searched: one entry for each node, with selectors and tokens. It is EQL's `JsonSearch`. The code in `stack-encrypt` calls it the JSON index |
| Opaque JSON | A JSON document stored as one ciphertext of its JSON text, with no index. It is EQL's `Json` |
| `StackCipherText` | The encrypted tree: leaves, maps, sequences, passthrough values, terms, and labels |
| AAD | Additional authenticated data: bytes that a leaf is sealed under and must be opened under. Here they come from the leaf's context and its place in the tree |
| Resolver | The code in `eql-bindings` that builds an EQL type's stored form, for every language. This design has no resolver |
| Deserializer and visitor | In Go or TypeScript, the deserializer reads the tree and calls the visitor for each node. The visitor builds the value |
| Spike | Code written to test the design. It is in pull request #2043 |

## Decisions

Decisions by Dan Draper:

- Encryption works as serde does. Any plaintext structure gives one
  `StackCipherText`. A record is a `Map`, and a batch of records is a
  `Sequence` of `Map`.
- One walk of a record reproduces what is stored today. No stored format
  changes, except in three cases. [What does not change](#what-does-not-change)
  lists them.
- The tree crosses to a language binding in the transport codec.
- Each language defines its stored types, and builds them from the tree with
  a deserializer and a visitor. The resolvers are removed.
- A term is a node of its own in the tree. The node contains bytes only. The
  map key above the node says what kind of term it is.
- A query comes back as a `StackCipherText` too. That is the second phase.
- The public API may change.
- Only the EQL types constrain compatibility. The older record plan, the
  older target API, and Go's struct tags with the generator `stashgen` are
  deleted, with no migration.
- Decrypt needs only what opens. A stored value that has no term still
  decrypts. Decided on 5 December 2026.
- A match filter is built the same way in every EQL type. Text that gives
  no token is stored with the empty filter, in `TextMatch` as in
  `TextSearch`. Decided on 5 December 2026. A rule that depended on the
  other terms of a type would tie the match operator to them. A match query
  never has an empty filter: Stack Encrypt refuses such text in a query,
  and EQL's `query_text_match` raises on an empty filter.
- The JSON scheme can move from `stack-encrypt` to EQL at the end of phase
  2, if the standard declarations can declare a JSON document. Decided on 5
  December 2026.
- A plan says which of two forms a null takes: a value that is missing
  from the stored record, or a null that is sealed. The two are different
  stored forms. The choice has nothing to do with a database, so the first
  form is named `"omitted"`, not `"sql"`. The second keeps the name
  `"sealed"`. Decided on 5 December 2026.
- On encrypt, a record with no entry for a field is a null for an
  `"omitted"` field. For any other field it is an error. Decided on 5
  December 2026.
- The Go SDK needs no code generator. It reads the fields of a struct while
  the program runs, as `encoding/json` does. The call is
  `cipher.Encrypt(ctx, users, &rows)`. A stored struct can also have a
  method that says how it is sealed, and the compiler then checks each
  field. Decided on 5 December 2026.
- An SDK mirrors the Rust API as closely as is idiomatic in its language.
  The Go principle "Generate code with a Go tool" is dropped. The rule that
  no call takes a context is dropped too. In Go the encryption context is
  given with `Scope` and `Bind`. Decided on 5 December 2026. The Go names
  for a partition and a bind are not decided.
- The next EQL release waits until this plan is done. What the plan no
  longer needs is deleted, with no deprecation. Decided on 5 December 2026.
- An EQL value's `c` is written with the prefix `rc:1:`, in place of
  `stack-encrypt:1:`. A reader accepts both, so every stored value still
  opens. Decided on 5 December 2026.
- On decrypt, the stored `i` of an EQL value has to match the path of the
  declaration. The path is independent of the name of the database column,
  so a renamed column does not stop old rows from opening. Decided on 5
  December 2026.
- On decrypt, a term that the declaration has no index for is ignored. A
  field that the declaration does not name is ignored too, unless the
  declaration asks for it to be refused. Decided on 5 December 2026. A
  field keeps its old term after its index is removed, so a refusal of that
  term would make old rows unreadable. A declaration cannot hand an entry
  that it does not open to the output type, so the declaration makes the
  choice.
- The form that crosses to a language binding is not frozen. Only the
  stored format is. Decided on 5 December 2026.
- Decrypt opens the fields that a stored record has. The output type
  decides what a missing field means. The record path does not refuse a
  record for a field that is not there. Stack Encrypt does not model the
  database: EQL and an ORM adapter do. Decided on 5 December 2026.
- A context has three kinds of context component: a path, a partition,
  and a bind. A label is not a fourth kind. A label is a component that is
  also written to the stack ciphertext. Decided on 8 December 2026.
- A path is plain text: text, and not bytes, a number, or a pair. The
  declaration always gives it. The caller never does. Decided on 8
  December 2026.
- **A path segment is text that is not empty, with no control character,
  and no whitespace at its start or end.** Decided on 17 and 20 December
  2026.
  - A segment names data, such as a table or a column. It often ends up
    as a PostgreSQL table or column name, or a DynamoDB attribute name.
    PostgreSQL refuses a NUL byte in any name. And `"email "` looks like
    `"email"`, but the two are different contexts. A value encrypted
    under one does not decrypt under the other, and nothing says why.
  - A control character is one that `char::is_control` gives, such as a
    NUL byte, a tab, or a newline. Whitespace is what
    `char::is_whitespace` gives. A space inside a segment is allowed:
    `first name` is a segment.
  - `segment!` refuses such text when the program compiles. The data form
    refuses it when the data is read. The rule is
    `PathSegment::check` in `context/path.rs`. The derive crate has a copy
    for `segment!`. Both read the fixture
    `packages/stack-encrypt/tests/fixtures/path_segments.json` in their
    tests.
  - The check of a path segment does not apply the rule of the key
    descriptor, `Label::check_segment`. The rule refuses a segment that is
    empty, or that begins with `b64:`, a digit, or `-`. The rule also
    refuses a segment with a `/`, a `(`, a `)`, a control character, or an
    invisible character. So the table `users` with the column
    `2fa_secret` has a path.
  - The key descriptor keeps that rule for how it prints text.
    `Descriptor::is_plain` calls `Label::check_segment`. Text that passes
    the rule is printed as it is. Other text is escaped with `b64:`. So
    the segment `2fa_secret` is printed as `b64:MmZhX3NlY3JldA==`. The
    segment `a/b` does not print as the two segments `a` and `b`. So the
    descriptor does not change for a context that the older rule accepted.
  - The view of the contexts (`context/display.rs`) keeps the rule too, and
    quotes text that does not pass it. The type `Label` keeps its rule. So
    do the attributes of the older derive, and the shared fixture
    `packages/stack-encrypt/tests/fixtures/label_segments.json`, with its
    readers in the Rust tests, the derive, and Go.
  - PostgreSQL cuts a name longer than 63 bytes to 63 bytes, with no
    error. That limit is PostgreSQL's, so it is in EQL, not in Stack
    Encrypt: `Identifier::for_column` refuses a table or a column name
    longer than 63 bytes.
- A partition is a `TenantId`. A bind is a `UniqueId`. In a context, each
  is the pair of its name and its value. More kinds will be added. An
  application cannot add its own. Decided on 11 December 2026.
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
- A term joins a ciphertext with `ciphertext().index(equality())`. The name
  of the equality index is `equality()`: decided on 18 December 2026.
- The query of a declaration uses the paths and the partitions of the
  declaration, and no `Label`. `Supports` loses `check_label` and the
  `Label` of `QueryToken` too, and nothing replaces them. An EQL type is
  built from the stack ciphertext by a visitor. The table and the column
  are in that tree, as the label of the path. So no index needs the
  context of a query. Decided on 18 December 2026.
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
  takes a scalar only. Decided on 13 December 2026.
- `Sink` of `recipher-aead` is split, one trait for each shape. Decided on
  15 December 2026, with these rules:
  - The traits stay in `recipher-aead`.
  - `MapSink` and `SeqSink` keep their names, and what they mean.
  - `TakesScalar` has the methods for a scalar. `TakesNull`, `TakesMap`,
    `TakesSeq`, and `TakesPassthrough` are the other shapes. `AnySink` is
    every capability.
  - One public type, `Checked<S, Shape>`, checks a shape when the code
    runs.
  - `plaintext::Error` has `wrong_shape`, for a typed refusal.
  - A null is a capability of its own, `TakesNull`. The sink of an
    `Option<T>` target takes a null. If a null were a scalar, that sink
    would be a `TakesScalar`, and `ciphertext()` would decrypt into an
    `Option<User>` until the code ran.
- A value has a trait for its shape. Decided on 16 December 2026:
  - `Encrypt` and `EncryptRef` keep their one method, for a sink of any
    shape.
  - `Scalar` has a method that takes a `TakesScalar`. An `Option<T>` is not
    a `Scalar`.
  - `ScalarOrNull`, `ScalarOrNullOnly`, `EncryptMap`, and `EncryptSeq` are
    the other traits of a shape. The names of these traits are decided.
    `ScalarOrNull` is sealed: no crate outside `recipher-aead` implements
    it. `Scalar` is not sealed.
  - The compiler checks the body of each of those methods against a sink
    of one shape. A marker for the shape on `Encrypt` is not taken: it is a
    promise, and the compiler does not check it.
  - `Encrypt<S>`, with the sink as a parameter, is not taken. It was built
    for ten crates and stopped at `stack-encrypt`. See
    [A declaration](#a-declaration) for what it cost.
  - `Shape` gets no `#[non_exhaustive]`. `Checked` gets no `Debug`. The
    impls of the scalar types get no macro.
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
  in `expect`. A context that is too long for a key descriptor is refused
  after the walk. See
  [The order of the checks](#the-order-of-the-checks).
- The depth of a type, `DEPTH`, stays on `Encrypt`. Decided on 16 December
  2026. The null of a type, `SEALED_NULL`, is on `EncryptNull`, a
  supertrait of `Encrypt` and of `EncryptRef`. The impl for `&T` takes the
  answer of `T`, so a borrow has the null of the type that it borrows. So a
  hand-written type cannot give a borrowed `None` a shorter null than an
  owned one.
- Every null is sealed, by one rule. Decided on 20 December 2026:
  - `SEALED_NULL` is a `SealedNull`. A typed null, of a fixed width, is
    sealed as long as a value. The null of any other type is sealed as the
    null leaf, one byte. That is as long as a sealed `bool`, an empty text,
    and empty bytes. `ValueKind::sealed_null` gives the answer for each
    kind.
  - Each null requests a key, as a value does. So ZeroKMS cannot count
    the nulls of a column.
  - A rule that stores nothing for a null of text, bytes, a container, or a
    JSON document is not taken. A null that is not stored requests no key,
    so the audit log of ZeroKMS would show which rows have a value.
  - The amendment to ADR 0001 of `recipher-aead` records why, and what
    it costs.
- A passthrough subtree is a fourth shape, with a sink trait of its own,
  `TakesPassthrough`. The method of that trait takes no value. The method
  returns the sink that the subtree is walked into. Decided on 15 December
  2026.
- A typed value in Rust is built from the tree by a visitor, as in every
  other language. There is no `convert_into` and no `convert_from`. Decided
  on 15 December 2026.
- A partition or a bind of a record can be read from a passthrough field of
  the record, with `from_field::<K>(..)`. As data, it is `{ "field": "id" }`.
  Decided on 1 January 2027.
- The name of a field becomes a type. Agreed on 14 December 2026.
- **A plan field whose value is a list or a map is not handled.** Decided
  on 17 December 2026. The older plan stores the whole value as one tree
  under one `c`, as in `{tags: {c: [leaf, leaf]}}`. `ciphertext()` seals
  one scalar, so no declaration writes that form. The only rows stored
  anywhere are EQL rows. No EQL type stores a list or a map under one `c`:
  an EQL `c` is one sealed leaf.
  - No operation seals a tree. A `ciphertext_tree()` was proposed, and not
    taken.
  - A list in a field is `sequence().each(..)`. A map or a struct in a
    field is a record in a record. In a plan, a field whose value is a map
    or a struct is refused when the plan is read.
  - A plan field with no type takes a scalar or a null only.
  - A plan field whose value is a list or a map is one of the three
    exceptions to the rule that no stored byte changes.
    [What does not change](#what-does-not-change) lists them. The cases
    `tags` and `prefs` of
    `packages/stack-encrypt/tests/fixtures/stored_rows_v1.json` are
    covered by this exception.
- **A newtype that derives `Encrypt` has the shape of its inner type.**
  Decided on 17 December 2026, and its form on 18 December 2026.
  - A derived newtype states the type that it wraps once, in
    `Transparent`, and the shapes follow from blanket impls. The derive
    writes `impl Transparent for Email { type Inner = String; .. }`. The
    derive writes no impl of a shape trait. In `recipher-aead`, a shape
    impl for `&T`, `Box<T>`, or `Pin<T>` goes through `Transparent` too.
  - So `struct Email(String)` goes to `ciphertext()`, and
    `struct Tags(Vec<String>)` goes to `sequence()`. The developer writes
    the derive and nothing else: no attribute.
  - An `impl Scalar for Email` by hand for a derived newtype does not
    compile, because it is a second impl.
- **The variants `Ciphertext` and `Passthrough` of `DynamicDeclaration`
  keep their names.** A rename of them alone changes no compiler message.
- **The compiler refuses a label whose value has no stored form.** Decided
  on 17 December 2026.
  - A labelled `TenantId` or `UniqueId` takes an integer, or text or bytes
    that are not empty. A type of the caller's own cannot be the value of
    a label. A partition or a bind that is not a label still takes one.
  - The trait for this is `context::LabelValue`.
  - The compiler goes by the type, not by the context of the value. So a
    type of the caller's own does not compile, even when its context is
    text, bytes, or an integer.
  - So no public call is refused with `label_kind` after the walk. The
    other refusal after the walk is a context that is too long for a key
    descriptor.
- **The output states a label once, and a visitor chooses how its stored
  type keeps the label.** Decided on 25 and 26 December 2026, and 2 January
  2027.
  - The output has the label at the place where the declaration states it.
  - Stack Encrypt has no rule for how a stored type keeps a label. "A label"
    in the design says what a visitor is given, and what it can choose.
  - The derive of a stored record does not compare the copies of a label.
    The fields of one record can have different labels, and that can be
    valid. Decided on 2 January 2027. "A label" says what decrypt does.
- **`path`, `partition`, `bind`, `index`, and `query` are methods of
  `Declaration`. `field` and `passthrough(name)` are methods of
  `RecordDeclaration`.** `RecordDeclaration` is an intentional design: only
  a record has those two methods.
- **The serde code is in `context/`.** `frame_of` and `value_in` are in
  `context/label/frame.rs`.
- **A declaration as data takes an integer of every width that Rust
  takes:** 8, 16, 32, 64, and 128 bits.
  - `DynamicValue` reads an integer of every width from a frame.
  - The JSON form stays. JSON has no width for an integer, so a JSON
    number is read as 64 bits. The `Serialize` impl still refuses to write
    to JSON a value that JSON would read back as another value.
  - The writer of a declaration is test support: the `Serialize` impls and
    `DynamicDeclaration::from_declaration`. Tests use it to compare a static
    declaration with its data. An application only reads the data.
  - A value whose context has a part with no form as data is refused when
    the data is written. The unit context `()` in a tuple is such a part.
  - The context of a dynamic call has a reader of its own. That reader
    takes 32 and 64 bits only.
- **`sequence()` takes no null.** A list that can be null is a field with
  no stored value. That is the `"omitted"` form of a null, as a plan has
  it for a record. The null rule of the plan as data has that form, for
  any declaration in a field.
- **An operation is what starts a declaration:** `ciphertext()`,
  `passthrough()`, `sequence()`, `record()`, and `json_tree()`. An adapter
  takes a declaration and returns another one.
- **A build with the `http` feature off.** The doc examples keep
  `StackCipher::with_detected_credentials()`. The docs of that function
  say that it needs the `http` feature, on by default. With the feature
  off, the cipher takes a key source with
  `StackCipher::builder().kms(source)`.

Not decided:

- whether `IntoNonEmpty` is open or sealed, if it moves to vitaminc;
- the Go names for a partition and a bind;
- whether `LabelValue` is the name of the trait that refuses a label whose
  value has no stored form.

Decisions from the spike, of 2 to 5 December 2026:

- A target says how it is encrypted with a declaration: a sink for one walk
  of the value, and a finishing step. The combinators become adapters over
  that one trait, as the standard library's iterator adapters are.
- One declaration of a field seals the field, opens it, and gives its query
  terms.
- A record's plan builds a declaration at run time. The derive writes one
  at compile time. Both use the same adapters.
- `plaintext.encrypt_into::<T>()` is to `EncryptTarget<S>` what `collect` is
  to `FromIterator`. The impl of `EncryptTarget<S>` says which plaintext
  types a target takes. `DecryptSource<P>` chooses the declaration for
  decrypt in the same way. Each stored type has an impl for each plaintext
  type that it opens to.
- The JSON tree is one operation in a declaration.
- There are no combinators beside the declarations. `Encryption`,
  `Decryption`, and `KeysetCipher::run` are removed.
- The encrypt sink has no context. One function derives each leaf's
  additional authenticated data (AAD) from the leaf's place in the tree.
- A value staged for encryption is a `Node<Plaintext>`. Only
  `target::Pending` is called `Pending`.
- `Cipher` is the only cipher trait. A tree is sealed with a closure, as it
  is opened.
- The AES-256-GCM cipher is in `stack-encrypt`, as crate-private
  functions, not a trait. The stored layout of a leaf is with it. The
  nonce generator is seeded once for each call, not once for each leaf.
  `recipher-aead` has no encryption primitive and no key. It has the tree
  format, the walk, and the `Cipher` trait. Nothing here depends on
  `vitaminc-encrypt` 0.10.
- `cargo deny` and `cargo vet` cover `stack-encrypt`, so that its AES
  dependencies stay checked.
- The two crates get the layout in [Crate layout](#crate-layout).
- `encrypt_tree` and `decrypt_tree` are removed. `run_decryption` is
  private.

**The prefix on `c`.** An EQL value's `c` is a prefix followed by base64 of
the sealed leaf. The older prefix is `stack-encrypt:1:`
(`packages/eql/crates/eql-bindings/src/encryption.rs:135`). No decision
record chose it, and production data has it.

Every value is written with the prefix `rc:1:`. A reader accepts both
prefixes, so every stored value still opens. The two prefixes differ from
their first character, so a reader cannot mistake one for the other.

The change is one-way for software that is already released. A reader from
before the change does not open a value with the new prefix. So the change
takes two releases:

1. The first release accepts both prefixes, and still writes the old one.
2. The second release writes `rc:1:`.

A program upgrades every reader to the first release before any writer
moves to the second. No stored value is encrypted again.

## Why

Each subsection is a cost of the older interface, and a reason for the
design.

### A record is sealed field by field

A whole value is one walk: `StackCipherText` implements `EncryptTarget` for
any source (`packages/stack-encrypt/src/target/operations.rs:1717`). In the
older interface, a record is not one walk. The dynamic record path builds
one operation for each field, and `shape_record` builds the `Map` by hand.
Three costs follow:

- **The source is copied.** `into_raw_fields` writes each field's value into
  a frame of its own, so that each field can be walked alone.
- **Types are erased and recovered.** `lift` boxes each field's output, and
  `shape_record` uses `FieldShape` to take the output back out.
- **Terms lose their type.** `shape_record` stores each term as a
  passthrough node of bytes (`bytes_node`,
  `packages/stack-encrypt/src/dynamic/record.rs:713`).

The pieces for one walk are in `vitaminc-aead`: `Sink`, `Tee`
(`packages/vitaminc-aead/src/plaintext/tee.rs`), `EncryptSink::root`
(`packages/vitaminc-aead/src/encrypt_sink.rs:273`), and `Either`
(`packages/vitaminc-aead/src/typed.rs:856`). The first decision record of
`vitaminc-aead` says "Encrypt-plus-terms is `Tee(EncryptSink, Terms)` with
no special wrapper". The older interface runs each piece alone, once for each
field.

### A field is described three times, and its value is walked for each operation

A field with an index has three descriptions in the older interface:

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
| The tree | `recipher-aead` | `Single`, `Sequence`, `Map`, the two empty markers, `Passthrough`, a term node, and a label node |
| The crossing | `recipher-frame`, with its Go and TypeScript halves | The transport codec. The codec has no stability guarantee, so it can change |
| The deserializer | Go and TypeScript | Reads the transport bytes and calls a visitor for each node |
| The stored type | Go and TypeScript | A visitor that builds the stored value, and a function that returns the sealed leaf to decrypt |

**The term node and the label node.** In the transport codec, a term is
the kind `0x08`, then a `u32` length and the bytes. A label is the kind
`0x09`, then a `u32` length and the frame of its value. A passthrough node
has a `u32` length before its frame too, so a reader in any language can
skip it.

The node of a term does not say what kind of term it is. The map key above
it, such as `eq`, says that. Neither a term nor a label is a sealed leaf,
so neither counts as the sealed content of its container. A walk of the
tree leaves both out. A term or a label at the root, or as an element of a
sequence, is refused as malformed.

Only a passthrough node can contain plaintext. A term is a node of its own
kind, so a reader can tell a term from a passthrough. The Rust visitor has
the method `term` for the bytes of a term, and `label` for the frame of a
label. The default of each refuses.

A new kind of term needs no change to the codec in any language. Nothing in
the tree refuses a type that reads the wrong entry. The stored types are
generated from one catalog and compared with Rust's bytes, and that
comparison catches a wrong read.

A stored type is three things in the host language:

1. The outputs the type asks for. They become the field's entry in the
   plan. For `TextEq` the outputs are `c` and `eq`.
2. A visitor that reads the field's map and builds the value.
3. A function that returns the sealed leaf from a stored value, for decrypt.
   For a type that stores its context, such as an EQL type's `i`, the
   function first checks that context against the plan's path.

The field's context is the plan's. The older resolver uses the plan's scopes
and bindings under the field's path
(`packages/eql/crates/eql-bindings/src/encryption/targets.rs:448`). So a
plain field `email` under `users` has the same context as the EQL type
`TextEq` for `users.email`. So the two have the same equality term.

An EQL value stores its context in `i`, and that `i` is built from the
plan's path. On decrypt, the stored `i` has to match the plan's path. A
value whose `i` differs is refused with `ContextMismatch`. The host type
makes that check.

The path and the name of a database column are independent. The path
comes from the declaration. So a column can be renamed in the database,
and old rows still open: neither the path nor `i` changes.

An EQL identifier is a label of a path: the path is also written to the
stack ciphertext. A table and a column map to a path of two segments, and
that path is a label. An identifier whose table or column breaks the rule
for a path segment has no path. The key descriptor escapes a segment that
its own rule does not allow, such as `2fa_secret`.

An EQL value takes its path from its declaration, as every other value
does. The path must also be a label. A visitor builds the EQL identifier
from that label. The caller does not give the path. Decided on 24 December
2026.

A changed name in the declaration is a different act. It changes the path,
so old rows stop opening. The Go SDK's guide says not to do it
(`languages/golang/cmd/stashgen/README.md:95`).

A match term is the same only when the plan field asks for the options that
the type fixes. The match options decide the filter, and the tree does not
record them. EQL fixes its own: 3-grams, downcase, short words, `k` = 6,
and `m` = 2048 (`packages/eql/crates/eql-bindings/src/encryption.rs:398`).
A bare `"match"` in a plan means `k` = 3 and `m` = 256. For the text "Ada
Lovelace" that is 59 positions against 27. So the type that reads a filter
must be the type that asks for it, and Go's plan writes the options of a
match index.

The order types, `TextSearch`, and the JSON types are in
[Checks to make first](#checks-to-make-first).

### A declaration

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

The operations are `ciphertext()`, `passthrough()`, `sequence()`,
`record()`, and `json_tree()`. An adapter takes a declaration and returns
another one.

A declaration has only data in it. No adapter takes a function. So a plan
from a language adapter is the serialized form of a declaration. The two
are the same thing.

| Kind | Name | What it declares |
|---|---|---|
| Operation | `ciphertext()` | Seal the value |
| Operation | `passthrough()` | Keep the value in the clear |
| Operation | `json_tree()` | Seal a document as a JSON tree |
| Operation | `sequence().each(a)` | Many values in one call, each one as `a` says |
| Adapter | `a.index(equality())`, and one for each other index | Derive the index's term, from the same walk as the ciphertext. The other indexes are the order indexes, `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`, and the match index, `matching()`. The JSON tree is the operation `json_tree()`, and takes no index |
| Adapter | `a.path(segment)` | The next path of the context |
| Adapter | `a.partition(value)` | The partition of the context |
| Adapter | `a.bind(value)` | The bind of the context of the ciphertext |
| Operation | `record().path(..).field("email", a).passthrough("id")` | A record. Each field has a name and a declaration |
| Adapter | `a.under(segment)` | A path before the context of `a`, for a record that is a field of a record |

Decided on 18 December 2026: the name of the equality index is `equality()`.
The index type is `Equality`. Go's tag word is `equality`. `op::Eq` is the
name of the operator.

A term joins a ciphertext with `index(..)`. A record joins its fields with
`field(..)`. `Indexed` folds its two sides from one walk, under one
context.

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
  not a bind. An application cannot add a kind of its own.
- **A partition or a bind is a pair in the context:** its name and its
  value, such as `(tenant_id, 42)`. A path is text. So text is always a
  path, and a value from the caller is never read as a path.
- **A segment is text that is not empty, with no control character, and
  no whitespace at its start or end.** A space inside a segment is
  allowed. `segment!` and the data form apply the rule. The check of a
  segment does not apply the rule of the key descriptor,
  `Label::check_segment`. EQL's `Identifier::for_column` also refuses a
  name longer than 63 bytes, PostgreSQL's limit. [Decisions](#decisions)
  gives the reasons.
- **The key descriptor keeps its rule for how it prints a segment.**
  `Descriptor::is_plain` keeps calling `Label::check_segment`. A segment
  that passes the rule is printed as it is. Other text is escaped with
  `b64:`. So the descriptor does not change for a context that the older
  rule accepted. The type `Label` and the fixture `label_segments.json` keep
  the rule.
- **Each kind is used once in a context.** There is one kind of partition
  and one kind of bind. So a declaration takes one partition and one bind.
  More kinds will be added. The order of two partitions in a context is
  not decided.
- **A bind is never in the context of a term.** A bind on a term alone is
  a compile error. A query takes no bind.
- **A value in the clear has no context.** A component on `passthrough()`
  alone is a compile error.

For `.path(users).path(email).partition(TenantId(t)).bind(UniqueId(u))`:

- the context of a term is `((users, email), (tenant_id, t))`;
- the context of the ciphertext is
  `(((users, email), (tenant_id, t)), (unique_id, u))`.

**Who gives a value.** The argument of the adapter says it:

| Argument | Who gives the value | Allowed in |
|---|---|---|
| A value, such as `segment!("users")` or `TenantId(42u64)` | The declaration, statically | `path`, `partition`, `bind` |
| `from_field::<T>("id")` | A passthrough field of the record, for each record | `partition`, `bind` of a record |
| `given::<T>()` | The caller, on each call | `partition`, `bind` |
| `identity("sub")` | A claim of the token that the key request is made with | `bind` only |

A path is never given by the caller.

With `given::<T>()`, the caller gives the value on the call, with
`.with_partition(..)` or `.with_bind(..)`. The types of the call must match
the `given` components of the declaration. A call that lacks a value does
not compile.

ZeroKMS reads the value of a claim from the token. The client does not
give it. So only ZeroKMS, or a fake key source that mocks it, can serve a
component from an identity.

With `from_field::<T>("id")`, `T` says the kind: a bind is a `UniqueId`. The
field is a passthrough field of the record. So decryption reads the value
before any key is requested. A path does not come from a field.

**A label.** A label is not a fourth kind. It is a path, a partition, or a
bind that is also written to the stack ciphertext.

The function `label(..)` marks one: `.bind(label(UniqueId(9u128)))`. There
is no method form. A sealed trait lists what `label(..)` takes.

The compiler refuses a label whose value has no stored form. The trait for
this is `context::LabelValue`. A labelled `TenantId` or `UniqueId` takes an
integer, text in a `NonEmpty`, bytes in a `NonEmpty`, an integer in a
`NonEmpty`, or a `DynamicValue`. A type of the caller's own cannot be the
value of a label. A partition or a bind that is not a label still takes
one.

The compiler goes by the type, not by the context of the value. So a type
of the caller's own does not compile, even when its context is text,
bytes, or an integer. So no public call is refused with `label_kind` after
the walk. `frame_of` keeps the refusal, for an outer context that the
crate builds itself.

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
  bind, with `.expect(..)` on the call. `expect` is optional on the call that
  opens a `StackCipherText`. A typed call and a stored call require it for
  each label that the caller gave at encryption. A path has none: the
  declaration gives the path.
- On a typed call and a stored call, a label whose value is in the declaration
  takes no `.expect(..)`. The call compares the label with that value. An
  `.expect(..)` for it is a compile error.
- `.expect(any::<TenantId<u64>>())` says that the caller accepts any tenant.
  It is for a query across tenants. It turns off only the comparison with a
  value of the caller. It works for a bind too, as `any::<UniqueId<u64>>()`.
- The visitor that builds a typed value decides if that value keeps the
  label.
- A label is not a secret.
- The context of a ciphertext includes its labels. So a ciphertext does not
  open under a label that was changed.

The output of a declaration states a label once, at the place where the
declaration states it. A visitor is given every label, and the full path of
each value.

A visitor chooses how its stored type keeps a label. The type can keep the
label once, or keep a copy with each field. Stack Encrypt has no rule for
this.

The EQL types are expected to keep a copy of the label of a record in each
field. That is a choice of EQL.

The derive of a stored record does not compare the copies of a label. The
fields of one record can have different labels, and that can be valid.

At decryption, the labels of the record are the labels of its first encrypted
field. A later field that was sealed under other labels does not open. The
error is `Error::Aead`, after the key request. That error does not say which
field it was.

Two checks come first. Each one refuses with `Error::ContextMismatch`, before
any key is requested:

- The label that the caller gives in `.expect(..)` is compared with the
  stored label. `any` turns off this comparison.
- The stored path is compared with the path of the declaration.

An EQL identifier is a label of a path. The identifier is in the context of
the query terms. It is also in the output. [The design](#the-design) says
how a visitor builds it.

**A field.** A value with a ciphertext and an equality term is one
declaration:

```rust
let email = ciphertext().index(equality()).path(segment!("email"));
```

The result takes a bind, because the ciphertext does. The term is never
derived under the bind.

The rules of an index:

- `index(..)` takes an index that `IndexDeclaration` lists: `equality()`,
  the order indexes, `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`,
  and the match index, `matching()`. An index goes on `ciphertext()`, or
  on a ciphertext with an index, before any path. The compiler refuses an
  index after a path, with the message of `TakesAnIndex`.
- The term is derived from the same walk as the ciphertext, under the
  context of a term: the paths and the partitions. The term is written
  after the outputs of the ciphertext, under `IndexSpec::output_key`,
  `eq`. A test compares the term, byte for byte, with the term that the older
  code derives under the same label.
- A term alone, `equality().path(..)`, is a declaration. A term alone
  takes a partition and no bind.
- Decrypt does not read the term, so a value with no term decrypts.
- The term of a field of a record is derived under the paths and the
  partitions of the record too. Fields are separated by their record, so
  the same field in two records has two terms. Decided on 18 December
  2026: this is the design, and not a hazard.

**The order indexes.** `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`
each return an `OrderIndex` of its scheme and the type `T`. Each term is
the term of the older index of the same scheme, byte for byte. A
declaration takes one order index. Two order indexes give one compile
error. A declaration takes the equality index beside an order index of
text only. "One declaration serves three calls" below gives the rule.

An order index names the type of its value, because the term depends on
it. The compiler checks the value at the top of a call: it must be a `T`
or a reference to one, so an `Option` does not compile. An integer literal
takes the type `T`.

The compiler does not check a field of a record or an element of a
sequence. There, the scalar is converted to `T`, as a record plan
converts a value to the type of its field. A scalar that does not
convert is refused with `Reason::FieldType`. A null has no order term, so
the index writes none. The ciphertext still seals the null.

**The match index.** `matching()` is a `MatchIndex` of 3-grams with no
token filter. Its methods set the options: `with_tokenizer`, `with_filter`
(with `downcase()` or `short_words()`), `with_bloom_filter`, and
`with_expected_tokens`. A query is made from its declaration, so a stored
term and its query share their options. The terms are the terms of the
older index, byte for byte. A declaration of text takes the equality
index, one order index, and the match index.

The match index takes text only. The sink tokenizes the text, so a
refusal comes before any key is requested. A null has no match terms. A
query of `op::Matches` sends the filter of the older query: its term is
not the stored term. `with_result_verifier` gives the `MatchVerifier` that
checks a decrypted row.

**The JSON tree.** `json_tree()` is an operation, for encryption and
decryption. Its declaration type is `index::json::JsonTree`, with the
methods `ordered(paths)` and `unsealed_root()`. It is not an index beside a
ciphertext, so it takes no index. The output of `json_tree()` is the whole
stored JSON tree under `json`, then an entry for each label of its
context. A test under a cipher with a fixed seed shows that it is the tree
of the older code.

- A `serde_json::Value` or a `JsonPlaintext` given to the call is read in
  place. A typed `JsonPlaintext` contains a parsed document, so it is not
  written to text first. A struct or a map at the top of a call is in
  `AsJson`. A `JsonPlaintext` in a field of a record reaches the sink as
  its JSON text. The sink parses the text once, and the text is wiped.
- A struct and a map from a language binding are walked into the
  document, with no frame first. The sink refuses a scalar that JSON has
  no kind for, such as a date or bytes. The caller converts such a value
  first, so a document read back is the same value that went in.
- An absent value at the root stores no document. A document decrypts into a
  `serde_json::Value`, a `JsonPlaintext`, or its JSON text. A stored value
  with no `json` entry is absent when every entry of it is a label. A stored
  value with no `json` entry and any other entry is refused.
- `query::<Op>()` on `json_tree()` gives an `encrypt::JsonTreeQuery<Op>`,
  for `op::Contains`, `op::ContainedBy`, and `op::AtPath` of `op::Eq`,
  `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, or `op::Between`. A path and
  `()` ask for a JSON `null`. Each query sends the bytes of the older query
  of a document field.

**A record.** A record has its own path. A field does not name the record,
so the same field can go into another record:

```rust
let email = ciphertext().index(equality()).path(segment!("email"));

let user = record()
    .path(segment!("users"))
    .partition(given::<TenantId<u64>>())
    .bind(label(from_field::<UniqueId<u64>>("id")))
    .field("email", email)
    .field("id", passthrough().of::<u64>());
```

A partition or a bind on a record is a short form. It is the partition or
the bind of every field. When it is a label, the output of the record states
it once. See "A label" above.

This example reads the bind from a field. See "Who gives a value" above.

One more trait is beside `PathDeclaration`, `PartitionDeclaration`, and
`BindDeclaration`:

```rust
pub trait RecordDeclaration: Declaration {
    fn field<D: Declaration>(self, name: &'static str, field: D) -> WithField<Self, D>;
    fn passthrough(self, name: &'static str) -> WithPassthrough<Self>;
}
```

`field` and `passthrough(name)` are methods of `RecordDeclaration`, because
only a record has them. `path`, `partition`, `bind`, `index`, and `query`
are methods of `Declaration`.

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

A newtype that derives `Encrypt` has the shape of its inner type. The
derive writes an impl of `recipher_aead::Transparent`, for the newtype and
for a borrow of it. That impl names the inner type once, as `Inner`.
`recipher-aead` has a blanket impl of `Scalar`, `EncryptSeq`, and `EncryptMap` over
`Transparent`. Each blanket impl applies only when `Inner` has that
shape. The method of `Transparent` is hidden, so only the derive
implements the trait outside `recipher-aead`.

So `struct Email(String)` goes to `ciphertext()` and to `keyset.encrypt`,
`struct Tags(Vec<String>)` goes to `sequence()`, and a newtype over a
struct goes to a record. The developer writes the derive and no
attribute. An `impl Scalar for Email` by hand for a derived newtype does not
compile, because it is a second impl.

**The shape of a value.** A declaration says the shape of the value that it
takes. `Sink` is split, one trait for each shape, so a declaration can say
that it takes only a scalar, or only a map. A value gets a trait for its
shape:

| Trait or type | What it is |
|---|---|
| `Sink` | The base: `Ok`, `Error`, `Checked`, and `checked()` |
| `TakesScalar` | Has `scalar` |
| `TakesNull` | Has `null` and `typed_null` |
| `TakesMap` | Has `map`, which returns a `MapSink` |
| `TakesSeq` | Has `seq`, which returns a `SeqSink` |
| `TakesPassthrough` | Has `passthrough`, for a passthrough subtree |
| `AnySink` | All five |
| `MapSink`, `SeqSink` | The sink of the entries of a map, and the sink of the elements of a sequence. The sink of an entry or of an element is an `AnySink` |
| `Checked<S, Shape>` | One public type. It checks a shape when the code runs |
| `plaintext::Error` | Has `wrong_shape`, for the refusal that `Checked<S, Shape>` gives. It names the two shapes with the enum `Shape`, whose variant for a scalar is `ScalarValue`: a variant named `Scalar` makes the compiler print the full path of the trait `Scalar` in each error |
| `Encrypt`, `EncryptRef` | The method takes an `AnySink`. `DEPTH` is on `Encrypt` |
| `EncryptNull` | Has `SEALED_NULL`. A supertrait of `Encrypt` and of `EncryptRef` |
| `Scalar` | Has `visit_scalar`, which takes a `TakesScalar` |
| `ScalarOrNull` | Has `visit_scalar_or_null`. A `Scalar`, or an `Option` of one |
| `EncryptMap` | Has `visit_map`, which takes a `TakesMap` |
| `EncryptSeq` | Has `visit_seq`, which takes a `TakesSeq` |

The names `ScalarOrNull`, `ScalarOrNullOnly`, `EncryptMap`, `EncryptSeq`,
`Encrypts<V>`, and `Decrypts<T>` are decided. `Encrypts<V>` and
`Decrypts<T>` are in `stack-encrypt`.

This is a sketch of the signatures:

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

/// Any shape, at every depth.
pub trait AnySink: TakesScalar + TakesNull + TakesMap + TakesSeq + TakesPassthrough {}

/// A value that can be walked into a sink of any shape.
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
cannot call `null` or `typed_null`. The checks of `DEPTH` on each `Scalar`
type stay. The compiler does not check that the `DEPTH` of a hand-written
impl agrees with its shape.

One spelling of a null is not checked by the compiler. A stored null is read
back as the value `Physical::Null`. A source can give that value to
`scalar`. A JavaScript `undefined` is that value with a logical type, so it
has no other form. Of the impls of `Scalar`, only `Raw` can give it, because
`Raw` carries a stored value as it is. A sink that takes no null refuses
that value when the code runs.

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

An enum that derives `Encrypt` meets the first two. A derived newtype
meets them only when a borrow of its inner type is a `Scalar`. A borrow of
each scalar of `recipher-aead` is one. So an owned `Option` of such a
newtype can be a `ScalarOrNull` when a borrowed one is not.

The trait must be in the crate that has `Scalar`.
`stack-encrypt` cannot write the impls for a trait of its own: the
compiler refuses them, because `recipher-aead` could make an `Option` a
`Scalar` later.

`ScalarOrNull` is sealed through a private supertrait: no crate outside
`recipher-aead` implements it. A compile test has the message for an impl
in another crate. `Scalar`, `EncryptMap`, and `EncryptSeq` are not sealed.

Three sinks implement the trait of a shape only to refuse that shape. Each
takes a set of shapes that no marker of `Checked<S, Shape>` names, so each
keeps its methods. A marker for them is not added: it would be a new public
name in `recipher-aead`, with no user but these three sinks. Decided on 18
December 2026. The three sinks:

- `Slot` reads the value of a label in `stack-encrypt`. `Slot` takes a
  scalar and a sequence. The scalar is text, bytes, or an integer. `Slot`
  refuses a null, a map, and a passthrough. So a label has no null value.
  `Slot::null` hands the null to `scalar`, and `scalar` refuses it.
- `ValueSink` in `stack-guest-abi` and `JsonText` in the value bridge of
  `recipher-js` take every shape except a passthrough.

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
The null rule of the plan as data has that form.

`sequence()` takes the items of an iterator when the iterator is wrapped in
`Seq`, a type of `recipher-aead` that `stack-encrypt` exports. A bare
iterator is not a sequence.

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
| A declaration is `'static` | It has no borrowed value in it. A sequence and the data form need this. A value that changes with each call is given with `given::<T>()`. A borrowed value is refused where it is given to the declaration. The walk of a value does not need it |
| The depth of a type stays on `Encrypt`. The null of a type is on `EncryptNull`, a supertrait | They are `DEPTH` and `SEALED_NULL`. The impl of `EncryptNull` for `&T` takes the answer of `T`, so a borrow cannot have a null of its own. The derive reads `DEPTH` to refuse a type that nests too deep. A recursive type has no fixed depth, and the walk checks it |
| A container with a type parameter names no sink | `Vec<T>` has the bound `T: Encrypt`. It walks each element into the sink of the element, which is an `AnySink`. The derive writes the same bound for a struct with a type parameter |
| A null is a capability of its own | `TakesNull` has `null` and `typed_null`. An `Option<T>` is a `ScalarOrNull` only when `T` is a `Scalar`. So `Option<User>` at the top of a record call is a compile error, and `ciphertext()` does not decrypt into an `Option<User>`. A `None` in a field with a ciphertext is sealed as the null that `SEALED_NULL` of its type says. A `None` in a field with a record, or with a sequence, is refused when the code runs |
| A sink keeps its own refusal | `Checked::refusing(sink, ..)` takes the error of the sink, such as "expected a sequence" |
| A value by reference has the same form | The derive writes the trait of the shape for `&User` as well as for `User` |
| A passthrough subtree is a fourth shape | `TakesPassthrough` has one method. The method takes no value, and returns the sink that the source walks the subtree into. A sink with no use for a passthrough subtree does not implement the trait. The decrypt target of a passthrough field implements `TakesPassthrough` only |

**What `Encrypt<S>` cost.** `Encrypt<S>` puts the sink on the trait. A
value then needs no trait for its shape, and the compiler checks every walk
against its sink. That design was built for ten crates. It stopped at
`stack-encrypt`, for these reasons:

- About 49 bounds of the public API of `stack-encrypt` say `S: Encrypt`.
  Each would name every sink that its path walks into, and some would name
  it for every lifetime.
- Four generic functions walk a value into a sink that holds a closure. No
  bound can name that sink.
- In `recipher-aead` it needed `TakesEntry<V>` and `TakesElement<V>` for
  a container with a type parameter. It also needed two walks under a
  `Tee`, and no derive for a recursive type.

**Field names as types.** The names in this part are placeholders.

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
- the compile messages. The compiler prints a name as its characters.

**A plan.** A plan is the serialized form of a declaration. The layout of
the frame is free, as long as the frame can represent every declaration that
has a form as data. A record that is a field of a record has no such form,
because `under(..)` has none.
The language adapters build the frame, so they change with it.

In `DynamicDeclaration`, the variants of a ciphertext with its context, a
passthrough, a sequence, and a record are `Ciphertext`, `Passthrough`,
`Sequence`, and `Record`.

A ciphertext has its context:

```json
{
  "ciphertext": {
    "path": { "label": ["users", "email"] },
    "partition": { "tenant_id": 42 },
    "bind": { "label": { "unique_id": 9 } }
  }
}
```

A passthrough is the text `"passthrough"`. That form states no kind, and
takes a value of any shape. A passthrough that states the kind of its
plaintext is a map:

```json
{ "passthrough": { "plaintext": { "kind": "uint64" } } }
```

A stated kind refuses a value of another kind. A null is taken only when the
plaintext also has `"nullable": true`.

A sequence has the declaration of each element:

```json
{ "sequence": { "each": { "ciphertext": { "path": ["users", "tags"] } } } }
```

The declaration under `each` can be a sequence or a record too.

A record has a path, and a list of its fields:

```json
{
  "record": {
    "path": ["users"],
    "partition": { "tenant_id": 42 },
    "bind": { "unique_id": 9 },
    "fields": [
      { "name": "id", "declaration": "passthrough" },
      { "name": "email", "declaration": { "ciphertext": { "path": ["email"] } } }
    ]
  }
}
```

The partition and the bind are optional. Each has the form that it has in a
ciphertext, or the name of a field of the record:

```json
{
  "record": {
    "path": ["users"],
    "partition": { "label": { "field": "tenant" } },
    "bind": { "field": "id" },
    "fields": [
      { "name": "tenant", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
      { "name": "id", "declaration": { "passthrough": { "plaintext": { "kind": "uint64" } } } },
      { "name": "email", "declaration": { "ciphertext": { "path": ["email"] } } }
    ]
  }
}
```

So the data has the form of `from_field::<K>("id")`. The data does not name
`K`. A partition is a `TenantId`. A bind is a `UniqueId`. The stated kind of
the passthrough field gives the type of the value.

The data has these rules of a record in Rust. The reader checks each one:

- A record has at least one field.
- Two fields do not have the same name.
- Two fields do not have the same context: the same path, partition, and
  bind. A passthrough field has no context, so this rule does not apply to
  it.
- A field takes the partition and the bind of the record, as the table in
  "A record" above says. The rule for a labelled path is there too.
- A value from a field names a passthrough field of the record. The field
  states its kind. The kind is an integer that is never null.

The data form also has a limit that a record in Rust does not have. In Rust,
a record can be a field of a record, with `under(..)`. That call has no form
as data. So the reader refuses a record as a field of a record, also when it
is inside a sequence.

A record as data has the typed route only: `.encrypt(..).typed()` and
`.decrypt_typed(..)`. A call on the other route is refused before any key is
requested. So is such a call for a sequence of records.

The data calls the same adapters as a declaration in Rust. So the two give
the same context, the same outputs, and the same errors.

The caller can give the value of a partition or of a bind. The data then
has `given` and the name of the kind, in place of the value:

```json
{
  "ciphertext": {
    "path": ["users"],
    "partition": { "given": "tenant_id" },
    "bind": { "label": { "given": "unique_id" } }
  }
}
```

So the data has the form of `given::<T>()`. The value is not in the frame of
the declaration. The caller gives the value on the call, with
`.with_given(..)`. That method takes the values as data too:

```json
{ "partition": { "tenant_id": 42 }, "bind": { "unique_id": 9 } }
```

The values serve the whole declaration. Every element of a sequence has
them, and every field of a record that has a context. The reader refuses a
`given` partition or bind in a field of a record. The record has it instead.

At decryption, a `given` label takes no value from `.with_given(..)`. The
encrypted value has the label. The caller can say the value that it expects,
with `.expect(..)`. A typed decrypt call must say it for each `given` label.
From Rust, `.expect(any::<TenantId<DynamicValue>>())` accepts any tenant.

A label whose value is in the data takes no `.expect(..)` in a typed decrypt
call. The call compares the label with the value in the data. An `.expect(..)`
for it is refused when the call runs, before any key is requested. That check
runs once for each call, so a call for an empty sequence is refused too.

A value from a field takes no value from the caller. Encryption reads it from
the plaintext. Decryption reads it from the typed output.

At decryption, a partition from a field needs `.expect(..)`, with a label or
without one. A call without it is refused, as it is for a `given` label. That
check runs once for each call, before any key is requested. So a call for an
empty sequence is refused too.

A record of another tenant than the expected one is refused as a label that
differs is. `any` accepts a record of each tenant. A bind from a field takes no
`.expect(..)`, and no `any`, because each record has its own.

A static call with the wrong values does not compile. The data is checked
when the call runs. Two mistakes are refused before any key is requested:

- a `given` component has no value;
- the call gives a value that no `given` component takes.

The declaration does not state the type of a `given` value. The type of an
integer is in the context, so the type must be the same on each call. A value
does not decrypt under an integer of another type.

A declaration as data takes an integer of every width, as Rust does. The
older plan, in `dynamic/record/`, stores a field whose value is a list or a
map as one tree under one `c`. No declaration writes that form: see the
decision on such a field in [Decisions](#decisions).

**One declaration serves three calls.**

| Call | Trait | What the declaration gives |
|---|---|---|
| Encrypt | `EncryptionDeclaration` | `declaration.encrypt(value, &keyset)`. A declaration has the trait only when each ciphertext in it has a context. So `ciphertext().encrypt(..)` does not compile |
| Decrypt | `DecryptionDeclaration` | `declaration.decrypt(encrypted, &cipher)`. Each adapter adds its component to the context, each operation takes its output, and one key request follows. The opened value is walked into the sink of the type that the caller names |
| Query | `encrypt::Queries<Op>`: see below | `field.query::<Eq>()` is the declaration of the term that a query sends for `Eq`, under the field's own context. Its output is the term under the index's key. The label nodes of the stored value come first: `path`, then each labelled partition. Decided on 18 December 2026 for the path, and on 19 December 2026 for a partition |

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
    `path` node, then the node of each labelled partition.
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
`QueryOf<Op>`, and `HasQuery<Op>`. A function that returns a declaration
states its query as `Queries<op::Eq, Query: EncryptionDeclaration>`, with
no marker of a position.

`IndexQuery` takes every operator of an exact index, with the index's
`Supports` impl as its bound. The query calls `prepare`, and builds no
`Label`. `query::<op::Lt>()`, `Lte`, `Gt`, and `Gte` take one value. A
query of `op::Between` takes a pair of bounds of one type:
`query::<op::Between>().encrypt((18u32, 65u32), &keyset)`. It writes the
same map, with a sequence of two terms (step 2.1). The two terms are the
bounds of the older `RangeQuery`, in its order.

`encrypt` has the bound `Self: Encrypts<V>`, and not `V: Encrypt`, because
no pair is an `Encrypt`. `Encrypts::stage` takes the value, and wipes a
value that it refuses before the walk.

A query is derived under the paths and the partitions of the
declaration, and takes every path that the declaration takes. A segment
is text with these three properties:

- it is not empty;
- it has no control character;
- its first and last characters are not whitespace.

A space inside a segment is allowed. So `2fa_secret` is a segment, and
the query of the path `users`, `2fa_secret` sends the term that is
stored under that path.

A query of a declaration builds no `Label`. The query writes the labels of
its context in its tree instead.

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

`Supports` has no `check_label`. `QueryToken` has no `Label`. Nothing
replaces them. An EQL type is built from the stack ciphertext by a visitor.
The visitor reads the table and the column from the label of the path in
that tree. So no index needs the context of a query.

Every declaration returns a `StackCipherText`: a map of each node under
its output key. A `ciphertext()` writes `c`. A `passthrough()` writes
`passthrough`. Each label has a node of its own.

**Typed targets.** A typed value in Rust is built from the tree by a
visitor, as in every other language. The visitor decides if the value keeps
a label. Decided on 15 December 2026. No adapter takes a function.

**What the compiler checks.**

- **The order and the kinds of the context components.** The rules are
  trait bounds. Each has a compile test with its own error text.
- **A context for each ciphertext.** A declaration with no path has no
  `encrypt` call and no `decrypt` call.
- **The values of the caller.** A call must give one value for each
  `given` component, of the declared type.
- **The operator.** A declaration with no index that answers `Eq` has no
  `query::<Eq>()`. Two indexes that both answer one operator do not
  compile either. Each has a compile test.

A declaration that is read from data has no Rust type. Each compile error
above is, for the data, an error before any key is requested.

**Older encrypted data.** A context of paths only has the same bytes as
before. A context with a partition or a bind does not. The older scope and
the older binding had a bare value. A partition or a bind is a pair with
its name.

So a value that was encrypted under a scope or a binding does not open under
the new context. Only the EQL types constrain compatibility, so this data
has no migration.

## What was checked

Three experiments give evidence for the design. Each one compares its
result with the older code.

**One walk of a record.** Four tests, with no change to a trait in
`vitaminc-aead`:

| Test | Result |
|---|---|
| A field planned in `Tee(EncryptSink, Terms)` under its own root | The equality term is the term of the older code, byte for byte. The older `record::decrypt` opens the result |
| One walk of a whole record through a record sink | Every field is planned. No field is copied into a frame first. The older decrypt opens the result |
| One walk of a batch | Each row is planned as its own root, and each row opens alone |
| A control | A field planned under another field's root does not open |

**Stored types built in Go and TypeScript.** The types are `TextEq`,
`TextMatch`, and their two query types, each written in both languages:

| Check | Result |
|---|---|
| Go's and TypeScript's stored values against Rust's | The same bytes, once `c` is set aside. `c` is sealed under a new key each time. For `TextMatch`, Go sent EQL's match options through a test-only call |
| Rust's decryption of a value Go built | The value opens |
| A plan with no EQL type, on a value Rust built | The value opens, from the leaf inside `c` |
| Query values against Rust's | The same bytes, with nothing set aside |
| TypeScript on a tree the Go guest recorded | The same bytes, under the same test seed |
| Every truncation of a recorded tree | Refused in both languages. None panics or throws |

A plan field that lists `outputs: ["c", "eq"]` comes back as a map with
those two keys.

**One declaration for encrypt, decrypt, and query.** The spike tested this.

Each row compares the declaration with the older code, on the same input.

| Call | Case | Result |
|---|---|---|
| Encrypt | A ciphertext with an equality term | The same term, key requests, and contexts. One walk of the value. The older combinators make two |
| Encrypt | A Rust struct of two fields | The same term. Each field is under its own context |
| Encrypt | A frame from a binding, through the struct's declaration | The same term. No field is copied first |
| Encrypt | A record of a plan: with a context field, with a label, and with nothing to seal | The same fields, outputs, term, and number of keys. The older decrypt opens it |
| Encrypt | A JSON document: as JSON text, as a Rust struct, and as a map from a binding | The same selectors and number of entries. The older decrypt opens it |
| Decrypt | A ciphertext with its term | Opens, with the same key requests and contexts |
| Decrypt | A stored struct | Opens into a Rust struct that derives `Decrypt`, and into a frame |
| Decrypt | A record of a plan, for the same three plans | The same plaintext and number of keys as the older decrypt |
| Query | A field of a struct | The term the record stores, and the older query term |
| Query | A field of a plan | The older `query_term`, and the term the record stores |

Each of these is refused, in every call it applies to:

- a missing field, and a field that the declaration does not name. The
  design refuses neither: see
  [A row that comes back in part](#a-row-that-comes-back-in-part);
- a changed context field, and another context;
- a ciphertext moved to another field's place;
- an operator that the field's index has no term for;
- a query of a plan whose context is a field. The older code refuses it too.

The compiler refuses each of these. Each was tried by hand:

- a pair whose sides name two context types;
- a number, for a target that takes text;
- a record field whose type does not fit the field's target;
- a query of a declaration with no index;
- an operator that the index does not answer;
- two indexes that both answer one operator.

The design uses two parts of `recipher-aead`:

- `Option<S>` is a sink when `S` is one, so a field can have a sink or none.
- `EncryptSink::into(place)` writes its tree into a place the caller lends.

### The order of the checks

A context is checked before any key is requested. These are the checks of
a context:

- no scope or binding is empty;
- a field with a term has a scope to derive the term under;
- the key descriptor fits in a ZeroKMS request;
- for a record whose context is a field: the field is present, with a label
  as its value.

In a declaration, the compiler makes the first two checks. A value from
the caller cannot be empty, by its type. A term needs a path, and a
declaration with no path does not compile.

The caller's context is checked before the walk. A context read from a
record's field can only be checked after the walk, because the walk is
what reads it.

The check of the key descriptor runs after the walk, in the finishing
step. A partition and a bind are in the descriptor, so a long value from
the caller can make it too long (`Error::DescriptorTooLong`). This refusal
is not needed if a partition and a bind become key request items.

A check after the walk has these effects:

- **Security.** When the context is refused, nothing is sealed or
  returned. No key is requested either. But the plaintext has already been
  copied into the staged value. The staged value is wiped when it is
  dropped.
- **Speed.** A call that is refused for its context pays for one walk.
  Other calls are unchanged.
- **Correctness.** When both the plaintext and the context are wrong, the
  error is about the plaintext.

### A row that comes back in part

A database query can select some columns of a row. So a stored record can
reach decrypt with some of its fields missing.

The rule: decrypt opens the fields that are there. The output has an entry
for each of them, and none for a missing field. The output type then
decides:

- A frame for a language binding has the entries that were opened. The
  SDK decides what a missing one means.
- A Rust type can refuse a missing field, take it as an `Option`, or use a
  type with a state for "not selected". A refusal is a shape mismatch,
  `Error::OpenedType`, not an AEAD error
  (`packages/stack-encrypt/docs/adr/0010-what-a-stored-value-authenticates.md`).

A type that maps a row for an ORM is the place for a "not selected" state.
Stack Encrypt does not define one.

A record of a declaration follows the rule. The record opens the fields
that the stored record has, and requests a key for those only. The opened
map has no entry for a missing field. A stored record with no field of the
record opens to an empty map, and requests no key. Each row of
`sequence().each(record()..)` follows the rule on its own.

Two refusals still come before any key is requested. A value that is not
a map is refused with `not_an_object`. A field of the declaration that is
there twice is refused with `repeated_key`. A field that the declaration
does not name is ignored, also when it is there twice.

- A struct with `#[derive(Decrypt)]` gets `None` for a missing field of an
  `Option` type. Decided on 19 December 2026. The type of the field
  decides, through a hidden method of `Decrypt` (`missing_field`): an
  alias or a full path of `Option` gets `None` too. The derive refuses
  any other missing field, with `Error::OpenedType`.
- A frame has the entries that were opened.
- On encrypt, a value that lacks a field is refused with `field_missing`.

**The two forms of a null.** A plan field's `"null"` says which form a
null takes when the field is encrypted
(`packages/stack-encrypt/src/dynamic/record/plan.rs:82`):

| Name | The stored form |
|---|---|
| `"sealed"` | A null is sealed like a value, padded to the width of the field's type. The stored record does not show that the value is a null |
| `"omitted"` | A null gives no entry. The stored record has nothing for the field |

So a value that is missing is one stored form. A null that was encrypted
is another. That difference is what the plan has to say.

The difference is not about a database. So the form that stores nothing is
named `"omitted"`, not `"sql"`.

A plan has no type like Rust's `Option`. A record with no entry for a field
is the way a binding gives no value. So encrypt has this rule:

- for an `"omitted"` field, a record with no entry is a null, so nothing
  is stored;
- for any other field, a record with no entry is refused with
  `FieldMissing`.

The mode is an instruction for encrypt. Decrypt does not need it: an entry
that is there opens, to a null if a null was sealed, and a missing entry
gives nothing.

Decrypt does not open a missing `"omitted"` field as a null. The SDK does
that. An SDK reads the database row itself. So the SDK has the facts: which
columns were null, and which were not selected.

Two cases are refused by Stack Encrypt:

- a record whose context is one of its fields, when that field is missing.
  No other field can open without it;
- a leaf that does not open.

## Checks to make first

Three checks decide which types step 1.6 covers, and whether step 1.7 can
remove the resolver.

| Check | What it covers |
|---|---|
| A JSON search type built in Go or TypeScript | The hard case. The tree of the older plan has nothing to build the type from. See below |
| The order types: `ob`, `op`, and `between` with its two terms | A second kind of term, and a query of two terms |
| `TextSearch` | A value that is built from three terms. Its filter is the filter of `TextMatch` |

A check passes when the host type builds the bytes Rust builds.

### The JSON check

The JSON check asks which form a JSON document has in the tree. The
question comes from the route that a JSON document takes in the older plan.

A scalar type has a route through the tree. The type's plan field lists
the outputs the type is made of. `TextEq` asks for `outputs: ["c", "eq"]`, and
the field comes back as a map with those two keys. The host type reads the
map.

In the older plan, a JSON document has no such route:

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
   document has there. A document is not one sealed leaf with terms beside
   it: each entry in `sv` has a ciphertext of its own (`json_tree.rs:125`).
2. A Go or TypeScript type builds the stored value from that form, and the
   check compares the value with Rust's.

If the JSON check fails, step 1.6 still covers every other type. Step 1.7
and phase 2 depend on this check, so the design of both then has to change.

## Crate layout

The layout is for a reader who follows one call, or one index. The older
layout of `stack-encrypt` is hard to follow:

- `target` uses 12 of the other top-level modules, so there is no order to
  read the crate in.
- One word names several places: `contexts.rs`, `target/context.rs`, and
  `dynamic/context.rs`.
- One index is in three modules. The equality index is in
  `target/index.rs`, `op/mod.rs`, and `sem/mod.rs`.

### The rules

Each rule is a test that can be applied to any file.

1. **The three calls are top-level modules:** `encrypt`, `decrypt`, and
   `query`. The first file of each has the call a reader is following.
2. **A type is with its data. Its methods are with the call they
   provide.** The `KeysetCipher` struct is in `cipher/`. Its encrypt methods
   are in `encrypt/mod.rs`, its decrypt methods in `decrypt/mod.rs`, and its
   query methods in `query/mod.rs`.
3. **The declaration design is laid out as `core::iter` is:** a `traits/`
   folder, an `operations/` folder, and an `adapters/` folder with one file
   for each adapter.
4. **One index is in one place:** its entry point, its term, and the
   operators it answers. The `.index(..)` adapter and the traits that an
   index implements are in `encrypt`. `encrypt` names no concrete index.
5. **A module uses only the modules below it.**
6. **A test block longer than about 300 lines moves to a sibling
   `tests.rs`.**
7. **The derive's output names one module, `__private`.** So a later move
   does not change the derive.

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
  adapters/     one file each: path, partition, bind, index, record, under.
                Each file has the trait that says which declaration takes
                its adapter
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

The operators are a top-level module, `operator`. They cannot be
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
frame/          the frame encoding
aad.rs
```

The AES cipher and the stored layout of a leaf are not in this tree. They
are in `stack-encrypt`.

### The order of the modules

A module uses only the modules to its left:

```
context, value  <  sealed  <  cipher  <  operator  <  encrypt, decrypt  <  index  <  query  <  dynamic
```

An index implements the traits of `encrypt`, so `index` is to the right of
`encrypt`. `error` is the exception: every module may use it.

| | Pairs of modules that use each other |
|---|---:|
| `stack-encrypt` | 1 |
| `recipher-aead` | 2 |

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

That is 29 names. The other names are reached through a module:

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

`Buffer`, `ProtectedRef`, and `AsProtectedRef` come from
`vitaminc-protected`. The functions a binding calls take them, so `dynamic`
re-exports them. A binding's author then gets the matching version with no
second dependency.

### Renames

| Name | Reason |
|---|---|
| No `target` module | "Target" is a glossary word for a type |
| `index`, not `sem` | The glossary has "index" and "term". It has no "SEM" |
| `operator`, not `op` | The whole word |
| `context::display`, not `contexts` | It shows contexts |
| Four files in `index/json/`, and no `derive.rs` | In this crate "derive" means the macro |
| `decrypt`, `encrypt::sink`, `seal::node`, and `decrypt::walk`, in `recipher-aead` | Each name says what the file has |

### What the layout costs

- **Public paths change.** `sem::*` is `index::*`. `json::*` is
  `index::json::*`. `field_reference` becomes `query::field_reference`.
  `eql-bindings` uses all three.
- **The root has fewer names.** A program reaches the others through a
  module.

## Phase 1: the record path

The steps describe the design, one part at a time. The numbers are fixed,
because other documents cite them. The table says which step needs another.

| Step | What | Depends on |
|---:|---|---|
| 1.4 | One walk: declarations | Nothing |
| 1.5 | A deserializer and a visitor in Go and TypeScript | Nothing |
| 1.6 | The stored types in each language | 1.5, and each type's check above |
| 1.7 | The resolver removed | 1.6, for every EQL v4 type |
| 1.8 | The Go SDK without a generator | 1.6 |

Two public Go packages have the codec and its values:

- `languages/golang/encrypt/frame` is the codec. It has
  `EncodeCipherText`, `DecodeCipherText` with its visitor, and the storage
  profile.
- `languages/golang/encrypt/value` is the value types.

Every Go step here uses `encrypt/frame`. Nothing outside this
repository reads the tree.

### 1.1 Go's plan carries match options

Go's public API defines the match options. Go's plan writes them in the
object form, so a Go plan with EQL's options gives the filter that Rust
gives. [The design](#the-design) says why the type that reads a filter asks
for its options.

### 1.4 One walk: declarations

Every target is declared with a `Declaration`
([A declaration](#a-declaration)). A record's plan builds one, and the
derive writes one. Encrypting a record is three steps: one walk of the
source into the declaration's sink, one key request, and one pass. The pass
seals the leaves and keys the terms.

The numbers of these items are fixed too:

6. **The targets.** The built-in targets and the targets of
   `eql-bindings` return a declaration from `EncryptTarget<S>`. An EQL
   value takes its path from its declaration: see
   [The design](#the-design). How that decision changes this step is not
   decided.
7. **The derive** writes a struct's record: `record()`, with a named
   field for each field of the struct. The plaintext struct has
   `#[derive(Encrypt)]`.
8. **The plan** is the serialized form of a declaration. The dynamic
   record path encrypts, decrypts, and queries through it.
   - A plan field with no type takes a scalar or a null only. The null
     rule of the plan applies to any declaration in a field. Decided on
     17 December 2026.
9. **Removals and clean-ups.**
   - There are no combinators beside the declarations.
   - There is no `encrypt_tree` and no `decrypt_tree`. The function
     `run_decryption` is private.
   - The root has its 29 names.
   - There is no `CipherText` alias, no `E` parameter, no `KnownLogical`,
     and no `UnknownLogicalId`.
   - `decrypt_through` and `open_opaque` are one function, if they do the
     same thing.

**What a plan's declaration needs:**

| Piece | In a declaration |
|---|---|
| Equality terms | `equality()`. Its sink keeps the normalized scalar, and its fold derives the term through the same PRF |
| Order terms | `ore::<T>()`, `ope::<T>()`, and `ore_block::<T>()`. The sink takes the target of the declared type `T`, converts the scalar to it, and keeps the order encoding. The fold derives the term through the scheme of the index |
| Match terms | `matching()`. Its sink tokenizes the text and stores the tokens in a wrapper that wipes them. The fold derives the terms from the tokens |
| A query term that is not the stored term | The `Query` type of `Supports<Op, In>`. The bound of `query::<Op>()` names that type. For `Eq` and the orderings the query sends the stored term, and calls no `Supports::query`. `between` sends the stored terms of its two bounds. The match query sends the filter of the tokens of its query, and `with_result_verifier` gives its `MatchVerifier` |
| The declared type | A sink in front of the others |
| Key descriptors | A descriptor for each field. The ZeroKMS protocol takes one for each key (`packages/stack-kms/src/payload.rs:7`) |
| Nulls, and a field with no entry | A rule of the field's declaration. A null list is an omitted field: a field with no stored value. `sequence()` takes no null |
| A field whose value is a list or a map | A list is `sequence().each(..)`. A map or a struct is a record in a record. In a plan, a field whose value is a map or a struct is refused when the plan is read. A plan field with no type takes a scalar or a null only |
| A batch | A declaration for a sequence, with each row its own root |
| A plan's scopes and bindings | Partitions and binds of the declaration. The caller gives each `given` value with the call. A scope or a binding was a bare value, and a partition or a bind is a pair with its name. So a record sealed under a scope or a binding does not open under the declaration. That data has no migration: see "Older encrypted data" in [A declaration](#a-declaration) |
| The kinds of error | A refusal names the field, the element, and the row |

The JSON tree's own walk joins the record's one key request. It derives
selectors and tokens under the index key
(`packages/stack-encrypt/src/json/derive.rs:848`), so it needs the keyset.
It runs in the finishing step of `json_tree()`, over the document that the
sink staged.

This step does not change stored bytes, except in two cases that the table
above gives. "What does not change" lists every exception of this plan. The
two cases of this step:

- A record whose plan has a scope or a binding. Its context is the context
  of the declaration.
- A plan field whose value is a list or a map. The cases `tags` and `prefs`
  of `packages/stack-encrypt/tests/fixtures/stored_rows_v1.json` have such
  a field.

The requirements of this step:

- the record conformance suites pass with their expected files unchanged;
- a record sealed by the older code opens in this design, and the reverse.
  A record whose plan has a scope or a binding does not, because that data
  has no migration. Nor does a record with a plan field whose value is a
  list or a map;
- the tests that count key requests still count one for a batch;
- no field's value is copied into a frame of its own;
- a value with an index is walked once. A child of a container with a type
  parameter, under a `Tee`, is walked twice. That cost was measured, and it
  is within the noise;
- a stored value that keeps only its ciphertext decrypts;
- a declaration lists its contexts without a run;
- a declaration in Rust and the same declaration as data give the same
  context, the same outputs, and the same errors;
- a plaintext given by value is wiped, also when the call is refused;
- a context that is refused is refused before the plaintext is walked,
  unless the context is read from a field of the record. An empty value
  from the caller does not compile. A label with no stored form does not
  compile. Only a context that is too long for a key descriptor is refused
  after the walk. See
  [The order of the checks](#the-order-of-the-checks);
- every target has one declaration, and nothing uses `Encryption` or
  `Decryption`;
- in a record of several fields, a leaf moved to another field's position
  does not open;
- a field sealed under one descriptor or lock context does not open under
  another;
- the AES tests pass on both backends.

The refusals of a moved leaf and of a wrong descriptor are needed. Without
them, a field sealed and opened under the wrong field's context passes every
other item on the list.

### 1.5 A deserializer and a visitor in Go and TypeScript

Each language gets one reader of the tree's transport bytes. The reader
calls a visitor and builds no tree of its own. Go's reader and visitor are
in `encrypt/frame`.

The visitor has one method for each of the eight kinds of node. The kinds
are a sealed leaf, a sequence, a map, the two empty markers, a
passthrough, a term, and a label. A type embeds a default that refuses
every kind, and writes only the methods for the shapes it stores.

A visitor reads a map's entries in order. The reader skips an entry that the
visitor does not read. The reader refuses a repeated key.

| | Go | TypeScript |
|---|---|---|
| Where | `languages/golang/encrypt/frame`, the public package of the codec | `languages/typescript/packages/recipher-js/src`, in TypeScript |
| Who can use it | Any Go module: the SDK, `encrypt/eql`, and a type that is written outside this repository | The package and the EQL extension |
| Failures | Two errors: malformed bytes, and a shape the type does not store | The same two, as a result value. Nothing throws |
| The way back | `EncodeCipherText` | A small encoder, for the tree a decrypt sends |

**Names.** Each part has one name in every language. Each language writes
the name in its own style. The names are Rust's
(`packages/stack-encrypt/src/sealed/value/visitor.rs`, and
`packages/recipher-frame/src/transport.rs`). The TypeScript names are
proposed.

| Part | Rust | Go | TypeScript |
|---|---|---|---|
| The interface that a type implements | `Visitor` | `Visitor` | `Visitor` |
| The methods for the first six kinds of node | `sealed`, `sequence`, `map`, `empty_sequence`, `empty_map`, `passthrough` | `Sealed`, `Sequence`, `Map`, `EmptySequence`, `EmptyMap`, `Passthrough` | `sealed`, `sequence`, `map`, `emptySequence`, `emptyMap`, `passthrough` |
| The method for a term node | `term` | `Term` | `term` |
| The method for a label node | `label` | `Label` | `label` |
| The elements of a sequence | `SequenceReader` | `SequenceReader` | `SequenceReader` |
| The entries of a map | `MapReader` | `MapReader` | `MapReader` |
| From bytes to a visitor | `decode_ciphertext` | `DecodeCipherText` | `decodeCipherText` |
| From a tree to bytes (the way back) | `encode_ciphertext` | `EncodeCipherText` | `encodeCipherText` |

The names of the two errors are not in the table. The naming of errors is
not in this plan.

**Go's reader and visitor are public.** A stored type implements the
visitor, so the visitor is the interface that a new type is written
against. `encrypt/eql` uses it, and other packages can use it too.

- **Why `encrypt/frame`.** The codec for the tree is in that public
  package. With the reader beside the codec, one package reads the tree.
  A second package is not needed.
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

**TypeScript needs the tree.** Two native calls carry it:

- one that returns a record's tree as transport bytes;
- one that takes a tree back, for decrypt.

TypeScript records are built on the tree, not on `dynamic::Planned` with
each result built in Rust.

Rules for both:

- **One parser for each language.** Outside tests, Go decodes the tree in
  one place (`languages/golang/encrypt/records.go:94`), with
  `DecodeCipherText` and a visitor.
- **Hostile input.** The bytes come from the guest. Both directions are
  still treated as input an attacker can reach, as the Rust codec treats
  them. The reader refuses every truncation, a repeated key, a tree deeper
  than `MAX_DEPTH`, an unknown kind, and bytes left over.
- **No plaintext in an error.** An error names the failure. An error never
  contains a value or the kind of a decrypted value.
- **TypeScript runs everywhere the SDK does.** The reader is plain
  TypeScript, so the native build and the wasm build share it. The reader
  does not use Node's `Buffer`.

The three codecs pass one shared corpus of trees and refused inputs. The Go
and TypeScript readers are fuzzed.

### 1.6 Stored types in each language

`eql-codegen` writes the EQL types of each language from the catalog,
`eql-domains`. The catalog has the outputs, the match options, and the
prefix of each type. For each language and each type, `eql-codegen` writes:

- the outputs the type asks for, with their options;
- the visitor that builds the stored value;
- the function that returns the sealed leaf;
- the query types. In this step a query type is a function of a term's
  bytes. Step 2.2 makes it a visitor.

A small hand-written part in each language has what every type shares:

- the base64 of `c`, and its prefix. The prefix comes from the EQL catalog
  that `eql-codegen` reads. A reader accepts both prefixes: see the
  decision on the prefix in [Decisions](#decisions);
- the hex of an equality term;
- the list of positions in a match filter. A match term is its positions as
  little-endian `u16` values.

One rule is in the host type, because the guest does not have the type:

- **The stored `i`.** On decrypt, the host type checks the stored `i`
  against the label of the declaration's path, and refuses a value whose
  `i` differs. See [The design](#the-design).

Empty match text needs no rule in the host type. Every match type stores
it with an empty filter. A plain plan returns the same.

Rust's own types in `eql-bindings` stay. Rust programs use them, and they
are the reference. A conformance suite compares each language's value with
Rust's, for every type, under the test key source. The suite compares `c` by
opening it.

**No list of types to ask for.** No call gives the list of EQL types. The
EQL package of each language has every concrete type that EQL defines, each
with its visitor. A program names a type by using it. Step 1.8 says how a Go
program does that.

### 1.7 The resolver removed

This step needs every EQL v4 type of step 1.6.

Stack Encrypt has none of these:

- `TargetResolver`, the second form of every dynamic entry point, and
  `Verb::Target` (`packages/stack-encrypt/src/dynamic/target.rs`).
- The `resolver` parameter of `field_operators`, `check_query`,
  `query_term`, `verify`, and `target_limit`
  (`packages/stack-encrypt/src/dynamic/query.rs:534`, `:815`, `:1093`,
  `:1196`, and `:1248`). `target_limit` has no branch for an EQL type's
  match options.
- The record's `eql` output key (`EQL_KEY`,
  `packages/stack-encrypt/src/dynamic/record/plan.rs:25`), and the refusal
  `NoEqlNode`.
- The `"eql"` form of a query's answer (`query.rs:392`), and the SQL domain
  in the answer. Both exist because a resolver returns finished EQL JSON.

The TypeScript SDK never reads the `eql` key, because its types ask for
plain outputs.

Two mentions of EQL stay in `stack-encrypt`:

- The JSON query operands. They serialize to EQL's `eql_v4.query_json_*`
  forms (`packages/stack-encrypt/src/json/query.rs:403` and `:434`). The
  JSON scheme can move to EQL at the end of phase 2, as step 2.4. That
  move would remove this mention too.
- The module `eql_simulator` (`packages/stack-encrypt/src/lib.rs:739`), a
  test copy of EQL's read functions.

Outside `stack-encrypt`:

- This step removes the resolver of `eql-bindings`: `resolver.rs`,
  `targets.rs`, and `query.rs` under `src/encryption/`. Two public modules
  are removed with it: `encryption::query`, and `encryption::targets`. See
  "What this changes elsewhere".
- The Go SDK has no guest built with the EQL types, and no test build of
  one. A Go release carries three guests.

The requirements of this step:

- every EQL v4 type has a generated type in Go and TypeScript that passes
  the conformance suite;
- the Go PostgreSQL tests pass on one guest;
- `stack-encrypt` builds with no resolver.

### 1.8 The Go SDK without a generator

A generator has two costs:

- **The code it writes.** For one test struct of 12 sealed fields,
  `stashgen` writes about 360 lines
  (`languages/golang/encrypt/internal/testusers/profile_stash.go`). They
  are a stored struct, two functions, and a value with the query methods.
- **A struct that another tool writes.** A generator cannot tag one. So a
  program that uses sqlc needs a second generator, and pull request #1716
  is one, of 11,213 lines. Protobuf messages have the same problem.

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
`cipher.Scope(..)` or `cipher.Bind(..)`. In a declaration, a scope is a
partition. The Go names are not decided.

`Cipher` does not export the six methods that take a `*record.Plan`:
`Verify`, `TargetLimit`, `Contexts`, `Seal`, `Open`, and `JSONOpen`. Only
generated code calls them, and this design has none.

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

**Not decided:**

- where a stored struct declares its context, and each field's identity
  (open question 44);
- how a query names a column, with no generated value to call (open
  question 45);
- nulls, a record whose context is one of its fields, a struct sealed as
  one value, and a JSON document with declared paths.

`stashgen`, and the struct tags that it reads, are deleted. A program that
uses generated code has no migration.

A Go program encrypts, decrypts, and queries with no generated code.

## Phase 2: queries

| Step | What |
|---:|---|
| 2.1 | The dynamic query path returns a `StackCipherText` |
| 2.2 | Query types read it with a visitor, in each language |
| 2.3 | `QueryTerm` and each SDK's second reader are removed |
| 2.4 | The JSON scheme moves to EQL, if the JSON check allows it |

Phase 2 needs steps 1.5 and 1.7. With step 1.7 no resolver builds a query,
so the answer has one form. Phase 2 does not need step 1.4. Step 1.4 changes
how a query term is derived: from the field's own declaration. Phase 2
changes the form the answer crosses in.

### 2.1 The dynamic query path returns a tree

`dynamic::query_term`
(`packages/stack-encrypt/src/dynamic/query.rs:1093`) returns a tree of
terms. A query has no sealed leaf, so its tree is term nodes, maps, and
sequences. The tree has the raw bytes of a selector or a token. The host
type writes the base64, and decides how the value binds.

| Operand | As a tree |
|---|---|
| One term | A map with one entry: the index's key, and a term |
| A range, `lo` and `hi` | The same map, with a sequence of two terms |
| A selector or a token (the JSON operators) | A term node with the raw bytes in it |
| A list of tokens | A sequence of term nodes |
| The element predicate and the path predicate | Not settled: see open question 7 |

The operator, the fidelity, and the index are not in the answer. All three
describe the plan, not one query. An SDK asks for them in a separate call,
`field_operators`. Go parses that answer in `parseOperators`
(`languages/golang/encrypt/checker.go:295`). The SQL domain and the `eql`
encoding are not in the answer either, because no resolver builds it.

The form allows a very large query. A query of 131,072 tokens was built by
hand and read in TypeScript in two forms:

| Form | Size | Time to read |
|---|---:|---:|
| One node for each token | 1.84 MB | 40 ms |
| One term that contains every token | 1.05 MB | 0.3 ms |

Both forms pass through the same deserializer. Which form an index uses is a
choice for that index's design, not for this plan.

### 2.2 Query types read it with a visitor

A query type is a visitor, as a stored type is. Step 1.6 generates each
query type as a function of a term's bytes. In this step `eql-codegen`
writes each one as a visitor. Two checks are calls of their own:
`target_limit` and `verify`.

### 2.3 The fixed shapes are removed

The design has none of these:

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

Each SDK has one reader for records and queries.

### 2.4 The JSON scheme moves to EQL (possible)

This step is a possibility. It happens only if the standard declarations of
`stack-encrypt` can declare a JSON document: each node as a term with a
sealed leaf beside it. The JSON check finds that out
([The JSON check](#the-json-check)).

The sink of `json_tree()` stages the whole document, and the tree's own
walk runs in the finishing step. This step needs a sink that stages the
path, the kind, and the canonical bytes of each node. Only the keyed work
is then left to the finishing step. If the check finds that such a sink
does not work, the document is built once as it is walked.

The scheme is in `packages/stack-encrypt/src/json/`: the JSON tree,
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

After the move, `stack-encrypt` has no `json` module. The JSON conformance
suites and the PostgreSQL tests pass unchanged.

## What does not change

- **Stored bytes of the EQL types.** The sealed leaf, every EQL value, and
  every term's bytes. A change to the stored bytes of an EQL type is a
  defect. Only the EQL types constrain compatibility: one customer uses
  this code, and only through EQL. This plan has three exceptions to the
  rule that no stored byte changes:
  - The prefix on an EQL value's `c`. A new value has the prefix `rc:1:`.
    A reader still accepts the older prefix.
  - A scope or a bind, in a plan or a derived record.
  - A plan field whose value is a list or a map.
- **Where the security is.** Rust does the sealing, the term derivation,
  and the context binding. A host type formats bytes that Rust gave it.
- **The number of key requests.** A call makes one, for any number of rows
  and fields.
- **What a stored value authenticates.** A map's membership and a
  sequence's order are still not bound. A passthrough field is still not
  authenticated.
- **How a Rust target is written.** The `eql-bindings` types stay. Their
  paths change with the layout. The derive writes a declaration: see
  item 7 of step 1.4.

## Checks that must move with the code

| Check | Step | Rule |
|---|---|---|
| The record suites' expected files | 1.4 | They do not change |
| The tests that count key requests | 1.4 | They do not change |
| A shared corpus of trees and refused inputs | 1.5 | Rust, Go, and TypeScript run it |
| Refusal tests for one field of a record of several fields | 1.4 | They cover a leaf under another field's root, and a wrong descriptor or lock context |
| A stored-type conformance suite against Rust | 1.6 | It covers the refusal that is in the host type: a stored `i` that differs from the path |
| A drift check for the generated TypeScript types | 1.6 | It is like `types:check` for Go |
| The list of guests in a Go release | 1.7 | It has three guests. None of them has the EQL types |
| The suites that read a query's operand | 2.3 | They read the tree form |
| The mutation gate on `stack-encrypt` | 1.4 | Each sink and adapter has tests that fail under each mutant |
| The compiler-message snapshots in `packages/stack-encrypt/tests/ui` | 1.4 | They have the messages of a declaration, not of an `Encryption` |
| A compile-fail test for each rule the compiler checks | 1.4 | The rules are one context for each target, the plaintext's type, and the operator |
| The heap tests of `stack-encrypt` and EQL | 1.4 | They pass on both AES backends, with no free excluded |
| The supply-chain checks of `stack-encrypt` | 1.4 | They cover aws-lc-rs, aws-lc-sys, and aes-gcm. The AES cipher of `stack-encrypt` uses all three |

Differential fuzzing of the Go codec against the Rust codec covers the term
node and the label node.

## What this changes elsewhere

- **The TypeScript SDK plan**
  (`docs/plans/2026-11-22-recipher-typescript-sdk.md`). That plan's EQL
  extension becomes TypeScript types with visitors, with no extension inside
  the cipher. A query value comes from the query type, not from the `domain`
  of a `QueryTerm`. The plan says that a `match` index takes no options.
  That is not true for a type that fixes them.
- **The Go SDK.** `encrypt/eql` embeds no guest. So step 1.7 changes the
  release workflow's list of guests, and the description of the guests in
  `AGENTS.md`.
- **The `eql-bindings` crate.** Step 1.7 removes its public modules
  `encryption::query` and `encryption::targets`. The crate is
  published at one version with the other four EQL artefacts.
- **The SDK design principles** (`docs/sdk-design-principles.md`).
  Principle 1 says that nothing is rebuilt from parts, and that an SDK
  "holds no copy of the engine's rules". The same principle lets an SDK
  assemble a wire format in the host language "only when a cross-language
  test compares the bytes". This plan uses that for every stored type. The
  stored-type conformance suite is the test.

  One refusal also moves from Rust into generated host code: a stored `i`
  that differs from the path of the declaration. That refusal is a rule of
  the EQL types. Each language then has a copy, so the conformance suite
  has to cover it. Stack Encrypt refuses a match query whose text has no
  token (`EmptyTermText`), so no host type needs a rule for that.
- **Decision records.** This plan needs a record of its own. Its number is
  reserved: ADR 0015 of `stack-encrypt`. No other record takes that
  number. That record
  changes what six records of `stack-encrypt` describe
  (`packages/stack-encrypt/docs/adr`):
  - the target model (0003);
  - one context for each target, threaded through the declaration tree
    (0004). The rule stays. The context becomes an associated type of a
    declaration, in place of a type parameter of `Encryption`;
  - how a binding enters (0007, with its amendment for the EQL guest);
  - the query term (0009);
  - the owned records and their `split` (0012);
  - the source modes of an operation (0014).
- **The targets of `eql-bindings`, and the derive.** The `eql-bindings`
  types that implement `EncryptTarget`, by hand or through the derive, and
  the paths in `target::` that the derive's output names. Step 1.4
  changes both.
- **The older plans.** This plan replaces in part the designs of the API
  plan (`docs/plans/2026-10-24-stack-encrypt-api-plan.md`), the packaging
  plan (`docs/plans/2026-10-25-stack-encrypt-packaging.md`), the
  conformance plan (`docs/plans/2026-10-31-stack-encrypt-conformance.md`),
  and the context examples
  (`docs/plans/2026-10-24-stack-encrypt-context-examples.md`).
- **The language integration guide**
  (`packages/stack-encrypt/docs/language-integration.md`). It documents
  `Planned`, `Planned::with_resolver`, `TargetResolver`, and the exports of
  the Go guest. Item 8 of step 1.4 replaces the record plan and removes `Planned`.
  Step 1.7 removes `TargetResolver` and the second form of every dynamic
  entry point. So the guide changes with item 8 of step 1.4, and with step
  1.7.
- **Public paths.** The layout moves `sem`, `json`, and `field_reference`,
  and takes names off the root. See [Crate layout](#crate-layout).
- **Typed records through serde.** This plan does not build typed records
  that cross through serde. A visitor builds a typed value.

## Not in this plan

- The developer API of the TypeScript SDK. A sketch exists, and it belongs
  to the TypeScript SDK plan. In the sketch:
  - a record is an object of fields;
  - an EQL type goes by its catalog name;
  - a field that is not an EQL type is made with a builder.
- The naming of errors and refusals.
- The Python SDK.

## Open questions

Answered questions are removed, and the design states each answer. The
open questions keep their numbers.

7. The predicates of a JSON query: what is their tree form? The element
   predicate and the path predicate are whole EQL objects. Their form
   waits for the JSON check and step 2.4.
26. The JSON tree's walk: does it become a sink that stages each node? A
    sink is the aim, and the JSON check decides. Step 2.4 has the design.
37. The adapter that refuses a field that the declaration does not name:
    what is its name? A field that the declaration does not name is
    ignored by default. A declaration can ask for it to be refused. A term
    that the declaration has no index for is always ignored, so that old
    rows can still be read after an index is removed.

    serde is the comparison. A derived `Deserialize` ignores a field that
    the type does not name, and `#[serde(deny_unknown_fields)]` on the type
    refuses one. A declaration cannot hand an entry that it does not open
    to the output type. So the choice is made on the declaration, not on
    the output type.
44. A stored struct's context in Go: where is it declared, and where is
    each field's identity?
45. A query in Go with no generated code: how does a program name a
    column, and get only the operators that the column's type has? One
    sketch has a column value for each EQL type, with a method for each
    operator.
46. The Go design principles: which other principles change with step
    1.8? Principles 6, 7, 9, and 10 of the Go SDK each describe generated
    code (`docs/sdk-design-principles.md`).
49. Where does `json_tree()` go in the layout? The rest of the JSON tree is
    in `index/json/`. Not decided.
