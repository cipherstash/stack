# The typed output

Status: draft, 2 January 2027. The tracking issue is #2205.

This plan states the design of the typed output of `stack-encrypt`. The typed
output is the value that encryption returns in Rust. The type of that value
says its shape, the type of each term, and the type of each label.

[The one-walk plan](2026-12-01-one-walk-records-and-host-built-types.md) has
the design of a declaration and of its walk. This plan replaces what that plan
says a declaration returns. [The last section](#what-this-replaces-in-the-one-walk-plan)
lists the statements.

## Summary

A developer writes a declaration, and encrypts a value with it. The result has
each term and each label as its own Rust type.

A record states the path segment `users` and a tenant that the caller gives.
Its field states the segment `email`:

```rust
let users = record()
    .path(label(segment!("users")))
    .partition(label(given::<TenantId<u64>>()));
let email = ciphertext()
    .of::<String>()
    .index(equality())
    .path(label(segment!("email")));

// The email alone, as a field of that record.
let output: Encrypted<String, HList![EqualityTerm], HList![TenantId<u64>]> = users
    .only(email)
    .encrypt("ada@example.com", &keyset)
    .typed()
    .with_partition(TenantId(42))
    .await?;

let tenant: &TenantId<u64> = output.label();
let term: &EqualityTerm = output.term();
// The EQL type of the column is built from the output.
let stored: TextEq = output.transcode()?;
```

One whole row, with an `id` in the clear. The output states the tenant and the
segment `users` once, for every field:

```rust
type UserOutput = UnderContext<
    HList![TenantId<u64>],
    Map<HList![
        Entry<Passthrough<u64>>,
        Entry<Encrypted<String, HList![EqualityTerm]>>,
    ]>,
>;

let output: UserOutput = users
    .field("id", passthrough().of::<u64>())
    .field("email", email)
    .encrypt(user, &keyset)
    .typed()
    .with_partition(TenantId(42))
    .await?;
```

The developer gets these checks from the compiler:

- A term or a label that the output does not have cannot be read from it.
- An output of another shape cannot be given to the declaration for
  decryption. Neither can an output with a label of another type.
- `transcode` builds an EQL type only from the output of its own plaintext and
  terms.

## Terms

| Term | Meaning |
|---|---|
| EQL | Encrypt Query Language: the SQL library installed in a customer's PostgreSQL database. It stores and queries encrypted values |
| Language SDK | The library that a developer uses in one language, such as Go or TypeScript |
| Declaration | A value that says how a plaintext is encrypted: its indexes and its encryption context |
| Encryption context | The path, the partition, and the bind that a value is encrypted under. The value opens only under the same context |
| Typed output | The value that encryption returns. Its type says its shape, its terms, and its labels |
| Shape | How the parts of an output are arranged: one value, a sequence, a record, a value in the clear, or a query |
| Leaf | The encrypted bytes of one value, without the type of its plaintext |
| Term | A value that an index derives from a plaintext, so that a query can find the row. An equality term is one. The encrypted document of a `json_tree()` is a term too |
| Label | A partition or a bind that the output also states in the clear, such as a tenant. A labelled path segment is one of the path, such as `users` |
| Stored type | The type that a program writes to its database, such as the EQL type `TextEq` |
| Visitor | Code that is given the parts of an output, and builds a value from them. Each stored type has one |
| Tree | The output of a declaration that is data. Its shape is read when the code runs |
| Data form | A declaration as data, such as JSON that a language SDK sends |

## Decisions

Each decision here is the owner's.

### 25 and 26 December 2026

- A visitor decides how a label is stored. So a visitor is given the label as
  its own type, and not as encoded bytes.
- The value that encryption returns has each label unchanged, as its own type.
- The type of the tree in `recipher-aead` changes. The rule that
  `recipher-aead` writes no term and no label is dropped.
- A label, or a labelled path segment, is stated once in the output, at the
  place where the declaration states it. A visitor is given every label and
  the full path of each value.

### 27 December 2026

- A declaration states its plaintext. In Rust it does so with `.of::<T>()`.
- The stated plaintext says whether the value can be a null.

### 28 December 2026

- A decryption must expect each label that the caller gave at encryption.
- An EQL type keeps its labels as plain JSON, each under its own key.

### 29 December 2026

- No call converts between the output of a declaration in Rust and the output
  of a declaration as data. One visitor reads both.

### 30 December 2026

- A passthrough value keeps its Rust type in the output of a declaration in
  Rust. Nothing writes it to bytes and parses it again.
- A path has one segment for each node. A record states a segment, such as
  `users`, and each field states its own, such as `email`. A second
  `.path(..)` on one ciphertext does not compile.

### 2 January 2027

- The output of a declaration states a label once, at the place where the
  declaration states it. A visitor is given every label, and the full path of
  each value. A visitor chooses how its stored type keeps a label. The type can
  keep the label once, or keep a copy with each field. Stack Encrypt has no
  rule for this. The EQL types are expected to keep a copy of the label of a
  record in each field. That is a choice of EQL.
- The untyped tree route is removed first, before one call for a query is
  designed. The typed output is the one result of a declaration in Rust.
- A query struct states the plaintext of its query, with the attribute
  `plaintext`. The plaintext of a query is not always the plaintext of its
  field. `plaintext` is the type of the value that the call takes. So a range
  states a pair, `plaintext = (u32, u32)`.
- The query of a field takes only a value of the type that the field states.
- The derive of a stored record does not compare the copies of a label. The
  fields of one record can have different labels, and that can be valid. A
  field that was sealed under other labels does not open. The error is
  `Error::Aead`. That error does not say which field it was.
- The document of a `json_tree()` is a term. Its output is an `Encrypted` with
  `NoCiphertext` in the place of the ciphertext. There is no new shape.
- A visitor of any leaf reads a value with `NoCiphertext`. So one visitor reads
  a row with an email and a profile.
- A query of a `json_tree()` is an `EncryptedQuery` with no label. A range gives
  one `RangeQuery<JsonLeafQuery>`.
- A `json_tree()` states its plaintext with `.of::<T>()`, as a `ciphertext()`
  does. A `json_tree()` with no `of` has no typed output.
- The EQL type `JsonSearch` keeps its labels under the key `l`, as every other
  stored EQL type does. A document with no label keeps its bytes.
- A document that can be absent has the term `Option<JsonDocument>`. The EQL
  visitor gives an `Option`, and the integration writes SQL `NULL`.
- A query struct has no optional term. An operand with several optional terms is
  a flaw of EQL. A query operand of EQL v4 has one term, the term that its
  operator reads.
- A call can accept any value of a label, with `.expect(any::<K>())`. It works
  for a partition and for a bind.
- A label whose value is in the declaration takes no `.expect(..)`. An
  `.expect(..)` for it is a compile error.
- `EncryptedTerms<TERMS, LABELS>` is the name of an `Encrypted` with no
  ciphertext.

## The design

### The shapes

| Declaration | Its output | What the type says |
|---|---|---|
| `ciphertext().of::<T>()` with its adapters | `Encrypted<Ciphertext<T, SealedValue>, TERMS, LABELS>` | The plaintext, each term, and each label |
| `json_tree().of::<T>()` | `Encrypted<NoCiphertext, HList![JsonDocument], LABELS>` | That the value is a document with no ciphertext beside it, and each label |
| `sequence().each(..)` | `Vec<..>` of the output of an element | The output of each element |
| `record().field(..)` | `UnderContext<LABELS, Map<ENTRIES>>` | The labels that the record states, and the output of each field |
| `passthrough().of::<T>()` | `Passthrough<T>` | The type of the value in the clear |
| `declaration.query::<OP>()` | `EncryptedQuery<TERMS>` | Each term of the query |
| A declaration as data | `DynamicOutput`, a `Tree` | Only that it is a tree. Its variants state the shape |

`stack-encrypt` has the alias `EncryptedTerms<TERMS, LABELS = HNil>` for an
`Encrypted` with no ciphertext. So the output of `json_tree().of::<T>()` is also
written `EncryptedTerms<HList![JsonDocument], LABELS>`.

**One value.** An `Encrypted` has four parts: the ciphertext, the labelled
path, the terms, and the labels. `TERMS` and `LABELS` are lists of types,
written with `HList!`, in the order of the declaration. The ciphertext is a
`Ciphertext<T, SealedValue>`. Its `T` is the stated plaintext, and its
`SealedValue` the leaf.

The table names the `Encrypted` of `recipher-aead`. The examples use the shorter
name of `stack-encrypt` for a value with a ciphertext, `Encrypted<T, TERMS, LABELS>`.

An order index and a match index derive no term for a null. So under
`of::<Option<u32>>()`, the item of the order index `ore::<u32>()` is an
`Option<OreTerm<u32>>`. Under `of::<u32>()`, the item is an `OreTerm<u32>`. An
equality index derives a term for a null too, so its item is an `EqualityTerm`
under both.

**A JSON document.** `json_tree()` encrypts a JSON document so that it can be
searched. The encrypted document is one term, a `JsonDocument`, with the sealed
values in it. So the output has no ciphertext of its own. `NoCiphertext` is a
unit struct that marks the empty place.

Under `of::<Option<T>>()`, the term is an `Option<JsonDocument>`. A JSON `null` is
a document, and not an absent one.

**A sequence.** The `Vec` is in the order of the elements. A `sequence()` takes
no path, no partition, and no bind. So nothing is stated around the `Vec`.

**A record.** A `Map` has one `Entry` for each field, in the order of the
declaration. An `Entry` has the name of the field and the output of the field.
The name is not a path segment.

The `UnderContext` around the `Map` has the labelled path segments and the
labels that the record states. Both are empty when the record states none, so
every record has one shape. A batch of rows is a `Vec` of `UnderContext`.

**A query.** An `EncryptedQuery` has the labelled path and the terms. A query
has no ciphertext, because there is nothing to decrypt, and no label. Its
partition is in the context that the term is derived under. A query for
`op::Between` has one term, a `RangeQuery` of the terms of its two bounds.

A query of a `json_tree()` is an `EncryptedQuery` too, with no label. The term is
a `JsonQuery` or a `JsonLeafQuery`, as the operator needs. A range gives one
`RangeQuery<JsonLeafQuery>`.

### Terms and labels as types

A kind of term is a type that implements `Term`. A kind of label is a type that
implements `Label`. A new kind is one new implementation. No visitor trait
changes for it.

A visitor is given each term with a generic type. The visitor asks for the kind
that it stores, as in `term.downcast::<EqualityTerm>()`, and is given the real
type. When the term is of another kind, `downcast` gives the term back. The
trait gives no name and no bytes, so a visitor keeps only the kinds of term
that it names.

A label has a `KEY`, such as `tenant_id`, and a `Value` that serializes. So a
visitor can keep a label of a kind that it does not name. The visitor picks the
encoding of the value. `DeserializeLabel` reads the label back, as its own
type, from the form that the visitor chose.

### Where a label is stated

The rule of one place for each label applies to a labelled path segment too:

| The declaration states it on | The output has it in |
|---|---|
| One value | The `Encrypted` of that value |
| A record | The `UnderContext` around the `Map` |
| A record in a sequence | The `UnderContext` of each row |
| The record of a field that is encrypted alone | The `Encrypted` of that field, before the labels of the field |

A partition, a bind, or a path segment that is not a label is in the encryption
context only.

For a value in a record, a visitor is given the labels and the segments of the
record first. Those of the value follow. A visitor has no method for an
`UnderContext`, so it cannot tell where the output states a label.

A program can move a field from the record of one tenant to the record of
another. The error that the program then sees depends on how the stored type
keeps the label. So this plan states no single error for a moved field.

A stored record that the derive writes gives back one set of labels: those of
its first encrypted field. A later field that was sealed under other labels
does not open. The error is `Error::Aead`, after the key request.

### The visitor

Three traits read an output. A stored type implements the ones it needs:

- `Visitor<LEAF>` is given each shape. Its methods are `encrypted`, `sequence`,
  `map`, and `passthrough`. An `EncryptedQuery` is read with `encrypted` too.
  Each method refuses the shape unless the visitor implements it.
- `OutputVisitor<LEAF>` is given each part of one value. Its methods are
  `ciphertext`, `path`, `label`, and `term`.
- `EntryVisitor<LEAF>` is given each field of a record, with its name.

The parts of one value come in one order: the leaf, the full path, each label,
and then each term. The visitor owns the leaf, the path, and each term. The
visitor borrows each label, because one label can apply to many values. The
path method is not called when the path is empty.

The leaf has no plaintext type. So one visitor reads every field of a record,
whatever the plaintext of each field is.

A visitor of any leaf reads a value with `NoCiphertext`. The method `ciphertext`
is not called for that value. So one visitor reads a row with an email and a
profile. `NoCiphertext` is also the leaf type of the visitor of a query.

There are two ways to read an output:

- `output.transcode::<STORED>()` is checked when the code is compiled. The
  stored type implements `Transcode` for each output that it is built from. An
  output of another plaintext, or with other terms, does not compile.
- `output.read(visitor)` takes any output. The visitor refuses a wrong shape or
  a wrong term when the code runs.

`IntoOutput` is the way back. A stored type gives back the output that it was
built from, and the declaration decrypts that output. One visitor reads a typed
shape or a tree, with the same calls for each. A tree has a value in the clear
as encoded bytes, and the visitor reads the value through the same method.

Only sealed bytes are authenticated: the leaf, and the sealed values in a
`JsonDocument`. A value in the clear is not. A visitor is given the terms, the
labels, the path, and the names of the fields as the output has them, with no
check. Decryption checks the path and the labels. See [Decryption](#decryption).

### Which crate defines what

| Crate | It defines | It does not name |
|---|---|---|
| `recipher-aead` | The shapes, the ciphertext around a leaf, `NoCiphertext`, the tree, the visitor traits, and the traits `Term` and `Label` | Any kind of term or label |
| `stack-encrypt` | The kinds of term and label, the leaf `SealedValue`, the declarations, and the data form | Any EQL type |
| `eql-bindings` | The EQL types. A visitor builds each one | Any declaration |
| A language SDK | A visitor that builds values of its language | Any stored type of Rust |

**An EQL type.** A visitor builds an EQL type from the output of one value:

- the labelled path has two segments: the table, then the column. The record
  states the first, and the field states the second. The two segments become
  the key `i`;
- the leaf becomes the key `c`;
- each term goes under the key of its kind, such as `hm` for an equality term;
- each label goes in `l`, as the JSON of its value under its own key. So a
  tenant of 42 is `"l":{"tenant_id":42}`. A value with no label has no `l`.

An EQL type refuses a term that it has no key for. It also refuses an output
that lacks a term that it needs.

A visitor builds the EQL type `JsonSearch` from the output of a `json_tree()`:

- the keys of the document take the place of `c`;
- each label goes in `l`, as for every other stored EQL type. The SQL check
  `eql_v4_is_valid_json_tree_document_payload` accepts `l`. So does the Rust type
  of the stored document, `JsonTreeDocument`. A document with no label keeps its
  bytes;
- for a document that can be absent, the visitor gives an `Option`. The
  integration writes a `None` as SQL `NULL`.

**A query struct.** A query struct is the operand of a query, such as
`TextEqQuery`. A visitor builds it from an `EncryptedQuery`. The attribute
`plaintext` states the type of the value that the call takes. So the struct of
a range over a `u32` states `plaintext = (u32, u32)`.

A query struct has no optional term. An operand has one term, the term that its
operator reads.

**A language SDK.** Its visitor builds values of its language from any shape.
An output can also go to a language SDK as the transport bytes of
`recipher-frame`. Those bytes have a node for each term and each label. The key
above the node of a term says its kind.

The document of a `json_tree()` is one term node in those bytes. The node has the
JSON text of the encrypted document.

### The stated plaintext

A declaration states its plaintext with `.of::<T>()`. The type never comes from
the value that is encrypted. A literal such as `7` would otherwise give an
`i32`, whatever the column is. The stated plaintext does three things:

- **It types the output.** `ciphertext().of::<i32>()` gives an
  `Encrypted<i32>`. An `IntegerEq` is built from that output. It is not built
  from an `Encrypted<i64>`.
- **It checks the value.** The compiler checks a single value, and a field that
  is encrypted alone. A field of a whole record, or an element of a sequence,
  is checked when the code runs, before any key request.
- **It says whether the value can be a null.** `of::<Option<i32>>()` takes a
  null, and `of::<i32>()` refuses one.

A `passthrough()` and a `json_tree()` state their plaintext the same way. A
declaration in Rust that states no plaintext has no typed output. Asking for one
does not compile, and the message of the compiler names `of`. The same rule
applies to each field of a record, and to the element of a sequence.

A declaration as data states a kind of value by its name, such as `uint32`. A
flag says whether the value can be a null. The data names no Rust type. Data
that states no plaintext for a ciphertext is refused with `no_plaintext`,
before any key request.

The leaf does not say the stated type in the clear. A leaf that is read back
from a database is checked by its length, for a plaintext of a fixed width. So
the leaf of an `i64` is refused as an `i32`. Decryption checks the type of the
opened value, and refuses another type with `Error::OpenedType`.

### Decryption

The declaration that encrypted a value decrypts its output, with
`.decrypt_typed(output, &cipher)`. The caller states each label that it expects,
as in `.expect(TenantId(42u64))`:

- A label that the caller gave at encryption needs one. Without it, the call
  does not compile.
- A label whose value is in the declaration takes none, with a value or with
  `any`. The label is compared with the value in the declaration. An
  `.expect(..)` for it is a compile error.
- A bind that a record reads from one of its passthrough fields takes none,
  because each row has its own value. If the bind is a label, the label is
  compared with that field. If not, a changed field stops the leaf from opening.
  The error is then `Error::Aead`, after the key request.
- A partition that a record reads from one of its passthrough fields needs one,
  with a label or without one. Without it, the call does not compile. The
  expected tenant is compared with that field. A label is compared with it too.
- A field that is encrypted alone has no other field to read. The caller gives
  the value at encryption. So a label there needs one, for a bind too.
- For a tenant, the caller passes its own tenant. For a unique ID, the caller
  passes the key of the row, and not the label that is beside the value.

A call can accept any value of a label, with `.expect(any::<TenantId<u64>>())`.
That form is for a query across tenants, in a program that may read the values
of every tenant. `any` is in `stack_encrypt::decrypt`, and returns an
`AnyValue<K>`. It works where a call takes an expected value: for a partition,
and for a bind.

`any` turns off one check: the comparison with a value of the caller. A label
that a record reads from a field is compared with that field. A value opens only
under the context that it was sealed with. The query is then the only tenant
check.

A label of the output is compared with the value that the declaration has, or
with the field that the record reads. A label is also compared with the value in
`.expect(..)`, when there is one. The labelled path is compared with the labelled
segments of the declaration. A path is refused when the declaration labels no
segment. All of these checks are made before any key request.

A label or a path that differs is refused with `Error::ContextMismatch`. So is a
passthrough field that differs from the expected tenant.

A label or a path that the declaration states and the output lacks is refused as
malformed input.

The output states no partition and no bind that is not a label. The caller gives
the value again, the declaration has it, or the record reads it from a
passthrough field. A wrong value that no check finds fails after the key
request, because the leaf does not open.

Decryption opens the `JsonDocument` of a `json_tree()`, and drops every other
term of the output. In Rust, an output with a term that the declaration has no
index for is of another type, so the call does not compile. A tree can have such
a term. A declaration as data drops that term too, and opens the value.

No compiler checks the call for a declaration as data. So four more cases are
refused when the code runs, before any key request:

- a label that the caller gave at encryption and does not expect;
- an `.expect(..)` for a label whose value is in the data, with a value or with
  `any`, for an empty sequence too;
- a tree of another shape than the declaration;
- a value of another kind than the stated plaintext.

### The data side

A declaration as data returns a `DynamicOutput`. That type is a `Tree` with the
same parts as a typed output. Its variants are `Value`, `Sequence`, `Map`,
`UnderContext`, and `Passthrough`. A `Value` has an `Encrypted` in it, with a
`CiphertextOfKind<SealedValue>`, a `Vec<DynamicTerm>`, and a
`Vec<DynamicLabel>`. The kind of the ciphertext is a value, and not a type.

One tree can have a sealed value and a document in it. That needs two things:

- A `DynamicOutput` has one ciphertext type for the whole tree. That type must
  allow a value with no ciphertext.
- `DynamicTerm` must have a variant for each of `JsonDocument`, `JsonQuery`, and
  `JsonLeafQuery`.

`DynamicTerm` and `DynamicLabel` are enums with one variant for each kind. Each
variant gives the visitor the real type of its kind, such as `EqualityTerm`.
The value of a label serializes as the value of the same label in Rust does.

So the same visitor builds equal stored values from both outputs, apart from
the encrypted bytes. The options of a match index are an open question: see
[Not decided](#not-decided). Each declaration decrypts its own output.

## Not decided

**The data form of a `json_tree()` and of its query.** How data states each one
is open. [The data side](#the-data-side) says what their output needs.

**A stored record that is read in part.** A query can select some columns of a
row. A typed `Map` has an entry for every field of the declaration, so it
cannot say that a field is missing. How such a record is decrypted is open.

**An empty sequence and an empty record.** It is open whether the output marks
each one. If it does, a visitor is given each marker.

**A label on a sequence.** A `sequence()` states no label. So the label of a
record in a sequence is stated once for each row. It is open whether a
declaration can state a label once for all the rows.

**The options of a match index in the data form.** In Rust, the type of a match
term names its options, as in `MatchTerms<C>`. A tree gives
`MatchTerms<MatchIndex>` under any options. So a visitor that asks for
`MatchTerms<C>` refuses the term from a tree. How the data form names the
options is open.

**A kind from another crate.** `DynamicTerm` and `DynamicLabel` have a fixed
set of variants in `stack-encrypt`. A kind of term or label that another crate
defines has no data form.

**The names of the calls.** These are open: the name of the one call for a
query, and whether it returns an `EncryptedQuery`, a query struct, or either.
The final names of `.typed()` and `.decrypt_typed(..)` are open too.

## What this replaces in the one-walk plan

This plan takes the place of these statements in the one-walk plan:

| The one-walk plan says | In this design |
|---|---|
| Every declaration returns a `StackCipherText`, a map of each node under its output key | A declaration in Rust returns the typed output of its shape. A declaration as data returns a `Tree` |
| A record is a `Map` in a `StackCipherText`, and a batch is a `Sequence` of `Map` | A record is an `UnderContext` around a typed `Map`. A batch is a `Vec` of them |
| A term and a label are each a node of bytes. The map key above a term says its kind | In Rust, each is its own type, and a visitor is given that type. The transport bytes have the nodes |
| A typed value in Rust is built from the tree by a visitor | It is built from the typed output by a visitor. The same visitor reads a tree |
| A query returns a `StackCipherText`, with a node for the path and for each labelled partition | A query returns an `EncryptedQuery`, with the labelled path, the terms, and no label |
| Decryption opens the fields that a stored record has. The output type decides what a missing field gives | How a record that is read in part is decrypted is open. See [Not decided](#not-decided) |
| `.expect(..)` is optional | A label that the caller gave at encryption needs `.expect(..)` |
| One value takes several path segments, as in `.path(users).path(email)` | A path has one segment for each node. A second `.path(..)` on one ciphertext does not compile |
| A term that the declaration has no index for is always ignored at decryption | In Rust, an output with such a term is of another type, and the call does not compile. A declaration as data drops the term |
| With an order index at the top of a call, an `Option` does not compile | `of::<Option<u32>>()` with `ore::<u32>()` takes an `Option`. Its term is an `Option<OreTerm<u32>>` |

Where the two plans differ, this plan applies. The rest of the one-walk plan
applies as it is written. That includes one walk of a record, the order of the
context components, and the bytes that go to a language SDK.

The stored bytes of each EQL type are the same under both plans, with one
exception. A `JsonSearch` with a label has the key `l`. A document with no label
keeps its bytes.
