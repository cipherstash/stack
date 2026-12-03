# One walk for a record, and host-built stored types

Status: draft, 1 December 2026, updated 3 December 2026. A spike of step
1.4 is in draft PR #2043. That PR is not for merging. Nothing else in this
plan is built. Decisions by Dan Draper:

- Encryption works as serde does. Any plaintext structure gives one
  `StackCipherText`. A record is a `Map`, and a batch of records is a
  `Sequence` of `Map`.
- One walk of a record reproduces what is stored today. No stored format
  changes.
- A record's plan implements `EncryptTarget`. The plan builds an interim
  step with the combinators, and the cipher seals that step.
- The tree crosses to a language binding in the transport codec.
- Each language defines its stored types, and builds them from the tree with
  a deserializer and a visitor. The resolvers are removed.
- A term is a node of its own in the tree. The node contains bytes only. The
  map key above the node says what kind of term it is.
- A query comes back as a `StackCipherText` too. That is the second phase.
- The public API may change.

Decisions from the spike, made on 2 December 2026 and 3 December 2026:

- A record is walked once, by one sink that `stack-encrypt` builds from the
  plan. The caller adds no adapter sink. Where the record sink needs
  something from `vitaminc-aead`, `vitaminc-aead` changes.
- The encrypt sink holds no context. One function derives each leaf's
  additional authenticated data (AAD) from the leaf's place in the tree.
- A value staged for encryption is a `Node<Plaintext>`. Only
  `target::Pending` is called `Pending`.
- `Cipher` is the only cipher trait. A tree is sealed with a closure, as it
  is opened. `AsyncCipher` is deleted.
- The AES-256-GCM cipher moves into `vitaminc-aead`, and
  `vitaminc-normalize` moves into this repository. Nothing here then depends on
  `vitaminc-encrypt` 0.10.
- The readability refactor of the dynamic record path (#2042) merges first.
  The pull requests of step 1.4 stack on it.

Stored data fixes one format, so this plan does not choose it. An EQL
value's `c` is the text `stack-encrypt:1:` followed by base64 of the sealed
leaf. Production data has that form.

Code is cited as it stands on `next` at `54e647124`.

## Contents

- [Summary](#summary)
- [Why](#why)
- [The design](#the-design)
- [What was checked](#what-was-checked)
- [Checks to make first](#checks-to-make-first)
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

Rust still does the sealing, the term derivation, and the context binding.
The format of a stored type is written once for each language.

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
  `packages/stack-encrypt/src/dynamic/record.rs:2385`).

The pieces for one walk exist in `vitaminc-aead`: `Sink`, `Tee`
(`packages/vitaminc-aead/src/plaintext/tee.rs`), `EncryptSink::root`
(`packages/vitaminc-aead/src/encrypt_sink.rs:273`), and `Either`
(`packages/vitaminc-aead/src/typed.rs:856`). The first decision record of
`vitaminc-aead` says "Encrypt-plus-terms is `Tee(EncryptSink, Terms)` with
no special wrapper". Stack Encrypt runs each piece alone, once for each
field.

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
(`packages/stack-encrypt/src/dynamic/query.rs:281`). Its operand has one of
four fixed shapes (`:290`). The answer crosses through serde. Each language
SDK has a second reader for the answer, such as Go's `parseQueryTerm`
(`languages/golang/encrypt/query.go:184`). A query with more structure than
those four shapes has no form to use.

## The design

| Part | Where it runs | What it does |
|---|---|---|
| The walk | Rust, `stack-encrypt` | Visits the record once. A record sink gives each field the sinks its plan asks for |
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

The field's context is the plan's, as it is today. The resolver uses the
plan's parts under the field's label
(`packages/eql/crates/eql-bindings/src/encryption/targets.rs:448`). So a
plain field `email` under `users` has the same context as the EQL type
`TextEq` for `users.email`. Its equality term is therefore the same.

A match term is the same only when the plan field asks for the options that
the type fixes. That is why step 1.1 comes first. The experiments checked
equality and match only. The order types, `TextSearch`, and the JSON types
are in the checks to make first.

## What was checked

Three experiments ran. The first two are on local branches. The third is
draft PR #2043. None of them is for merging.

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

**One sink for a record, sealed in one pass (#2043).** The spike is built on
#2042.

A value and a record follow the same three steps. The walk gives a tree of
plaintext leaves. One key request follows. Then one pass seals the leaves
and keys the terms.

| Check | Result |
|---|---|
| A record walked by `RecordSink`, with the context field last in the row | Every field has its context when the walk ends |
| One key request for the record, then one seal | Today's `record::decrypt` opens the result |
| The spike's `open_record` on a record that today's path stored | The record opens. Each path opens the other's records |
| A record sealed for one tenant, opened as another | Refused |
| A field the plan does not name, a missing field, and a scalar in place of a record | Each one refused |
| The value path, after `PendingStackCipherText` and the adapter cipher were removed | The fixture tests pass with their expected bytes unchanged. The Go tests that open records sealed before the spike pass |

The record sink needed two additions to `vitaminc-aead`, and no change to
`Sink`, `MapSink`, or `SeqSink`:

- `Option<S>` is a sink when `S` is one, so a field can have a sink or none.
- `EncryptSink::into(place)` writes its tree into a place the caller lends.

Each field gets its own key descriptor, from the one function that states a
field's context (`field_context`). That is the change the first experiment
did not try.

The record sink is in tests only. It does not yet cover:

- type checks, nulls, absent fields, and batches;
- match terms, order terms, EQL targets, and the JSON index;
- queries, the expected context, and the kinds of error.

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
| `TextSearch` | Its filter is the filter of `TextMatch`, with one difference: text that cuts no token. See below. The check needs only today's tree and the experiment's deserializer |

Each check is done when the host type builds the bytes Rust builds.

### The JSON check

The JSON check has to change Stack Encrypt before a host type can be tried.
The reason is the route a JSON document takes to a stored type today.

A scalar type has a route through the tree. The type's plan field lists
the outputs the type is made of. `TextEq` asks for `outputs: ["c", "eq"]`, and
the field comes back as a map with those two keys. The host type reads the
map.

A JSON document has no such route:

- **A plan cannot list the JSON index as an output.** A `json` field has to
  name a target that stores a document, such as `JsonSearch`. A plan that
  lists the index as an output is refused with `JsonIndexPending`
  (`packages/stack-encrypt/src/refusal.rs:923`,
  `packages/stack-encrypt/src/dynamic/kind.rs:116`).
- **The target builds the stored value in Rust.** The JSON index returns one
  document: a key header `h`, the entries `sv`, and the containment
  projection `q`. Rust's EQL type is that document's JSON with `v` and `i`
  added (`packages/eql/crates/eql-bindings/src/v4/json_tree.rs:481`). The
  resolver returns the result as finished JSON bytes. The document is never
  a node of the tree.
- **A JSON operator needs the target too.** A query reads the index's
  options from the field's target, and a field with no target has none
  (`packages/stack-encrypt/src/dynamic/query.rs:833`).

So the check has two parts, in this order:

1. Stack Encrypt admits the JSON index as an output of a plain `json` field,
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

The types differ only for text that cuts no token: empty text, one letter,
or separators alone.

| Type | Text that cuts no token |
|---|---|
| `TextMatch` | Refused with `EmptyTermText` (`encryption.rs:434`) |
| `TextSearch` and `TextSearchOre` | Stored with an empty filter (`encryption.rs:498`) |

The rustdoc gives a reason (`v4/mod.rs:104`). `=` and `<` still find a
search value through `hm` and its order term. A `TextMatch` value with an
empty filter is a row that no operator can find.

So the two host types differ by one rule. `TextMatch` refuses a match term
that has no positions, and `TextSearch` accepts it. The check covers that
rule, and a value that is built from three terms.

## Phase 1: the record path

| Step | What | Depends on |
|---:|---|---|
| 1.1 | Go's plan carries match options | Nothing |
| 1.2 | The tree codec takes any leaf | Nothing |
| 1.3 | A term node, and a length on a passthrough node | #2003, 1.2, and an answer to open question 3 |
| 1.4 | One walk of a record | #2042. The walk writes term nodes once 1.3 is in |
| 1.5 | A deserializer and a visitor in Go and TypeScript | #2003, 1.3 |
| 1.6 | The stored types in each language | 1.1, 1.5, and each type's check above |
| 1.7 | The resolver removed | 1.6 done for every EQL v4 type |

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
(`packages/stack-encrypt/src/dynamic/record.rs:1206`). Go's plan cannot send
them, for two reasons:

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
node, such as `eq`, says that. This is the rule today (`IndexSpec::key`,
`packages/stack-encrypt/src/target/index.rs:127`).

What the node gives every reader:

- A term stops looking like plaintext. Today a term and a passthrough field
  are the same kind of node. Only a passthrough can contain plaintext.
- A reader can tell a term by its kind. Record decrypt does not change in
  this plan. It takes the `c` and `passthrough` outputs by the plan's keys
  today (`packages/stack-encrypt/src/dynamic/record.rs:1852`).
- A reader takes a length and then the bytes.

A new kind of term needs no change to the codec in any language. The limit
is that nothing in the tree refuses a type that reads the wrong entry. The
stored types are generated from one catalog and compared with Rust's bytes.
That comparison is the check that catches a wrong read.

**The passthrough length (proposed, not yet agreed).** A passthrough node is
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
  - `walk` (`packages/vitaminc-aead/src/walk.rs:162`) has to do something
    with a term node. Open question 3 asks what. This step cannot start
    until that question has an answer.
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
(`:182`). Its default refuses, as the default of every other method does.

This plan adds no conversion from a tree's bytes to a typed term. The types
that read a term from a tree are in Go and TypeScript. A Rust type that has
to read one needs that conversion first.

No stored data changes. The transport codec's own documentation says "This
encoding has no stability guarantee". The storage profile encodes values,
not trees.

Done when Rust and Go agree on the new bytes in the shared corpora, and
every existing record test passes with terms as term nodes.

### 1.4 One walk of a record

The record's plan becomes an `EncryptTarget`. Encrypting a record is one
walk of the source into a record sink, one key request, and one seal.

The spike (#2043) does this with one sink. Open question 17 asks whether
the plan still has to be an `EncryptTarget` as well.

How the walk works, as the spike does it:

- **A record sink in `stack-encrypt`, built from the plan.** The record sink
  sends each field's value to the sinks the plan names for the field. Those
  are the encrypt sink and a term sink for each index. When the walk ends,
  the record sink settles each field's context.
- **The encrypt sink holds no context.** It gives a tree of plaintext
  leaves, a `Node<Plaintext>`. One function derives each leaf's AAD from its
  place when the tree is sealed or opened.
- **One key request, then one pass.** The request has a key descriptor for
  each field. The pass seals every leaf and keys every term.
- **No trait changes.** `Sink`, `MapSink`, and `SeqSink` stay as they are.
  The caller has no adapter sink. The first experiment needed one, about 70
  lines. The spike needed two small additions to `vitaminc-aead` in its
  place (see [What was checked](#what-was-checked)).
- **A batch.** Each row is its own root, as in the first experiment. So a
  row is sealed as if it were alone, as today. The spike has no batches yet.

What has to be built beyond the spike:

| Piece | Today | In the walk |
|---|---|---|
| Equality terms | `terms(value)` alone, for one scalar (`packages/stack-encrypt/src/sem/mod.rs:664`) | The `Terms` sink of `vitaminc-normalize`, in the `Tee` |
| Order terms | `order_terms(target, value)` alone (`sem/mod.rs:1935`) | `Terms::by(Order::new(target))`, in the `Tee` |
| Match terms | No sink. `MatchTerms` takes text | A small sink that keeps a wiped copy of the text, as `match_deferred` does (`sem/mod.rs:1450`) |
| The declared type | `check_field` reads the whole value and converts it before sealing | A sink in front of the others |
| Key descriptors | One descriptor for every key in a tree (`packages/stack-encrypt/src/target/core.rs:105`, and `:161` on open) | A descriptor for each field's part of the tree, as the spike has. The ZeroKMS protocol already takes one for each key (`packages/stack-kms/src/payload.rs:7`) |
| Nulls, scopes, bindings, passthrough | Handled for each field | Handled by the record sink. The spike has a context field and passthrough, and none of the others |

The walk needs no key for any term. A sink produces a normalised encoding,
and the keyed step runs afterwards with the keyset.

**The seal.** The first experiment sealed each field through its own
pending and merged the pendings, as today's code does. The spike seals the
whole tree in one pass, with a descriptor for each field. So step 1.4 does
not need to keep the merge.

Two parts stay as they are and join the record's one key request:

- **The JSON index.** Its walk needs the keyset, because it derives
  selectors and tokens under the index key
  (`packages/stack-encrypt/src/json/derive.rs:848`). To the record's walk, a
  JSON document is one scalar.
- **A field that names a stored type**, until step 1.7 removes the resolver.

Decrypt does not have to change in this step. Today's `record::decrypt`
opens every tree the spike builds. The spike also has `open_record`. It makes
one key request and one pass, and it opens what today's path stores.

Removed: `into_raw_fields`, `lift`, `FieldShape`, and the hand-building in
`shape_record`.

**The pull requests.** Step 1.4 reaches `next` in this order. Each pull
request stacks on the one before it.

1. **The readability refactor (#2042).** Renames and moves in the dynamic
   record path, with no change in behaviour.
2. **The AES cipher moves into `vitaminc-aead`.** A copy of the parts of
   `vitaminc-encrypt` 0.10 that this repository calls, behind an `aes`
   feature. The leaf format types become private. The deprecated `Aad` and
   `AadPiece` names go. The AES backend wipes the plaintext before it
   frees the buffer. It does not depend on the new design.
3. **`vitaminc-normalize` moves into this repository.** First an unchanged
   copy, then its changes, as with `vitaminc-aead`.
4. **One walk for a value.** The encrypt sink holds no context. A staged
   value is a `Node<Plaintext>`. A tree is sealed and opened by closure.
   `AsyncCipher` and the other APIs the spike removed go here. This changes
   `stack-encrypt`'s public API, and `eql-bindings` names a `stack-encrypt`
   version. So that version reaches crates.io before `eql-bindings` is
   published with it.
5. **The record sink takes over the record path.** It is given what the
   table above lists. Then today's record path is deleted. This may take two or
   three pull requests.
6. **Clean-ups.** The `CipherText` alias, the `E` parameter, whether
   `decrypt_through` can merge with `open_opaque`, `KnownLogical`,
   `UnknownLogicalId`, `vitaminc-aead`'s first decision record, and the
   changelogs.

Every one of these pull requests:

- keeps stored bytes unchanged. The fixture tests, and the Go tests that
  open records sealed before the change, pass unchanged;
- runs the full check list, not only the tests. The list is `cargo fmt`,
  clippy, doc examples, and rustdoc. It also has the Go guests with
  `go test`, the EQL crates, the fuzz builds, and mutation testing on the
  changed lines;
- runs the AES tests on the RustCrypto backend as well as on aws-lc-rs.

Done when:

- the record conformance suites pass with their expected files unchanged;
- a record sealed before the change opens after it, and the reverse;
- the tests that count key requests still count one for a batch;
- no field's value is copied into a frame of its own;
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
  package is not needed now. See the open questions.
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
  of node adds a method to the interface. That change breaks a type that
  does not embed the default. See the open questions.

**TypeScript needs the tree first.** Today the package gives TypeScript one
opaque `Ciphertext`, for a single value
(`languages/typescript/packages/recipher-js/crate/src/ciphertext.rs:34`). No
call returns a record's tree.

So the TypeScript half of this step starts with two native calls:

- one that returns a record's tree as transport bytes;
- one that takes a tree back, for decrypt.

PR #1776 adds records to the package in another form. See the open
questions.

Rules for both:

- **One parser for each language.** Outside tests, Go decodes the tree in
  one place (`languages/golang/encrypt/records.go:93`, through a wrapper).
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

- the prefix on `c`, and its base64;
- the hex of an equality term;
- the list of positions in a match filter. A match term is its positions as
  little-endian `u16` values
  (`packages/stack-encrypt/src/sem/mod.rs:933`).

Two rules move to the host type, because the guest no longer has the type:

- **Empty match text.** Rust's `TextMatch` refuses it in the guest. A plain
  plan seals it and returns an empty term, so the host's `TextMatch` refuses
  it. The host's `TextSearch` stores it with an empty filter, as Rust's
  does.
- **The stored `i`.** Rust's `TextEq` refuses a stored value whose `i` names
  another column. See the open questions.

Rust's own types in `eql-bindings` stay. Rust programs use them, and they
are the reference. A conformance suite compares each language's value with
Rust's, for every type, under the test key source. The suite compares `c` by
opening it.

The order of work is the scalar text types, the order types, `TextSearch`,
then the JSON search types. The experiment covered two of the scalar text
types.

**The type catalog.** Today the list of EQL types comes from the resolver
(`packages/stack-encrypt/src/dynamic/target.rs:563`). Go's
`Checker.Targets` asks the guest for the list
(`languages/golang/encrypt/checker.go:73`), and `stashgen` reads it from
there (`languages/golang/stashgen/engine.go:102`).

After step 1.7, no resolver answers. This plan proposes that `eql-codegen`
writes the catalog into each language, beside the types. See the open
questions.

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
  `packages/stack-encrypt/src/dynamic/record.rs:177`), and the refusal
  `NoEqlNode`.
- The `"eql"` form of a query's answer (`query.rs:392`), and the SQL domain
  in the answer. Both exist because a resolver returns finished EQL JSON.

Issue #2033 asks for the `eql` key, the refusal, and the query form to be
renamed. This step removes all three. Under this plan the TypeScript SDK
never reads the `eql` key, because its types ask for plain outputs.

Two mentions of EQL stay in `stack-encrypt`. This plan does not change them,
and #2033 says to leave both:

- The JSON query operands. They serialize to EQL's `eql_v4.query_json_*`
  forms (`packages/stack-encrypt/src/json/query.rs:403` and `:434`).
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

## Phase 2: queries

| Step | What |
|---:|---|
| 2.1 | The dynamic query path returns a `StackCipherText` |
| 2.2 | Query types read it with a visitor, in each language |
| 2.3 | `QueryTerm` and each SDK's second reader are removed |

Phase 2 needs steps 1.3, 1.5, and 1.7. After step 1.7 no resolver builds a
query, so the answer has one form to change. Phase 2 does not need step
1.4.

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

The operator, the fidelity, and the index leave the answer. They describe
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

**A deprecated `QueryTerm` in Go (to consider).** The Go SDK is the only
SDK that programs use today. So Go could keep its `QueryTerm` for a time,
marked deprecated, and build it from the new tree. Three facts apply:

- A program cannot call `Cipher.QueryTerm` itself. The method takes a plan
  type from an `internal` package
  (`languages/golang/encrypt/query.go:140`).
- A generated file calls `Term`, `Range`, and `NullTerm` in `gensupport`
  (`languages/golang/encrypt/gensupport/field.go:121`, `:131`, and `:143`).
  Each returns a term's bytes.
- A generated file names the version of its layout
  (`languages/golang/encrypt/gensupport/gensupport.go:35`). A file from
  another layout does not compile.

So the shim matters most for a generated file that was written before the
change. Nobody has checked whether steps 1.6 and 1.7 already change that
layout. See the open questions.

This is not a small change. `QueryTerm` and its operand are public. Outside
tests, 12 Rust source files name `QueryTerm` today: seven in
`stack-encrypt`, two in `eql-bindings`, and three in the Go guest.
`packages/eql/crates/eql-codegen/src/targets.rs` names it too, and so do six
files of the Go SDK. Three conformance suites read the operand.

Done when each SDK has one reader for records and queries, and the query
conformance suites pass on the new form.

## What does not change

- **Stored bytes.** The sealed leaf, every EQL value, every term's bytes,
  and the prefix on `c`. A change to stored bytes during this work is a
  defect.
- **Where the security is.** Rust does the sealing, the term derivation,
  and the context binding. A host type formats bytes that Rust gave it.
- **The number of key requests.** A call makes one, for any number of rows
  and fields.
- **What a stored value authenticates.** A map's membership and a
  sequence's order are still not bound. A passthrough field is still not
  authenticated.
- **Rust's typed API.** The derive emits combinators only, and the
  `eql-bindings` types stay.

## Checks that must move with the code

| Check | Step | What happens |
|---|---|---|
| `conformance/stack-encrypt/v1/record-raw-frames-v1.cases.json` | 1.3 | Its cases are transport bytes, so they are regenerated |
| The `ciphertext_malformed` section of `conformance/vitaminc-aead/value-conformance.json` | 1.3 | Has new cases for the new kind and the length |
| Go's `FuzzUnmarshalCipherText` and its seeds, which #2003 adds | 1.3, 1.5 | Covers the new reader |
| The record suites' expected files | 1.4 | Must not change |
| The tests that count key requests | 1.4 | Must not change |
| A shared corpus of trees and refused inputs | 1.5 | New. Run by Rust, Go, and TypeScript |
| Refusal tests for one field of a record of several fields | 1.4 | New: a leaf under another field's root, and a wrong descriptor or lock context |
| A stored-type conformance suite against Rust | 1.6 | New. It covers the two refusals that move to the host type |
| A drift check for the generated TypeScript types | 1.6 | New, like `types:check` for Go (`.github/workflows/test-eql.yml:768`) |
| `scripts/__tests__/go-release-artifact.test.mjs` | 1.7 | It expects five guests (`:166`). The number becomes three |
| `scripts/__tests__/stack-exchange-conformance.test.mjs` and `scripts/__tests__/go-binding-test.test.mjs` | 1.7 | Both require the task `wasm:guest:build:eql:deterministic` (`:378` and `:124`) |
| The EQL guest builds in `.github/workflows/tests-golang.yml` | 1.7 | Removed (`:242` and `:245`) |
| The suites that read a query's operand | 2.3 | Move to the tree form |
| The mutation gate on `stack-encrypt` | 1.4 | New sinks need tests that fail under each mutant |

Issue #2004 is the differential fuzzing of the Go codec against the Rust
codec. After step 1.3, that fuzzing covers the new node.

## What this changes elsewhere

- **The TypeScript SDK plan**
  (`docs/plans/2026-11-22-recipher-typescript-sdk.md`). Its EQL extension
  becomes TypeScript types with visitors, with no extension inside the
  cipher. A query value comes from the query type, not from the `domain` of
  a `QueryTerm`. The plan says that a `match` index takes no options. That
  is no longer true for a type that fixes them.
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
  `i`. They are rules of the EQL types. Each language then has a copy, so
  the conformance suite has to cover both.
- **Decision records.** This plan needs a record of its own. That record
  changes what three records of `stack-encrypt` describe
  (`packages/stack-encrypt/docs/adr`):
  - the target model (0003);
  - how a binding enters (0007, with its amendment for the EQL guest);
  - the query term (0009).
- **Draft PR #2031.** That PR builds typed records that cross through
  serde. This plan did not choose that form.

## Not in this plan

- The move of `vitaminc-prf` and `vitaminc-ore` into this repository. The
  steps above use their sinks as published. The match sink can go in
  `stack-encrypt`, as the order sink is in `vitaminc-ore`. `vitaminc-normalize`
  does move, in step 1.4.
- A plan for a nested record. One walk makes it possible. Today a plan
  names top-level fields only.
- The developer API of the TypeScript SDK. A sketch exists, and it belongs
  to the TypeScript SDK plan. In the sketch:
  - a record is an object of fields;
  - an EQL type goes by its catalog name;
  - a field that is not an EQL type is made with a builder.
- A new name for `"null": "sql"`, and the naming of errors and refusals.
- The Python SDK.

## Open questions

1. Context rules: do a record's context rules belong in `stack-encrypt` or
   in the cipher's data model? Answered: in the record sink in
   `stack-encrypt`, with no adapter sink in the caller. The spike changed no
   sink trait.
2. Passthrough: does a passthrough node get a length? Step 1.3 proposes
   one.
3. A term outside a record: what does opening a tree do with a term node
   when no plan says to skip it? Step 1.3 cannot start until this has an
   answer.
4. The stored `i`: does the host type check it on decrypt, or is the check
   dropped? Authenticated encryption still binds the leaf to its field.
5. `eql-codegen`: where does it read each type's outputs, its match
   options, and the prefix on `c`? Today the options are a Rust constant in
   `eql-bindings`.
6. The derive: does a static record move to one walk too, after phase 1? A
   static record also emits one operation for each field
   (`packages/stack-encrypt-derive/src/owned_encrypt.rs:447`).
7. Text in a query: what is the tree form of a JSON operator's answer? The
   JSON operators return text, not bytes. Nobody has tried them as a tree.
8. Go's visitor: is it in `encrypt/frame`, beside the codec, or in a
   package of its own? Step 1.5 proposes `encrypt/frame`. Does the interface
   also make every type embed the default? With that rule, a new kind of
   node does not break a type that is written outside this repository.
9. The crates of the term sinks: when do they move? `vitaminc-normalize`
   moves in step 1.4. No step here needs `vitaminc-prf` or `vitaminc-ore` to
   move.
10. Draft PR #2031: does it close?
11. The readability refactor of the dynamic record path: does it merge
    before step 1.4? Answered: yes, as #2042, and step 1.4 stacks on it.
12. The type catalog: where does an SDK read the list of EQL types once no
    resolver answers? Step 1.6 proposes the generated code.
13. `eql-bindings`: is the removal of its public modules `encryption::query`
    and `encryption::targets` a major release of the five EQL artefacts?
14. PR #1776: does the TypeScript half of step 1.5 build on its record path
    or replace it? That PR adds records to the TypeScript package through
    `dynamic::Planned`.
15. `QueryTerm` in Go: does Go keep a deprecated `QueryTerm`, built from the
    new tree, after step 2.3? Step 2.3 gives the facts.
16. `Cipher`'s methods that take a plan: do they change in step 1.4? Six
    methods beside `QueryTerm` take a `*record.Plan` from `internal/record`:
    `Verify`, `TargetLimit`, `Contexts`, `Seal`, `Open`, and `JSONOpen`
    (`languages/golang/encrypt/query.go:292`,
    `languages/golang/encrypt/records.go:47`). A program outside the module
    cannot name that type, so only generated code calls them. Step 1.4
    rewrites the path behind `Seal` and `Open`. The Go SDK's principle 7
    says that no method that a user touches is called a plan or returns
    one. This question came from #2003.
17. `EncryptTarget`: does the record's plan still implement it? The first
    decision says the plan builds an interim step with the combinators and
    the cipher seals it. The spike walks the record with `RecordSink` and
    seals with `seal_record`, and the plan implements no trait. Step 1.4
    needs an answer before its fifth pull request.
