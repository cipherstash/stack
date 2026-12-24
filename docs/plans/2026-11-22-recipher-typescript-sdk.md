# `@cipherstash/recipher`: the TypeScript SDK on Stack Encrypt

Date: 2026-11-22. Revised 2026-11-23: the SDK is a general-purpose core
with EQL as an extension, and the work is in three phases. Revised
2026-11-29: the value rules now match the code of #1775 and #1996. Revised
again that day: a record's declaration holds Stack Encrypt's plan, and the
language adapter only reads it.

Revised 2026-12-07: a record is made of field types. Each field type has a
visitor that builds its encrypted value. A call takes the type first. That follows
[the plan for one walk and for stored types built in the host language](2026-12-01-one-walk-records-and-host-built-types.md).
That plan wins where the two plans differ.

Status: in progress. Steps 1 and 2 of the build order are built, in #1774
and #1775. The UUID is in an open pull request, #1996. #1776 was the first
record pull request, and it closed without merging. Records are now in two
open pull requests:

- #2089 reads a ciphertext tree in TypeScript;
- #2096 adds records. It is being reworked to follow
  [A record](#a-record).

Some parts of the plan still describe EQL as a second build of the
language adapter. They are not revised yet.
[The EQL extension](#the-eql-extension) says what replaces that build.
The parts are:

- [Packages and build targets](#packages-and-build-targets);
- [Room for EQL v3 and v2](#room-for-eql-v3-and-v2);
- [Tests](#tests);
- [Packaging and release](#packaging-and-release);
- steps 7 to 10 of the [Order of work](#order-of-work).

A context follows the context components of the one-walk plan: a path,
a partition (a `TenantId`), and a bind (a `UniqueId`). See the section
[A declaration](2026-12-01-one-walk-records-and-host-built-types.md#a-declaration)
of that plan.

This plan says how to build the TypeScript SDK on Stack Encrypt
(`packages/stack-encrypt`). It is one new npm package and an addition to
another:

- `@cipherstash/recipher`, the core. It encrypts values, files, whole
  objects and records, and derives search terms. It knows nothing about a
  database.
- `@cipherstash/eql`, which exists and holds EQL's wire types, schemas and
  SQL. It gains an extension to the core, `@cipherstash/eql/recipher`. The
  extension adds the EQL v4 types, so a record's fields can be stored in
  PostgreSQL columns and queried there.

The split is the one Rust has: `stack-encrypt` does the encryption, and
`eql-bindings` adds the EQL types to it. The plan also says how the
Drizzle, Supabase and Prisma Next adapters move onto the two packages.

It follows the [SDK design principles](../sdk-design-principles.md). Stack
Encrypt's own documentation (`packages/stack-encrypt/src/lib.rs`) sets the
order: a value first, then a whole object, then a record, then search
terms. A database comes last, through EQL. Stack Encrypt's Rust API is the
reference for what an SDK does: an SDK mirrors it as closely as is
idiomatic in its language. The Go SDK does not follow the plan for one
walk yet, so it is not a reference.

The crate `stack-encrypt` is to be renamed `recipher`. This plan
uses the current name. The Rust crates of the TypeScript SDK are named
`recipher-js`, so they never share that name.

## Contents

- [What it is](#what-it-is)
- [Scope](#scope)
- [Phases](#phases)
- [Packages and build targets](#packages-and-build-targets)
- [The core](#the-core)
- [Context: paths, partitions, and binds](#context-paths-partitions-and-binds)
- [Values](#values)
- [The EQL extension](#the-eql-extension)
- [Credentials, keysets and audit metadata](#credentials-keysets-and-audit-metadata)
- [Results and errors](#results-and-errors)
- [Plaintext hygiene](#plaintext-hygiene)
- [Promises and cancellation](#promises-and-cancellation)
- [The adapters](#the-adapters)
- [Room for EQL v3 and v2](#room-for-eql-v3-and-v2)
- [Tests](#tests)
- [Packaging and release](#packaging-and-release)
- [Documentation and skills](#documentation-and-skills)
- [Order of work](#order-of-work)
- [Decisions](#decisions)
- [What was checked](#what-was-checked)

## What it is

A TypeScript program declares what it encrypts, in TypeScript. It encrypts
values, builds search terms for them, and decrypts them again. The
compiler refuses a value of the wrong type and a query that a field cannot
answer.

The core is enough for a program that keeps its ciphertext anywhere: a
file, an object store, a key-value store, or a database column of bytes.
A program that wants PostgreSQL to compare encrypted values adds the EQL
extension.

Stack Encrypt does the encryption, and that code exists once. The SDK
sends a plan and values across a language adapter. A plan is Stack
Encrypt's description of how to encrypt each field of a record: see
[A record](#a-record).

For a value, Stack Encrypt returns a ciphertext. For a record, it returns
a ciphertext tree: each field's sealed value and its search terms. The
bytes are the same as Rust's for the same plan, because they come from the
same code.

One thing is built in TypeScript: the value that encrypt returns for a
field. Each field has a type, and the type's visitor builds the
encrypted value from the field's part of the tree. An EQL type is such a
field type.

The language adapter is thin. A small team cannot maintain the same
behaviour written again in each language. Three rules keep the language adapter
thin:

- **The SDK does not repeat Stack Encrypt.** It does not read a plan,
  check a record, convert a value to its field's kind, seal a value, or
  derive a term. It calls `stack_encrypt::dynamic` for each of those.
- **A gap is fixed in Stack Encrypt.** When the SDK needs something that
  `dynamic` cannot do, the change goes into Stack Encrypt, where every SDK
  gets it. The language adapter does not work around the gap.
- **Stack Encrypt's names are not renamed.** A plan's outputs are named
  `c`, `eq`, `match`, `ore`, `ope`, and `passthrough`. The SDK uses those
  names. If a name is hard to read, an alias is added to Stack Encrypt's
  plan, and every SDK gets it.

It runs in two places:

- **Node.js**, through a native extension built with napi-rs.
- **Edge runtimes and browsers**, through the same Rust code built for
  `wasm32-unknown-unknown` with `wasm-bindgen`.

It does not use the WASI guest that the Go SDK uses.

## Scope

In scope, for the core:

- A value, a file and a whole object, each as one ciphertext, with a
  context or with none.
- A record: fields that are encrypted, indexed or passed through.
- Stack Encrypt's indexes (`eq`, `match`, `ore`, `ope`) and the query
  terms for them.
- A context: paths, partitions, binds, and labels. Policies, when Stack
  Encrypt has them.
- Nulls, credentials, keysets and audit metadata.
- Every profile of `conformance/stack-encrypt` that needs no EQL type.

In scope, for the EQL extension:

- EQL v4 only. The extension writes and reads EQL v4 values. It does not
  read EQL v3 values or anything `cipherstash-client` wrote.
- Every EQL v4 type Stack Encrypt produces, including `JsonSearch` documents.
- The EQL/JSON profile, and the EQL rows of the exchange profile.

In scope, after both, and after `recipher-compat`:

- The Drizzle, Supabase and Prisma Next adapters, moved onto the two
  packages in a new major version each.
- The DynamoDB integration, moved onto the core.

Not in scope:

- A change to a declaration over time. The principles leave it undecided.
- Streaming. A file is encrypted in memory, as one value.
- EQL v3 and v2. A separate crate, `recipher-compat`, is planned to read
  and write them. This plan does not design it, but leaves room for it:
  see [Room for EQL v3 and v2](#room-for-eql-v3-and-v2).

## Phases

Stack Encrypt issues this plan first waited for are still open. So the work
is in three phases, and the first starts now.

| Phase | Starts | What it builds |
|---|---|---|
| 1 | Now | Everything that needs no context from the caller. The core first: values, records, query terms, credentials and the wasm build. Then the EQL extension, and a pre-release of both on npm. |
| 2 | Not decided | Partitions and binds, the labels of them, and the policies Stack Encrypt has. |
| 3 | When the issues that change stored bytes are closed | Refinements, the first stable release and, when `recipher-compat` exists, the adapters. |

[Order of work](#order-of-work) lists the steps of each phase.

### What phase 1 leaves out

A phase 1 context is a path, and nothing else. A value encrypted alone
has no context. A record field's path is the record's name and the
field's name. A field type with no record states its own path. So phase 1
has no `.partition`, no `.bind`, and no `withPartition`, `withBind`, or
`expect` on a call.

Two forms may keep their stored bytes in a later build: a value with no
context, and a value whose whole context is a path. That is open.

Two rules keep phase 1 clear of the open design:

- **Only the Rust crate names a Stack Encrypt type.** The TypeScript code does
  not. A rename in Stack Encrypt changes one crate.
- **No phase 1 build promises that a later build opens its stored values.**
  The README says so. The promise starts with the first stable release.

### Issues that are still open

Phase 1 does not wait for these. Each one changes a small, known part of
phase 1 when it lands.

| Issue | State on 24 December 2026 | What it changes here |
|---|---|---|
| #1489 (the naming review) | Open | Stack Encrypt names in the crate. `StackCipher` and `KeysetCipher` keep their names until `stack-encrypt` is renamed `recipher`. The TypeScript names are `Cipher` and `Keyset`. |
| #1673 (match options as one analyzer pipeline) | Open | The options of a `match` index. Phase 1 does not offer them yet. |
| #1678 (JSON Schemas and a protocol version) | Open | Nothing in phase 1. Phase 3 checks the plan that `record()` writes against the schema. |

The record step found two gaps in Stack Encrypt. Each is fixed in Stack
Encrypt. The language adapter works around neither:

- **One field of a record.** A record refuses a value that lacks a field,
  so it cannot encrypt one field alone. The query of a field of a record
  is not built yet. A call with one field of a record, such as
  `keyset.encrypt(User.email, ..)`, needs both. Decrypt is not a gap: a
  record opens the fields that a stored record has.
- **Serde for the encrypted tree (#2029).** The tree that a record encrypts to
  (`StackCipherText`) cannot be serialised. Only its leaves can. So each
  language adapter writes its own conversion: the Go guest has `encode_tree` and
  `decode_tree`. With serde on the tree, the language adapter writes it to a frame,
  and the value bridge builds the JavaScript value from the frame.

What phase 2 waits for is open. These open issues change a context:

- **#1663**: the `Label` struct and `IntoLabel` go.
- **#1566**: a value's partition and bind go to ZeroKMS as key request
  items.

A policy also needs ZeroKMS to check it. Phase 2 offers each policy when
Stack Encrypt and ZeroKMS have it. #1683 is to be rewritten for that.

Phase 3 waits for these, because they change stored bytes or the
compatibility promise:

- **#1567** (labels in EQL payloads).
- **#1399** (a character filter in the match index), which changes match
  terms. #1398, its pair, is closed.
- **#1490** (stable gates and conformance versions) and **#1314**
  (the compatibility policy).
- EQL v4 installable through `stash eql install`, and `recipher-compat`,
  for the adapters.

The rest of the milestone *Stable Stack Encrypt Rust release* does not
block this plan. The Go-only issues, the internal ones (#1458, #1676,
#1670, #1671, #1063, #1684) and the typed Rust ones (#1668, #1569, #1570)
do not change a language adapter. #1479 (the TypeScript conformance runner) is part of this plan.
#561 and #1565 are answered by this design.

## Packages and build targets

The SDK has two Rust crates: the language adapter for Node, and the value bridge it
converts values with.

| Path | Name | What it is |
|---|---|---|
| `languages/typescript/packages/recipher-js/crate` | crate `recipher-js` | Rust, napi-rs 3. The language adapter for Node: native handles, and plain calls on them. It runs every operation through Stack Encrypt, and maps errors. It depends on `stack-encrypt` (`dynamic`) by path, and converts values with `recipher-value-napi`. |
| `languages/typescript/packages/recipher-js/value-napi` | crate `recipher-value-napi` | Rust, napi-rs 3. The value bridge: reads a JavaScript value into vitaminc's plaintext model, and builds one from it. Not published. |
| `languages/typescript/packages/recipher-js` | npm `@cipherstash/recipher` | The core SDK, its types and the loaders. Its builds hold no EQL type (`NoTargets`). |
| `languages/typescript/packages/recipher-js/platforms/*` | npm `@cipherstash/recipher-<platform>` | One package per Node platform, holding its `.node` file. |
| `packages/eql/packages/eql` | npm `@cipherstash/eql`, entry `./recipher` | The EQL extension: the EQL v4 types in TypeScript, and the loaders of the builds that hold them. The package exists; the entry is new. |
| `packages/eql/packages/eql-<platform>` | npm `@cipherstash/eql-<platform>` | One package per Node platform, holding the EQL build's `.node` file. |

**How the extension reaches Stack Encrypt.** Stack Encrypt runs a named type
through a `TargetResolver` that the host links in. `NoTargets` is the
build without one. So the crate has a cargo feature, `eql`, which links
`eql-bindings` (`targets`) by path and uses its resolver. The core package
ships the builds without
the feature. `@cipherstash/eql` ships the builds with it. This is what Go
does: `encrypt/eql` holds a second build of the guest, with the EQL types.

A cipher runs in one build. A program names its extensions when it builds
the cipher, and the cipher loads the build that holds them:

```ts
import { Cipher } from "@cipherstash/recipher";
import { eql } from "@cipherstash/eql/recipher";

const cipher = await Cipher.create({ extensions: [eql] }).unwrap();
```

The extension is passed as a value, not registered by an import, because a
bundler can drop an import that is used only for its side effect.

**Versions.** The core and EQL are released apart. Several versions of
`@cipherstash/eql` work with one version of `@cipherstash/recipher`. What
they share is the adapter interface: the functions the core's TypeScript
calls on a build. The interface has a version number. Each build reports
the number it implements, and `Cipher.create` refuses a build with another
number. A change to EQL's SQL changes `eql-bindings` with it, so those two
are released together, as they are today.

**No crate is split off before it is needed.** The value bridge is a
crate of its own because it came from vitaminc as one. The wasm build of
step 6 cannot use napi, so it needs a crate of its own. The code the two
builds share moves into a common crate then, when both exist and what
they share can be seen.

**TypeScript defines the API, over a thin language adapter.** The
language adapter has native handles for a cipher, a keyset, a ciphertext,
a record plan and a JSON document, and plain calls on them. A call that
can fail returns a plain object, `{ ok: true, value }` or
`{ ok: false, error }`. The language adapter builds none of the package's
classes.

napi-rs generates the language adapter's declarations in `native.d.ts`.
That file is committed, checked for drift in CI, and internal to the
package. Each native signature is written in Rust, in napi-rs's
`ts_args_type` and `ts_return_type` attributes, with precise types and
never `unknown`.

`Cipher` and `Keyset` are TypeScript classes. Each keeps its native handle
in a private field, calls the language adapter, and turns the plain result
into a `Result`. The package exports their types and not the classes, so
an application has no constructor to call: `Cipher.create()` makes a
cipher. A ciphertext stays the language adapter's own object, because it
is an opaque handle.

TypeScript has:

- `Result` and its methods, because `isOk()` narrows a type;
- the classes, with their signatures and overloads. The compiler checks
  each overload against its implementation;
- what a record needs: the field types, the reader of a ciphertext tree,
  and the visitors that build each encrypted value. See
  [A record](#a-record);
- the loader, and what stands in for the language adapter when it did not
  load.

The wasm build provides the same calls as the native one, so the classes
and the record code are written once. The unit tests run the classes over
a fake language adapter, with no Rust build.

**The crate uses Stack Encrypt's and vitaminc's types.** It does not wrap
`ValueFrame`, a ciphertext or an error in a type of its own. A type that
holds a secret derives vitaminc's `OpaqueDebug`. The vitaminc skill
(`.claude/skills/vitaminc/`, added by #1777) lists the type for each task.

**What `@cipherstash/eql` keeps.** Its root, `./schema` and `./sql` entries
load no native build and do not import the core. The CLI and
`stash eql install` use those entries, and they stay as light as they are.
Only `./recipher` loads a build. `@cipherstash/recipher` is an optional
peer dependency, for that entry alone.

The core package and the `./recipher` entry each pick their build by export
condition, as `@cipherstash/auth` does:

- `node` loads the napi binding for the platform.
- `default` loads the wasm build, as a separate `.wasm` file.
- `./wasm-inline` (`./recipher/wasm-inline` in `@cipherstash/eql`) loads
  the wasm build inlined into the JavaScript, for bundlers and edge
  runtimes that cannot load a second file.

The six platforms are the ones `@cipherstash/auth` ships: `darwin-arm64`,
`darwin-x64`, `linux-arm64-gnu`, `linux-x64-gnu`, `linux-x64-musl` and
`win32-x64-msvc`.

The cargo workspace is detached, with its own `Cargo.lock`.
Each package's `build` and `test` scripts never run cargo, so root
`pnpm test` needs no Rust toolchain; `build:native`, `build:wasm` and
`test:cargo` do. This is the rule protect-ffi and `@cipherstash/auth` follow.

## The core

The core follows Stack Encrypt's own order: a value, a whole object, a record,
then search terms. Nothing in this section needs a database.

### A value

```ts
import { Cipher } from "@cipherstash/recipher";

const cipher = await Cipher.create().unwrap();
const keyset = cipher.defaultKeyset();

const sealed = await keyset.encrypt("a secret message");
if (sealed.isErr()) {
  return sealed; // a RecipherError, as a value
}

const opened = await cipher.decrypt(sealed.value);
```

This is plain encryption, with no context. It is Stack Encrypt's
`keyset.encrypt(value)`.

- **One value in, one ciphertext out.** The next section encrypts an
  array.
- **No call throws, apart from a method called without its object.**
  Every call resolves to a `Result`. See
  [Results and errors](#results-and-errors).
- **The value's type picks how it is encrypted.** A `string` is encrypted
  as text, a `boolean` as a boolean, a `number` as a float, a `bigint` as
  an integer, a `Uint8Array` as bytes and a `Date` as a timestamp. This is
  the value bridge's mapping, and [Values](#values) has the table.
  This call names no kind.
- **A plain object is refused.** It has no one encoding, so the caller
  chooses `opaque(..)` or `json(..)`. Stack Encrypt has the same rule: it has
  no fallback that picks the stored bytes of a struct.
- **Encrypting needs a keyset; decrypting does not.** Every data key is
  made under one keyset, and a ciphertext names the keyset it was made
  under. `cipher.decrypt` opens a value from any of the cipher's keysets.
  `keyset.decrypt` refuses a value from another keyset. This is Stack
  Encrypt's rule.
- **The result is `{ c }`.** `c` is the ciphertext: opaque bytes, with a
  data key of its own. The call is short for an encrypted field with no
  kind and no index. See [One field, and one value](#one-field-and-one-value).
- **A call can name the kind.** `keyset.encrypt(encrypted(kinds.int32), 36)`
  encrypts the value as that kind. `cipher.decrypt(encrypted(kinds.string), sealed)`
  gives a `string`, and refuses a value that was encrypted as another
  kind. With one argument, `cipher.decrypt(sealed)` gives the value as
  what it was encrypted as, typed as the union of them.

### An array of values

```ts
const sealed = await keyset.encrypt(["first secret", "second secret"]).unwrap();
// sealed is an array of two results, in the same order.

const opened = await cipher.decrypt(sealed).unwrap();
```

An array in is an array out, and it makes one ZeroKMS request however long
it is. This is Stack Encrypt's rule for a collection. There is one `encrypt`
and one `decrypt`: no second function for a batch, and no loop over single
calls.

### A file, and a whole object

A file or a stored object is a `Uint8Array`, so it needs no kind:

```ts
const sealed = await keyset.encrypt(await readFile("invoice.pdf")).unwrap();
await writeFile("invoice.pdf.enc", sealed.c);
```

A whole object is one ciphertext with `opaque`:

```ts
import { opaque } from "@cipherstash/recipher";

const card = { number: "4111 1111 1111 1111", expiry: { month: 4, year: 2031 } };
const sealed = await keyset.encrypt(opaque(card)).unwrap();
```

`opaque` stores what Stack Encrypt's `OpaqueBlob` stores, in the same format
as a Go opaque struct. Nothing inside it can be searched. Issue #2180
renames `OpaqueBlob` to `AsBlob<T>`.

An opaque value is a storage blob, vitaminc's storage profile, encrypted
as bytes. Rust's `OpaqueBlob` writes the blob from a `Serialize`, and Go
writes it with `vcffi.MarshalStorage`. The SDK needs the same from a
JavaScript value, which reaches Rust as a frame, and nothing converts a
frame to a blob yet (#1822). Stack Encrypt needs no change. Version 1 of the
profile holds plain scalars only, so a `Date` or an `RcDecimal` inside an
opaque object is refused.

### A record

A record is an object of field types. A field type says how one field is
encrypted, and what encrypt returns for it.

This section follows
[the plan for one walk and for stored types built in the host language](2026-12-01-one-walk-records-and-host-built-types.md).
That plan wins where the two differ. It calls a field type a target.

```ts
import * as recipher from "@cipherstash/recipher";
import { kinds } from "@cipherstash/recipher";

export const User = recipher.record("users", {
  id: recipher.passthrough<bigint>(),
  email: recipher.encrypted(kinds.string).equality(),
  name: recipher.encrypted(kinds.string).match(),
  age: recipher.encrypted(kinds.int32).equality().ore(),
  notes: recipher.encrypted(kinds.string),
});

const user = { id: 1n, email: "ada@example.com", name: "Ada Lovelace", age: 36n, notes: "maths" };

// One record. An array of records returns an array, in one ZeroKMS request.
const encrypted = await keyset.encrypt(User, user).unwrap();
const opened = await cipher.decrypt(User, encrypted).unwrap();
```

`User` is the record type. `user` is a record of that type. What `encrypt`
returns for it is the encrypted record.

- **The type comes first, as an argument.** `keyset.encrypt(User, user)`
  is the closest TypeScript has to Rust's
  `user.encrypt_into::<EncryptedUser>(&keyset)`, where the call names the
  type. The call takes no options object.
- **The package exports each name on its own.** The documentation imports
  the package as `recipher`, and writes `recipher.encrypted(..)`. A
  program can also import `encrypted` by name. It then cannot name a
  result `encrypted` in the same scope.

#### A field type

A field type has five parts:

1. **The outputs it asks Stack Encrypt for, and the kind of its
   plaintext.** They become the field's entry in the plan. For `email`
   above, the outputs are `c` and `eq`. The kind is `string`.
2. **A tree visitor.** Stack Encrypt returns a ciphertext tree for a
   record. The visitor reads the field's part of the tree, and builds
   what encrypt returns for the field: its encrypted value.
3. **A leaf function.** A sealed leaf is the bytes of one encrypted value,
   as Stack Encrypt made them. Decrypt has an encrypted value, and Stack
   Encrypt needs the sealed leaf inside it. The leaf function takes the
   encrypted value and returns that leaf. It is the way back from the
   tree visitor, for the one part that decrypts.
4. **A decrypt visitor.** It is given the field's decrypted value, or is
   told that the field is missing. It builds what decrypt returns for the
   field. See [The decrypt visitor](#the-decrypt-visitor).
5. **The queries it answers.** See [Search terms](#search-terms).

```ts
interface Target<Encrypted, In, Out, Queries> {
  /** The kind of the plaintext, as the plan names it. */
  readonly type: string;
  /** The outputs the plan asks for, such as `c` and `eq`. */
  readonly outputs: readonly Output[];
  /** Builds the encrypted value from the field's part of a tree. */
  visitor(record: string, field: string): Visitor<Encrypted>;
  /** The sealed leaf of an encrypted value, for decrypt. */
  leaf(encrypted: Encrypted): Result<Uint8Array, RecipherError>;
  /** Builds what decrypt returns for the field. */
  readonly decryptVisitor: DecryptVisitor<Out>;
  readonly queries: Queries;
}
```

`In` is the type of the plaintext that a caller passes. `Out` is the type
that a caller reads back. The two differ for a 64-bit integer: a `number`
or a `bigint` goes in, and a `bigint` comes back.

The core has two field types:

- **`encrypted(kind)`** is an encrypted field. Each step adds an index:
  `.equality()`, `.match(options)`, `.ore()`, and `.ope()`. The steps have
  the names of Rust's index types. The name `encrypted` is Rust's too: in a
  derived struct, an encrypted field has the type `Encrypted<..>`.
- **`passthrough<T>()`** is a field that is kept as it is. See
  [A passthrough field](#a-passthrough-field).

The EQL extension has one field type for each EQL type. An application or
a library can write a field type of its own.

**The encrypted value of `encrypted(..)` is what Stack Encrypt returns.**
A field's part of the tree is a map of its outputs. This field type's
visitor copies that map: `{ c: Uint8Array, eq: Uint8Array }` for `email`
above. It renames nothing and groups nothing. A field type that needs
another shape has a visitor of its own, as an EQL type has.

**The compiler checks each step.** A step returns a type that records
what the field has so far. So the compiler refuses a second `.equality()`,
a `.match()` on a number, and an `.equality()` on a boolean. The steps
that each kind allows are generated from Stack Encrypt. A test asks Stack
Encrypt and compares its answer with the generated file.

**A field names its kind.** In Rust the kind is the field's Rust type.
TypeScript has no such type at run time, so `encrypted(kinds.string)`
names the kind, in Stack Encrypt's word for it.

**Nulls.** A field that can be `null` says so with a step:
`.null("sealed")` or `.null("omitted")`. These are the two forms that a
plan has. Stack Encrypt names the second one `sql` today, and the plan for
one walk renames it.

#### What `record` gives

`record(name, fields)` makes three things from the field types, once:

- **The plan.** It has each field's context, outputs, and kind. It is the
  form that Stack Encrypt's `Plan::from_frame` reads. There is no second
  format. `User` above has this plan:

  ```ts
  {
    id:    { context: ["users", "id"],    outputs: ["passthrough"] },
    email: { context: ["users", "email"], outputs: ["c", "eq"], type: "string" },
    name:  { context: ["users", "name"],  outputs: ["c", "match"], type: "string" },
    age:   { context: ["users", "age"],   outputs: ["c", "eq", "ore"], type: "int32" },
    notes: { context: ["users", "notes"], outputs: ["c"], type: "string" },
  }
  ```

- **The record's visitor.** It reads one record of a ciphertext tree. It
  gives each field's part of the tree to that field's own visitor.
- **Each field, with its context.** `User.email` is the field type of
  `email` with the context `users/email`. A call takes it where a call
  takes any field type. A record type has no other property with a text
  name, so a field can have any name.

Nothing reads a record type again at run time. `record` reads its field
types when it is called, so a later change to the `fields` object changes
nothing.

The user never sees the plan. A program calls `record`, `encrypted`, and
`passthrough`, and passes the record type to a call.

#### What a call does

Encrypt:

1. The package gives the language adapter the plan and the records, as
   they are. TypeScript does not walk a record.
2. Stack Encrypt walks each record once, following the plan. It seals each
   value and derives each term, with one key request for the call.
3. Stack Encrypt returns one ciphertext tree. A batch is a sequence of
   records. A record is a map of fields. A field is a map of its outputs:
   a sealed leaf under `c`, and a term under each index's key. The
   language adapter returns the tree to TypeScript as transport bytes.
4. The package reads the bytes with `decodeCipherText` and the record's
   visitor. Each field's visitor builds that field's encrypted value. The
   result is the encrypted record.

Decrypt:

1. For each field, the package calls the field type's leaf function with
   the encrypted value.
2. The package writes those leaves into a tree with `encodeCipherText`,
   and gives the language adapter the plan and the tree. It writes no
   term, because a term decrypts to nothing.
3. Stack Encrypt decrypts each leaf. The language adapter builds the
   record in JavaScript. See
   [How a value crosses](#how-a-value-crosses).
4. Each field's decrypt visitor is given its value, and builds what the
   caller reads.

The transport bytes are not a stored format. An application keeps what a
field type builds.

#### How a value crosses

A plaintext never crosses as bytes that TypeScript reads. The language
adapter is Rust that runs inside the JavaScript process. The value bridge
is the part of it that converts values:

- **Into Rust.** The value bridge reads a JavaScript value through
  Node-API, one property at a time. It writes what it reads into a
  frame. A frame is Stack Encrypt's byte format for a value. The frame is
  in Rust's memory.
- **Out of Rust.** Stack Encrypt decrypts into a frame. The value bridge
  walks the frame and makes each JavaScript value through Node-API: a
  string, a `bigint`, an object. TypeScript is handed the finished value.

- **A plan crosses as a value does.** `record` writes the plan as a plain
  object. The value bridge reads the object into a frame. Stack Encrypt's
  `Plan::from_frame` reads the frame and checks the plan. The language
  adapter keeps the checked plan, and gives TypeScript a handle to it.
  Each later call passes the handle, so a plan crosses once.

So the frame format has one reader and one writer, both in Rust. The
ciphertext tree is different: it crosses as bytes, and TypeScript reads
them with its own reader.

#### What Stack Encrypt checks

Stack Encrypt checks the plan, and it checks each record against the
plan. The package makes none of these checks itself, and each refusal has
Stack Encrypt's code:

- **The plan.** `Cipher.create({ records: [User] })` reads each plan
  before it looks for credentials. A refusal is an `Err` that names the
  record, the field, and the reason. `checkRecords([..])` runs the same
  check with no credentials, for a test or a CI step.
- **A record to encrypt.** Stack Encrypt refuses a field that the plan
  does not name. It refuses a missing field, unless the field takes a
  null as an omitted value. It converts each value to its field's kind.
- **An encrypted record to decrypt.** Stack Encrypt refuses a tree that
  does not fit the plan.

#### The decrypt visitor

An encrypted record can reach decrypt with some of its fields missing. An
example is a database query that selects some columns of a row.

The plan for one walk decided the rule. Decrypt decrypts the fields that
are there. The output has an entry for each of them, and none for a
missing field. The output type then decides what a missing field means.

In TypeScript, a field type's decrypt visitor is that output type. It has
one method for each case:

```ts
interface DecryptVisitor<Out> {
  /** The field was decrypted. `value` is `null` for a null that was sealed. */
  value(value: Decrypted): Result<Out, RecipherError>;
  /** The encrypted record has no entry for the field. */
  missing(): Result<Out, RecipherError>;
}
```

It reads a JavaScript value, not bytes, as
[How a value crosses](#how-a-value-crosses) says. So it is not the tree's
`Visitor`.

**What a record does with it.** After Stack Encrypt returns the decrypted
record, the package goes through the record type's fields in order. For
each field it calls `value` with the field's entry, or `missing` when the
record has no entry. The results make the record that the caller reads.
The first `Err` is the call's `Err`, and it names the record and the
field.

**The default.** The decrypt visitor of `encrypted(kind)`:

- `value` returns the value as it is.
- `missing` returns an `Err` with the code `stack_encrypt::opened_type`.
  That is the code of a shape mismatch. A Rust type gives it when it
  refuses a missing field.
- For a field with the null mode `omitted`, `missing` returns `null`. A
  null of that field is encrypted as a missing entry.

**The developer decides for each use.** The first argument of
`cipher.decrypt` has the decrypt visitors. These functions return a type
with other decrypt visitors, and leave the type they are given unchanged:

| Function | What decrypt returns |
|---|---|
| `optional(fieldType)` | The field's value, or `undefined` when the field is missing. The record then has no entry for the field |
| `partial(recordType)` | The record, with `optional` on every field |
| `pick(recordType, "email", "name")` | A record of the named fields only. A named field that is missing is still an `Err` |
| `withDecryptVisitor(fieldType, visitor)` | Whatever the visitor returns. The other three are made from this one |

```ts
// A query selected two columns.
const Summary = recipher.pick(User, "email", "name");
const summary = await cipher.decrypt(Summary, row).unwrap();
// summary: { email: string; name: string }

// Any column may be missing.
const some = await cipher.decrypt(recipher.partial(User), row).unwrap();
// some: { id?: bigint; email?: string; name?: string; age?: bigint; notes?: string }
```

- **The compiler knows the result.** `Opened<typeof Summary>` has the two
  fields. `Opened<..>` of a partial record has every field as optional.
- **They are functions, not methods.** A record type's properties with
  text names are its fields.
- **`optional` and `partial` change decrypt only.** Encrypt still needs
  every field. `pick` makes a record type of fewer fields, for encrypt
  too: it is a plan of those fields, as `User.email` is a plan of one.

**What each needs from Stack Encrypt.** `pick` needs a record of some of
a record's fields. A record of fewer fields gives each field the context
that the whole record gives it. `optional` and `partial` need decrypt to
accept a record that lacks a field. A record declaration opens the fields
that the stored record has, and gives no entry for a missing field.

**The leaf function and the decrypt visitor are not the same part.** They
are at the two ends of a decrypt. The leaf function takes an encrypted
value apart before the call, and gives Stack Encrypt the part that
decrypts. The decrypt visitor builds the result after the call. Rust has
both: `convert_from` takes a stored value apart, and the output type
builds the result.

#### A passthrough field

`passthrough<T>()` is a field type whose one output is `passthrough`.
Stack Encrypt keeps the value in the clear. It is **not encrypted and not
authenticated**: anyone who has the encrypted record can read the value,
change it, or remove it.

A passthrough value goes to Stack Encrypt with the rest of its record, so
Stack Encrypt checks that the field is there. In the tree it is a
passthrough node. The node contains the frame of the value.

TypeScript has no reader for a frame. So this field type's visitor asks
the language adapter for the value of the frame. For decrypt, it asks for
the frame of the value.

A passthrough value is plain data: a string, a number, a date, bytes, or
an array or plain object of them. An instance of a class is refused.

#### What the compiler checks

The types come from the field types:

- `Plaintext<typeof User>` is the record to encrypt:
  `{ id: bigint; email: string; name: string; age: number | bigint; notes: string }`.
  A record of another shape does not compile.
- `Encrypted<typeof User>` is the encrypted record. Each field has the
  type that its field type builds. `encrypted.notes.eq` does not compile,
  because `notes` has no equality index.
- `Opened<typeof User>` is what decrypt returns. Here `age` is a
  `bigint`.

#### One field, and one value

The number of arguments says which call it is. Two arguments are a type
and a value. One argument is a value with no type.

```ts
// One field of a record, for an update of that field.
const email = await keyset.encrypt(User.email, "ada@example.com").unwrap();
const address = await cipher.decrypt(User.email, email).unwrap();

// A field type with no record. It states its own path.
const Note = recipher.encrypted(kinds.string).path("notes");
const note = await keyset.encrypt(Note, "buy milk").unwrap();

// A value with no type.
const sealed = await keyset.encrypt("a secret message").unwrap();
// sealed: { c: Uint8Array }
```

- **One field of a record is that field's type.** `User.email` has the
  context `users/email`. So a value encrypted alone has the same bytes as
  in a whole record, and either call decrypts it.
- **A field type needs no record.** The builder that makes a record's
  fields also makes a type for one call. The type can be written in the
  call: `keyset.encrypt(recipher.encrypted(kinds.string).path("notes"), "buy milk")`.
- **A field type needs a path.** A field type with no record states its
  path, as `Note` does. The call takes no context. A field type with no
  path does not compile, as a ciphertext with no path does not compile in
  Rust. See [Context](#context-paths-partitions-and-binds).
- **Every call returns the same form.** A value with no type is short
  for `keyset.encrypt(recipher.encrypted(), value)`: an encrypted field
  with no kind and no index. So it returns the field's map, `{ c }`, as
  every `encrypted(..)` field does. No call has a result type of its own.
- **A field type with a context is a declaration of one field.** Its
  context is the record's paths, then the field's own path, then the
  record's partition and bind. `DynamicDeclaration`, the form of a
  declaration as data, has no record yet, so how one field of a record is
  sent is open. #2096 makes a plan of one field in the language adapter.
  That code belongs in Stack Encrypt.

#### Three sets of names

| Names | Examples | Who chooses them |
|---|---|---|
| The builder and the operators | `encrypted`, `.equality()`, `eq(..)` | This plan. They follow Rust |
| The properties of an encrypted value | `c`, `eq` | The field type's visitor. The core visitor copies Stack Encrypt's |
| The keys of the plan and the tree | `c`, `eq`, `match`, `ore`, `ope`, `passthrough` | Stack Encrypt |

A name in one set does not have to match a name in another. `.equality()`
adds the output `eq`.

#### Still to decide

**How a context that comes from a value reaches Stack Encrypt.** This has
been open since 7 December 2026.

- `record` fixes each field's context when it is called: the record's name
  and the field's name. No value is read for it.
- Some contexts come from a value. An EQL value has its context in `i`. A
  bare EQL type has no record, so only the value has the context. A
  record whose context is one of its fields is the same case.
- Stack Encrypt uses a value as a context only where the plan says so.
  Passing the value through is not enough.

**The direction, decided on 7 December 2026.** A context that stays with
the output is in the tree. Such a context is a label. Three examples are
an EQL value's identifier, a row ID, and a time limit. A label like a row
ID cannot be declared on a plan, because it differs for each record.

The flows are then:

- **Encrypt.** `record` makes the plan. Stack Encrypt uses the plan to
  make the tree, a `StackCipherText`. The visitor walks the tree into the
  output. It reads each label from the tree.
- **Decrypt.** The field type walks its encrypted value into a
  `StackCipherText`, with its labels. Stack Encrypt decrypts the tree
  with the plan, and reads each label from the tree.

Not designed yet: how the tree marks a label, where a label is attached,
and who gives each label's value on encrypt. Stack Encrypt and the plan
for one walk change with this.

So the two parts of a field type for decrypt are not settled: the leaf
function and the decrypt visitor. The text above has an earlier design of
both. One proposal replaces them with a walk. The field type walks its own
encrypted value, and reports each part to the same `Visitor` that the
encrypt side has. That proposal does not yet say how a part is named as
the context, on decrypt or on encrypt.

#### Not in this plan

- **A batch of queries** that spans fields. A program makes one call for
  each query.
- **The call that returns partial results.** It follows #2101. See
  [The shape of a call](#the-shape-of-a-call).

### Search terms

A query names a field type and an operator with its value. The result is
the value to compare with what is stored.

```ts
import { eq } from "@cipherstash/recipher";

const byEmail = await keyset.query(User.email, eq("ada@example.com")).unwrap();
```

- **An operator is a function.** `eq(value)` says which operator the
  query uses, and with what value. Drizzle's operators have the same
  form.
- **The compiler checks queries.** `keyset.query(User.name, eq("Ada"))`
  does not compile, because `name` has a match index and no equality
  index. The operators of an `encrypted(..)` field come from its steps:
  `.equality()` adds `eq`.
- **A field type lists the queries it answers.** Each query has a visitor
  of its own. Stack Encrypt returns a tree of terms for the query, and the
  visitor builds the query value from it. So a query value comes from the
  field type, as an encrypted value does. Stack Encrypt returns a query as
  a tree in the second phase of the plan for one walk. Until then, a query
  type is a function of a term's bytes.
- **Any field type takes a query.** `User.email` has its context. A field
  type with no record has the context that it states, as for encrypt.
- **A term is opaque bytes**, byte-equal to the term Rust derives. An
  equality term compares with `=`. `OreTerm.compare` orders two terms in
  TypeScript.
- **Probabilistic queries.** A match term comes with `targetLimit` and
  `verify`. They call `dynamic::target_limit` and `dynamic::verify`.
- **Match options.** `.match(options)` sends its options in the plan. A
  field type that fixes its options, as an EQL type does, sends those.

### The shape of a call

- **The type comes first.** `keyset.encrypt(type, value)`,
  `cipher.decrypt(type, encrypted)`, and `keyset.query(type, operator)`.
  The type is a record type or a field type. `keyset.encrypt(value)`, with
  one argument, encrypts a value with no type.
- **Batch by default.** Every call takes one value or an array of them.
  One value returns one result. An array returns an array, in the same
  order, and makes at most one key request however long it is. It is the
  same call, so the natural way to encrypt many values is the efficient
  way.
- **All or nothing, by default.** A batch that fails is one `Err`. It
  returns no partial array.
- **Partial results are a second path.** ZeroKMS can return a result for
  each key of a decrypt. An application can then read the values that
  decrypted, with an error for each value that did not. Stack Encrypt has
  no such call yet (#2101). The SDK adds its form when Stack Encrypt has
  one.
- **Each call returns a pending result.** Awaiting it runs the call and
  gives a `Result`. `.audit`, `.withCredential`, and `.signal` set up
  the call. They come before any `Result` method. Phase 2 adds
  `withPartition`, `withBind`, and `expect` to the same object, so it
  changes no phase 1 call. See
  [Results and errors](#results-and-errors).

## Context: paths, partitions, and binds

This section is phase 2. Paths are in phase 1. A context follows the
Rust declaration design: see
[A declaration](2026-12-01-one-walk-records-and-host-built-types.md#a-declaration)
in the plan for one walk. These parts follow it: the three context
components, labels, the values the caller gives, and the calls. Two parts
are still open, because the Rust design does not have them: policies,
and a partition or a bind read from a field.

A context has three kinds of context component:

- A **path** says what the value is. Paths nest: `users`, then `email`.
  The declaration always gives the path. The caller never does.
- A **partition** splits data into groups, such as tenants. A ciphertext
  and its search terms are under it. It is a `tenantId(..)`.
- A **bind** ties one ciphertext to one value, such as the ID of a row. A
  ciphertext is under it. A search term never is. It is a `uniqueId(..)`.

The declaration states each one, as a step of a field type: `.path(..)`,
`.partition(..)`, and `.bind(..)`. A record states a partition and a bind
for every field. The rules are Stack Encrypt's:

- **One order.** The paths come first, then the partition, then the bind.
- **A path first.** A partition or a bind needs a path before it.
- **One of each.** A declaration has one partition and one bind at most.
- **A query has no bind.** A query takes the partition only.
- **A passthrough field has no context.**
- **No kind of the application's own.** A partition is a `tenantId(..)`.
  A bind is a `uniqueId(..)`. An application cannot add a kind of its
  own yet.

### Who gives a value

The declaration gives a value, or the caller gives it on each call.
`given(..)` says that the caller gives it:

```ts
import * as recipher from "@cipherstash/recipher";
import { eq, given, kinds, tenantId, uniqueId } from "@cipherstash/recipher";

// The term is under ((users, email), (tenant_id, tenant)). The ciphertext
// is under that context and (unique_id, id).
const Email = recipher.encrypted(kinds.string)
  .equality()
  .path("users")
  .path("email")
  .partition(given(tenantId))
  .bind(given(uniqueId));

const sealed = await keyset
  .encrypt(Email, "ada@example.com")
  .withPartition(tenantId(42n))
  .withBind(uniqueId(7n))
  .unwrap();

// A query takes the partition, and no bind.
const term = await keyset
  .query(Email, eq("ada@example.com"))
  .withPartition(tenantId(42n))
  .unwrap();

const opened = await cipher
  .decrypt(Email, sealed)
  .withPartition(tenantId(42n))
  .withBind(uniqueId(7n))
  .unwrap();
```

- **A path is never given.** `given(..)` goes in `.partition(..)` and
  `.bind(..)` only.
- **The call must give each value.** A call that lacks a `given` value
  does not compile.
- **A value in the declaration needs no call.** `.partition(tenantId(42n))`
  puts every value under tenant 42.

### A label

A label is not a fourth kind. It is a path, a partition, or a bind that is
also written beside the ciphertext. `label(..)` marks one:

```ts
import * as recipher from "@cipherstash/recipher";
import { given, kinds, label, uniqueId } from "@cipherstash/recipher";

const Email = recipher.encrypted(kinds.string)
  .path("users")
  .bind(label(given(uniqueId)));

// The caller gives the unique ID. It is written as a label too.
const sealed = await keyset
  .encrypt(Email, "ada@example.com")
  .withBind(uniqueId(9n))
  .unwrap();

// The label gives the unique ID. The caller says the ID of the row it reads.
const moved = await cipher.decrypt(Email, sealed).expect(uniqueId(8n));
// moved is an Err with the code stack_encrypt::context_mismatch.
```

- **Decrypt reads a label back.** The caller does not give the value of a
  label. The encrypted value has it.
- **`expect` is optional.** It says what a label must be. A label that
  differs is refused before any key is requested.
- **A path is a label as a whole, or not at all.** Each segment is
  labelled: `.path(label("users")).path(label("email"))`. A path with some
  segments labelled is refused.
- **A label is not a secret.** Do not label a value that must not be read.

`Result` has a method named `expect` too. The pending result has the
methods of `Result`. How the two are told apart is not decided.

### A record

A record states a partition and a bind for every field, in an options
argument:

```ts
import * as recipher from "@cipherstash/recipher";
import { eq, given, kinds, tenantId } from "@cipherstash/recipher";

export const Note = recipher.record("notes", {
  id: recipher.passthrough<string>(),
  title: recipher.encrypted(kinds.string).equality(),
}, { partition: given(tenantId) });

const encrypted = await keyset.encrypt(Note, note).withPartition(tenantId(42n)).unwrap();
const term = await keyset.query(Note.title, eq("Renewal")).withPartition(tenantId(42n)).unwrap();
const opened = await cipher.decrypt(Note, encrypted).withPartition(tenantId(42n)).unwrap();
```

- **The record gives each field its path.** The path of `title` is
  `notes`, then `title`. So `Note.title` alone has the same context as in
  the whole record.
- **A labelled record path labels every field's path.**
  `recipher.record(label("notes"), { .. })` gives each field a labelled
  path.
- **A record type's properties are its fields.** So a record takes its
  partition and its bind in an argument, not from a method.
- **Each ciphertext field stores a copy of a label of the record.** The
  record compares the copies before any key is requested.

### Still open

- **Policies.** A policy restricts who can read a value, and ZeroKMS
  checks it. The Rust declaration design has none yet. The policies this
  plan names are `forSub`, `forTenant`, `notBefore`, and `notAfter`.
- **A partition or a bind read from a field.** Stack Encrypt has parked
  this form. A row ID in a field cannot be the bind of the record yet.
- **Refinements** (phase 3). `refine` adds a label or a policy to a stored
  value without encrypting it again. It waits for #1567.

## Values

The conversion between JavaScript values and Stack Encrypt is the value
bridge, `recipher-value-napi`, in `recipher-js/value-napi`. It reads
JavaScript values into vitaminc's plaintext model, which Stack Encrypt
encrypts, and builds them back. It is a copy of vitaminc's
`vitaminc-aead-napi` 0.10.0, moved here because only this SDK uses it. It
is not published.

- `JsRef` reads a live JavaScript value as an `Encrypt`, on the JavaScript
  thread. `JsRef::to_frame` snapshots it as a frame, which a worker thread
  then seals with no access to JavaScript.
- `JsBuilder` is a `Sink` that builds the JavaScript value of a decrypt.
- `Wrappers` defines the classes for the types JavaScript lacks.

So no JSON text of a row crosses the boundary.

| JavaScript | Encrypted as | Decrypts as |
|---|---|---|
| `string` | text | `string` |
| `boolean` | boolean | `boolean` |
| `number` | a 64-bit float | `number`. A 32-bit float widens exactly |
| `bigint` | an integer, at the narrowest width that holds it | `bigint`, for every width |
| `Uint8Array`, `Buffer` | bytes | `Uint8Array` |
| `Date` | a timestamp, in milliseconds | `Date` |
| `RcTimestamp.from("2026-11-23T01:02:03.000000001Z")` | a timestamp, in nanoseconds | `Date` when it is whole milliseconds, else `RcTimestamp` |
| `RcDate.from("2026-11-23")` | a calendar date | `RcDate` |
| `RcDecimal.from("1.50")` | a decimal, with its scale | `RcDecimal` |
| `RcUuid.from("..")` | a universally unique identifier (UUID), from #1996, as a value or a record field | `RcUuid` |
| `null` | a typed null, where the field type has `.null("sealed")` and a fixed-width kind | `null`, where the field type declares a null mode |

- **Integers are a `bigint`.** A `number` is a float, and `5` does not
  match the integer `5n` in a query. Integer data uses `bigint`.
- **An integer's width is not chosen.** The bridge stores a `bigint` at the
  narrowest width that holds it. Equality terms are the same across
  widths, so `5n` here matches an `int64` 5 from Go.
- **A UUID is an `RcUuid`.** Stack Encrypt's dynamic value model has a UUID
  kind, `ValueKind::Uuid` (#1929). A UUID field takes an equality index
  only. The SDK encrypts an `RcUuid` as that kind from #1996, as a value
  on its own or in a record field declared `kinds.uuid`. A decrypted
  `RcUuid` contains lowercase hyphenated hex. A string that contains a
  UUID is encrypted as text. Until #1996 merges, the SDK refuses an
  `RcUuid` with `recipher_js::uuid`.
- **A null is asked for, as with Rust's `Option<T>`.**
  `encrypted(kinds.int64)` reads as `bigint`, and a null in its place is
  an `Err`. A field type with a null mode reads as `bigint | null`. To
  encrypt a null alone, a caller names that type:
  `keyset.encrypt(encrypted(kinds.int64).null("sealed"), null)`. A lone
  `null` with no type is refused.
- **No precision is lost.** A timestamp finer than a millisecond opens as
  an `RcTimestamp`, never as a rounded `Date`.
- **The wrapper classes are the bridge's.** Each is made with `from`, such
  as `RcDecimal.from("1.50")`. `from` checks the text and returns a
  `Result`. Each instance holds its text and is frozen. The classes have
  no public constructor. The core package re-exports the
  four the language adapter defines. The classes were renamed in #1775 to
  `RcDate`, `RcTimestamp`, `RcDecimal`, and `RcUuid`. vitaminc's own
  bridge names them `VcDate`, `VcTimestamp`, `VcDecimal`, and `VcUuid`.
- **The bridge's safety rules apply.** Only a plain object is read, by its
  own enumerable string keys. A `Map`, a `Set`, a class instance, a sparse
  array and a string with an unpaired surrogate are refused. A polluted
  prototype cannot add a key or see a decrypted value.
- **Nesting has two limits.** Both count levels the same way. The top
  value is level 0, and each array or object puts its items one level
  further down. So in `[[1]]`, the `1` is two levels down.
  - The bridge reads no value more than 128 levels down. That is the
    frame's limit.
  - A JSON document has no array or object more than 126 levels down,
    counted from the document's own top. So at most 127 arrays and
    objects nest inside one another, and a scalar can be 127 levels
    down. Stack Encrypt's JSON parser reads no deeper. #1775 checks this
    limit when `json(..)` reads the document, and refuses a deeper one
    with `recipher_js::too_deep`.
  - A `Json` never sits inside a value tree. In #1775, `encrypt` takes a
    `Json` as one value, or as one item of an array of values. Each item
    is read from level 0. A `Json` anywhere deeper is refused. So only
    the document's own limit applies to a document.
- **A failed conversion is an `Err`.** The bridge reports which rule a
  value broke as a typed refusal, a diagnostic with a `recipher_js::` code,
  such as `recipher_js::not_plain` or `recipher_js::too_deep`. A scalar out of
  range keeps its own code, such as `ERR_INTEGER_RANGE`. The SDK returns
  either as an `Err` with that code.

**A record field's kind.** A record field declares its kind, because the
stored type is fixed before any row exists. The kind checks the value: an
`int32` field refuses a `bigint` outside 32 bits. The TypeScript type of
each kind is the one in the table, so an integer field is a `bigint`, at
every width. A `number` in an integer field does not compile.

**Integers in an adapter.** An ORM such as Drizzle gives an integer column
as a `number`. The adapter converts, because the adapter has the column's
type. The column's TypeScript type is `number | bigint`.

- On the way in, a `number` that is a safe integer becomes a `bigint`. A
  `bigint` is accepted as it is. A whole `number` outside the safe range
  is refused, because it may have lost digits.
- On the way out, an integer within 2^53 - 1 of zero becomes a `number`.
  A larger integer comes back as a `bigint`. So the adapter can read every
  stored row, such as an `int64` above 2^53 that Go wrote.

The core has one mapping, and it is the bridge's.

**The wasm build.** The value bridge is for Node bindings only. The wasm
build needs the same mapping over `wasm-bindgen`'s `JsValue`, with the same
wrapper classes and the same refusals. It belongs beside the napi bridge,
in `recipher-js`. cipherstash/vitaminc#632 asked for it in vitaminc, and
moves here. vitaminc's other binding package, `vcffi`, is the Go transport
into a WASI guest and does not apply here. Both builds run the bridge's
value conformance cases (`value-napi/tests/value-conformance.cjs`).

**JSON documents.** `json(value)` encrypts a JSON document, for a `json`
field or an EQL `Json` type. A JavaScript `number` cannot hold every
integer a JSON document can. So an integer outside the safe range is a
`bigint` in the tree.

On encrypt, #1775 stores a whole number in a document by these rules.
Each range includes both ends.

| The whole number | As a `number` | As a `bigint` |
|---|---|---|
| -(2^53 - 1) to 2^53 - 1 | an integer | an integer |
| 2^53 to 2^64 - 1 | refused, and the refusal asks for a `bigint` | an integer |
| -2^63 to -2^53 | refused, and the refusal asks for a `bigint` | an integer |
| -(2^64 - 1) to -(2^63 + 1) | refused: no exact form in a document | refused |
| 2^64 or more, or -2^64 or less | a float, such as `1e20` or `-1e20` | refused |

A whole `number` outside the safe range may have lost digits, so the
refusal asks for a `bigint` where one fits. Below -2^63 no `bigint`
fits, so the refusal says the integer has no exact form. A `number` with
a fraction is a float. `NaN` and the infinities are refused.

On decrypt, an integer outside the safe range comes back as a `bigint`.
The conversion is in Rust, and Stack Encrypt's one parser reads the result.
On the native build, a test in #1775 (`__tests__/addon/values.test.ts`,
"keeps an integer outside the safe range as a bigint") round-trips
2^64 - 1. The wasm build is not built yet. The plan is for the wasm build
to pass the same test, and the `eql-json-v1` case that contains
`18446744073709551615`.

The value profile of the conformance suite (`record-values-v1`) is the
contract for the record kinds. Its cases include every kind at its edges
and the conversions the host refuses.

## The EQL extension

`@cipherstash/eql/recipher` adds one thing to the core: a field type for
each EQL v4 type. A field of that type is stored as the EQL value, ready
for a PostgreSQL column.

```ts
import { Cipher, eq, label, passthrough, record } from "@cipherstash/recipher";
import { types } from "@cipherstash/eql/recipher";

export const users = record(label("users"), {
  id: passthrough<bigint>(),
  email: types.TextEq(),
  name: types.TextMatch(),
  age: types.IntegerEq({ null: "sealed" }),
  profile: types.JsonSearch({ ordered: ["$.score"] }),
});

const cipher = await Cipher.create({ records: [users] }).unwrap();
const keyset = cipher.defaultKeyset();

const encrypted = await keyset.encrypt(users, records).unwrap();
const byEmail = await keyset.query(users.email, eq("ada@example.com")).unwrap();
```

- **An EQL type is a field type, written in TypeScript.** It has the four
  parts of any field type. `TextEq` asks for the outputs `c` and `eq`. Its
  visitor builds the EQL value from the field's part of the tree. Stack
  Encrypt needs no knowledge of EQL to produce it.
- **The cipher has no extension.** A record with an EQL type goes to the
  same build of the language adapter as any record. There is no EQL build,
  and `Cipher.create` takes no `extensions`.
- **The same record and the same calls.** An EQL type goes where
  `encrypted(..)` goes in a record. `encrypt`, `query`, and `decrypt` are the
  core's. The extension adds no call of its own for a scalar type.
- **The path of an EQL value is a label of two segments:** the table,
  then the column. The declaration gives it, as it gives every path. In a
  record, the record's name and the field's name give it. So a record of
  EQL fields has a labelled path, as `users` above has. A bare EQL type
  states its own: `types.TextEq().path(label("users")).path(label("email"))`.
- **The visitor builds `i` from that label.** The visitor of the EQL field
  type reads the label, and writes the identifier `i` from it.
- **The stored field is EQL v4 JSON**, ready for a SQL parameter. Its `c`
  is a prefix and the base64 of the sealed leaf. A type writes the prefix
  `rc:1:`, and reads that prefix and the older `stack-encrypt:1:`.
- **Decrypt checks the stored `i`.** The type's `leaf` function compares
  the stored `i` with the path of its declaration. A value whose `i`
  differs is refused, as a context mismatch.
- **A query value comes from the query type.** Each EQL type has its
  query types, and each query type builds its own value.
- **The types come from the EQL catalog.** A TypeScript writer is added to
  `eql-codegen`. For each type it writes the outputs with their
  options, the visitor, the `leaf` function, and the query types. A drift
  check fails CI when the file is stale.
- **A conformance suite compares each type with Rust's.** Rust's types in
  `eql-bindings` are the reference. For every type, the suite compares the
  TypeScript value with Rust's, under the test key source. It compares `c`
  by opening it.
- **JSON documents.** A `JsonSearch` field has its document operators:
  `contains`, `contained_by`, the comparisons at a path, `element_match`,
  `match`, and the reads `selector`, `subtree`, `children` and
  `child_count`. The plan for one walk checks first whether a JSON search
  type can be built in the host language.
- **A partition and a bind** (phase 2). An EQL record takes them as any
  record does. A tenant is a `tenantId(..)` partition, given on each call
  with `withPartition`.

## Credentials, keysets and audit metadata

- **Credentials.** `Cipher.create()` finds credentials as every SDK does:
  the `CS_*` variables, then the profile that `stash auth login` writes. On
  Node, `stack-kms`'s profile store reads the file. The wasm build has no
  file system, so its credentials come from the variables or the cipher's
  options.
- **A credential with each call.** A cipher built over a strategy that
  takes a credential with each call, such as OIDC federation, has a
  different type. Its calls return a builder that cannot be awaited until
  `.withCredential(jwt)` is called. Forgetting it is a type error, as it is
  a compile error in Rust. It is the one mistake with a call that is not
  an `Err`, because the compiler finds it first. The JWT is read in the caller's request, which is
  what #1565 asks of `@cipherstash/stack`.
- **Keysets.** `cipher.defaultKeyset()` is the keyset a ZeroKMS
  administrator set for the client. `cipher.keyset(name)` is any other,
  loaded on first use.
- **Audit metadata.** `.audit({ ... })` on `encrypt`, `decrypt`,
  and `openJson`. A date and time in it is sent
  as RFC 3339 text in UTC, the form every SDK sends. A query has no
  data-key request, so it has no `.audit`.
- **Testing without ZeroKMS.** `@cipherstash/recipher/testing` builds a
  cipher over Stack Encrypt's deterministic test keys, with no credentials and
  no network, as Go's `encrypttest.NewClient` does.

## Results and errors

No promise the SDK returns rejects. Every call returns, or resolves to, a
`Result<T, RecipherError>`, as a Rust call returns one. `Cipher.create`
does too. One case throws: a method called without its object, as in
`stored.map(cipher.decrypt)`. The JavaScript engine throws a `TypeError`
before any of the SDK's code runs (#1801).

```ts
const sealed = await keyset.encrypt("a secret message");

// Narrow it.
if (sealed.isOk()) {
  store(sealed.value.c);
} else {
  log(sealed.error.code);
}

// Or combine it.
const bytes = sealed.map((value) => value.c).unwrapOr(null);

// Or combine it before the await, on the pending result.
const stored = await keyset
  .encrypt("a secret message")
  .map((value) => value.c)
  .unwrapOr(null);
```

- **The methods are Rust's `Result` methods,** in camelCase: `isOk`,
  `isErr`, `ok`, `err`, `map`, `mapErr`, `mapOr`, `and`, `andThen`, `or`,
  `orElse`, `unwrapOr`, `unwrapOrElse`, `unwrap` and `expect`. Each does
  what Rust's does. `unwrap()` and `expect(..)` are the only functions that
  throw, as they are the only ones that panic in Rust. They are for a
  script, a test or a startup path.
- **An async call returns a pending result (#2026).** It is a thenable,
  not a `Promise`. It has the methods that set up the call (`.audit`,
  `.withCredential`, `.signal`, and in phase 2 `withPartition`,
  `withBind`, and `expect`). It also has the `Result` methods that need no value
  before it arrives: `map`, `mapErr`, `andThen`, `orElse`, `unwrap`,
  `unwrapOr`, `expect`, and `match`. So `await x.unwrap()` needs no
  parentheses. The setup methods come first, because a `Result` method
  starts the call. `isOk` and `isErr` are left out, because the value
  has not arrived.
- **Awaiting a pending result never rejects.** `await x` gives a `Result`.
  Only `unwrap` and `expect` reject, on an `Err`, as they throw on a
  `Result`.
- **The package's TypeScript makes the pending result**, as it makes
  each `Result`. The language adapter returns a promise of a plain result
  object.
- **A call that does not wait returns a plain `Result`:** `RcDate.from`,
  and the other factories.
- **`Result` is the core's own type**, with no dependency, so it can stay
  as close to Rust's as TypeScript allows. `Ok` and `Err` are its two
  cases, and `isOk()` narrows the type as a Rust `match` does.
- **An error is Stack Encrypt's diagnostic, as a value.** Stack Encrypt's errors
  are miette diagnostics, and a `RecipherError` carries all of one, as the
  Go SDK's `Diagnostic` does: the stable `code` (`stack_encrypt::aead`),
  the one-line `message`, the `help`, the `url` of its documentation page,
  the `severity`,
  the structured `fields` (a refusal's `reason` among them), and the
  `causes` behind it. `field` and `record` name the field and the record
  at fault, which the SDK knows where Stack Encrypt does not. A cause from another library is
  named as one and its message is never copied. Stack Encrypt sets no `url`
  yet (#1790); the property shows the link when it does.
- **The SDK adds nothing of its own to an error's description.** A caller
  switches on `code`. There is no coarser grouping that the SDK invents:
  a grouping the SDK made up would have to be kept in step with every
  Stack Encrypt error, in every language. The SDK's own errors (a value that is
  not a record, a build that did not load) are diagnostics too, declared
  the way Stack Encrypt declares its own, with codes under `recipher_js::`,
  named after the crate as Stack Encrypt's are, so that no SDK code can clash
  with a Stack Encrypt code when Stack Encrypt takes the name `recipher`. The
  value bridge says which rule a refused value broke as a typed value, so
  nothing reads the wording of a message.
- **Nothing else escapes as an exception.** A failure in the language adapter,
  such as a build that does not load, is an `Err` too. A test passes each
  call a wrong argument and a failing key service, and asserts that none
  throws or rejects. Another asserts that a method called without its
  object throws a `TypeError`, so the one exception stays documented.
- **No error holds a secret.** No message, property or `toString()` holds
  a plaintext, a key, a token, a ciphertext or a context value. A
  decrypted row's `inspect` output names its fields and hides their
  values, as Go's `Redacted` does.

## Plaintext hygiene

A JavaScript string cannot be wiped. The SDK keeps the number of copies
down instead:

- The value bridge reads a JavaScript value into a frame, which lives
  in a buffer wiped when it drops. Every copy Rust makes of a string on
  the way in is wiped. No intermediate JSON text holds the row.
- A decrypted frame is converted straight into JavaScript values.
- The wasm build follows the same rules. When a call ends, the buffers
  that call owned are wiped: on success, on failure and on cancellation.
  Other calls in flight share the same linear memory and still hold theirs.

A heap-hygiene test in the crate runs each operation under the watching
allocator of `packages/stack-encrypt/tests/heap_hygiene.rs`. A wasm test checks the three endings of a
call. The plaintext the JavaScript engine holds is outside what any test
can check, and the README says so.

## Promises and cancellation

- Every operation returns a `Promise` of a `Result`, which never rejects.
  napi-rs runs Stack Encrypt's future on its tokio runtime. The wasm build
  runs it through `wasm-bindgen-futures`,
  and ZeroKMS requests go out through the runtime's `fetch`.
- A call takes an `AbortSignal`. Aborting drops the future, which wipes what
  it held, and the call resolves to an `Err` with a code of its own for a cancelled call. Only that call fails; the
  cipher goes on serving others. The Go SDK's cancellation tests
  (`languages/golang/encrypt/cancel_test.go`) are the list of cases.

## The adapters

`@cipherstash/stack-drizzle`, `@cipherstash/stack-supabase` and
`@cipherstash/stack-prisma` move onto `@cipherstash/recipher` and
`@cipherstash/eql/recipher`. Each takes a new major version that depends on
them and drops `@cipherstash/stack`.

No adapter moves until `recipher-compat` exists. A new major then reads
the EQL v3 rows the current major wrote, so no customer upgrades into data
they cannot read.

- **Columns.** Each adapter maps its own column objects to a record and a
  field name, as each maps them to a table and a column name today:
  Drizzle by its column builder's table and name, Supabase.js by the table
  and the column string it filters on, and Prisma Next by its routing key.
- **Batches.** Drizzle's batched query terms map to `keyset.query`.
  Supabase's model encryption maps to `keyset.encrypt` and
  `cipher.decrypt`. Prisma Next's middleware encrypts and decrypts column
  by column. That maps to `keyset.encrypt` and `cipher.decrypt` with one
  field of a record, such as `User.email`.
- **SQL.** Each adapter writes EQL v3 SQL today: `eql_v3` operators and
  casts, and Prisma Next's baseline migration installs the v3 bundle. Each
  moves to the EQL v4 functions and query domains, taking the cast from the
  query term's `domain`.
- **Installing EQL v4.** `@cipherstash/eql` ships the v3 bundle, and
  `stash eql install` installs it. Both need the v4 bundle before an
  adapter can move. That is its own piece of work, in the CLI and in
  `packages/eql`, and step 17 depends on it.
- **Supabase.js.** The v3 adapter refuses some operators because PostgREST
  cannot write the `eql_v3.query_*` cast they need. Whether PostgREST can
  write the v4 query domains is checked before the Supabase step; the
  answer decides which operators the new major offers.
- **DynamoDB.** `@cipherstash/stack/dynamodb` is a subpath of
  `@cipherstash/stack`, not an adapter package. DynamoDB has no EQL, so it
  needs the core only. It moves to `@cipherstash/recipher/dynamodb` after
  the adapters, and also waits for `recipher-compat`, which reads the
  items the current integration wrote.
- **Skills.** `skills/stash-drizzle`, `stash-supabase`, `stash-prisma`,
  `stash-dynamodb`, `stash-encryption` and `stash-indexing` change with
  their adapters, in the same pull requests.

## Room for EQL v3 and v2

`recipher-compat` is planned to read and write EQL v3 and v2 on Stack
Encrypt too. In TypeScript it arrives as another extension, beside
`@cipherstash/eql/recipher`, with no new call shape. So this plan holds to
three rules:

- **The EQL version is in the field's type, never in a call.** A
  declaration names an EQL v4 type from the catalog. A v3 type would be
  another type in the same record, through the same `encrypt`, `query` and
  `decrypt`.
- **The core never names an EQL type.** The crate takes its
  `TargetResolver` from a cargo feature, and an extension's build turns on
  its own.
  A resolver that knows the v3 and v2 types is another extension's.
- **Nothing outside an extension's generated catalog knows a type's
  version.** Query terms carry their SQL domain, and adapters write casts
  from it, so an adapter does not branch on the version.

A cipher runs in one build, so two extensions in one cipher need one build
that holds both. That is decided when `recipher-compat` is designed, and
these rules are checked then.

## Tests

- **Conformance.** A Vitest runner for every profile in
  `conformance/stack-encrypt/v1`, against both the napi build and the wasm
  build (#1479). The core package runs the profiles that name no EQL type.
  `@cipherstash/eql` runs `eql-json-v1`. Phase 1 runs the cases that take no
  context from the caller. Phase 2 adds the context profiles, as Stack
  Encrypt rewrites them for partitions and binds. Today they are
  `record-contexts-v1`, `record-context-boundaries-v1` and
  `record-bindings-v1`. A case a phase skips is listed as not run, never as
  passed. The exchange profile enrols TypeScript in
  `scripts/stack-exchange-conformance.mjs`, so TypeScript opens what Rust
  and Go wrote in the same run, and they open what TypeScript wrote.
- **The core has no EQL in it.** A test fails if the core package's
  builds link `eql-bindings`, or if its TypeScript names an EQL type.
- **The SQL entries stay light.** A test fails if the root, `./schema` or
  `./sql` entry of `@cipherstash/eql` imports the core or loads a build.
- **A frozen stored-rows file** (phase 3). Rows the first stable release
  wrote, opened on every build and never regenerated.
- **Value conversion.** The bridge's value conformance cases on both builds,
  and the value profile for the record kinds. A fuzz target on the wasm
  build compares its frame for a value with the napi bridge's.
- **Rust quality gates.** The two crates get the checks the stack-*
  crates have: mutation testing, the CRAP gate, unused dependencies, and
  fuzz targets for the bridge's text parsers and the JSON conversion. The
  copied JavaScript comes under Biome. #1797 lists them.
- **Type tests.** A wrong row, a wrong value, an unknown field, an
  operator a field cannot answer, and an EQL type
  against a cipher without the extension do not compile.
- **Nothing throws.** Every call is run with a wrong argument, a failing
  key service and an aborted signal. Each must resolve to an `Err`. A
  method called without its object is the exception: it throws a
  `TypeError`, and a test says so.
- **Extension versions.** A build with another adapter interface number is
  refused by `Cipher.create`, and two EQL builds with the same number both
  load.
- **Edge runtime.** Each package's wasm build runs one encrypt, query and
  decrypt under an edge runtime in CI (Miniflare or `workerd`).
- **Live.** One credentialed round trip of the core against ZeroKMS, and
  one of the EQL extension against ZeroKMS and PostgreSQL with EQL v4
  installed, in a path-filtered workflow like the other `integration-*.yml`
  jobs. Each adapter's live suite moves to EQL v4 with its major.

## Packaging and release

The packages follow `@cipherstash/auth`:

- `release.yml` builds the six platform bindings and the wasm build of each
  package, and publishes the platform packages before the wrapper, as
  `publish-auth` does. npm trusted publishing is set up for each package,
  bound to `release.yml`.
- `@cipherstash/eql` keeps EQL's version, which its SQL bundle, its docs,
  its image and the `eql-bindings` crate share. Its release gains the six
  platform bindings and the wasm build of the extension. A change to EQL's
  SQL and the bindings for it ship together, in one EQL release.
- `@cipherstash/recipher` has its own version. An EQL release is built
  against one version of Stack Encrypt, and works with every core version that has the same
  adapter interface number. The peer dependency of `@cipherstash/eql` names
  that range. A new EQL release is needed for the core only when the
  interface number changes.
- Each package gets a changeset like any other workspace package.
- The crates depend on `stack-encrypt` and `eql-bindings` by path, so one
  release carries Stack Encrypt of its own commit. Each package names that
  commit in an `engineCommit` export, for a bug report.

## Documentation and skills

- The core's README starts with the steps to encrypt and decrypt one
  value, then a record, then a query term. It needs no database. The
  README of `@cipherstash/eql` gains the steps to a working round trip
  through PostgreSQL. Both are tested in CI.
- A skill under `skills/` for the core at its stable release, since skills
  ship to customers. `skills/stash-postgres` and `skills/stash-indexing`
  gain the extension.
- `AGENTS.md` (repository layout) and `SECURITY.md` (package list) gain
  each package in the pull request that adds it.

## Order of work

Each step is one pull request, and each ends with its tests passing in CI.

### Phase 1: now

The core, with no EQL:

1. **Walking skeleton.** The crate, its generated types and the core npm
   package.
   `Cipher.create`, `Result`, and plain `encrypt` and `decrypt` of one
   `string` value on Node, with no context. CI builds it on Linux. Proves that Stack Encrypt's futures run on
   napi-rs's runtime. Adds the test that the crate links no
   `eql-bindings`.
2. **Values.** The value bridge for every type in the table above
   except `RcUuid`. The wrapper classes, an array of values, `bytes` for
   a file, the value profile, and the fuzz target. `opaque` for a whole
   object follows the storage-blob converter (#1822). #1996 adds
   `RcUuid` after step 3, over Stack Encrypt's UUID kind (#1929). A
   `RcUuid` then encrypts as a value on its own, with no record. The
   pull request comes after step 3 so that its tests can also store a
   UUID record field.
3. **Records.** Two pull requests:
   - #2089 adds the reader of a ciphertext tree and its visitor. It also
     adds the two native calls: one returns a record's tree, and one
     takes a tree back.
   - #2096 adds `record`, `encrypted`, `passthrough`, and nulls. It also adds
     the types of a record and of an encrypted record, the type tests,
     and the declaration, runtime, and read profiles.

   One field of a record, such as `User.email`, comes later, when Stack
   Encrypt can encrypt and query one field of a record. The pending result
   (#2026) follows the records, and changes every async call before search
   terms add more.
4. **Search terms.** The indexes, `query`, every operator, match `verify`
   and `targetLimit`, and the scalar and query-refusal profiles. The
   options of a match index (#1673) are not offered yet.
5. **Credentials, keysets, audit metadata and cancellation.** The
   per-call credential type, the testing cipher and the lifecycle profile.
6. **The wasm build.** The `wasm-bindgen` crate, the common crate for
   what the two builds share, the value mapping over
   `JsValue`, the export conditions, the inlined build and the edge-runtime
   test.

Then the EQL extension:

7. **EQL types.** The `./recipher` entry of `@cipherstash/eql`, the `eql`
   cargo feature, the extension passed to `Cipher.create`, the `eql-codegen` writer and its drift check,
   and the scalar EQL types on Node and on wasm.
8. **JSON documents.** `JsonSearch` and the EQL/JSON profile.
9. **Exchange.** The exchange enrolment, so TypeScript, Rust and Go open
   each other's values in one run.

10. **Pre-release.** The platform packages, the release jobs and npm
    trusted publishing, and the READMEs. Both packages are published to
    npm under a pre-release version and tag, never as `latest`.

Phase 1 ends with a core and an extension that pass every conformance case
with no caller context, on Node and on wasm, and that anyone can install
as a pre-release. Each README says that a pre-release makes no promise
that a later version opens its stored values.

### Phase 2: partitions and binds

11. **Partitions and binds.** `tenantId`, `uniqueId`, `given`, and their
    labels. `.partition(..)` and `.bind(..)` on a field type and on a
    record. `withPartition`, `withBind`, and `expect` on a call. The
    context profiles.
12. **Policies.** `forSub`, `forTenant`, `notBefore` and `notAfter`, each
    when Stack Encrypt and ZeroKMS have it, with a live test of a refused
    reader.

Each phase 2 step is published as a pre-release too.

### Phase 3: after the issues that change stored bytes

13. **Catch up with Stack Encrypt.** Match options (#1673), refinements
    (#1567), the plan checked against the JSON Schemas (#1678), and any
    rename from #1489 not yet taken.
14. **Stored rows.** The frozen stored-rows file.
15. **Stable release.** The first versions published as `latest`, with the
    promise that later versions open their stored values, and the skills.
16. **The adapters.** Drizzle, then Prisma Next, then Supabase, each a
    major version in its own pull request. This step waits for EQL v4 to
    install through `stash eql install`, and for `recipher-compat`.
17. **DynamoDB.** `@cipherstash/recipher/dynamodb`, on the core.

## Decisions

Decided on 2026-11-23:

- The adapters' new majors wait for `recipher-compat`. No customer
  upgrades before it.
- A timestamp is a `Date`. The types JavaScript lacks are the value
  bridge's wrapper classes, not `Temporal`.
- DynamoDB moves onto the core, after the adapters.
- The EQL extension is part of `@cipherstash/eql`, not a new package.
- The core has plain encryption, with no context.
- The core and EQL are released apart, so several EQL versions work with
  one core. The EQL builds are published beside `@cipherstash/eql`, as
  `@cipherstash/eql-<platform>`.
- Values convert through the value bridge. A value's type picks how it
  is encrypted, and no call names a kind.
- Integers are a `bigint` in the core, at every width. An adapter converts
  for an ORM whose integer columns are a `number`.
- A plain object is refused, as in Rust. The caller chooses `opaque` or
  `json`.
- One value returns one result. An array returns an array.
- Calls return a `Result` and never throw. `Result` is the core's own
  type, with Rust's methods.
- Phase 1 ends with a pre-release on npm.
- The SDK has two Rust crates until the wasm build needs more. The two
  are the language adapter and the value bridge.
- Rust defines the classes and napi-rs generates their types. TypeScript
  keeps `Result` and the declaration types. (The typed signatures moved
  into Rust's `ts_type` attributes on 2026-11-25.) Replaced on
  2026-12-07: see below.

Decided on 2026-11-25:

- The value bridge is `recipher-value-napi`, an unpublished crate in this
  repository, copied from vitaminc's `vitaminc-aead-napi`. Its refusals
  are typed diagnostics.
- An error is Stack Encrypt's whole diagnostic: `code`, `message`, `help`,
  `url`, `severity`, `fields` and `causes`, with `field` and `record`
  added by the SDK. A refusal's reason is in `fields`.
- An error has no `kind`. A caller switches on `code`, as in every
  language SDK, so no grouping has to be kept in step across languages.
- A method called without its object, as in `stored.map(cipher.decrypt)`,
  throws a `TypeError` (#1801). The JavaScript engine checks the object
  before any Rust runs, and no napi-rs setting turns the check off.
  Everything else, a wrong argument included, is an `Err`. So Rust
  returns each `Result` itself, and the TypeScript layer that wrapped
  each native method, and the hand-written interfaces that typed it, are
  gone. The last sentence was replaced on 2026-12-07: see below.

Decided on 2026-11-29:

- The language adapter is thin. `record()` writes Stack Encrypt's plan,
  and the language adapter reads it and calls `dynamic`. A gap is fixed in Stack
  Encrypt. The rules are in [What it is](#what-it-is).
- Stack Encrypt's names for a plan's outputs are used as they are. An
  alias is a change to Stack Encrypt's plan.
- A record's field can name an EQL type, through the plan's `target`. The
  EQL types are optional, and `@cipherstash/eql` defines them. The design
  is in [The EQL extension](#the-eql-extension). The record pull request
  does not include them.
  Replaced on 2026-12-07: an EQL type asks for plain outputs, and the
  plan names no target. See below.

Decided on 2026-12-07:

- The Rust layer between JavaScript and Stack Encrypt is the language
  adapter. This plan no longer calls it a binding.
- TypeScript defines `Cipher` and `Keyset`, over a thin language adapter.
  The language adapter returns plain result objects, and the TypeScript
  makes each `Result`. The reasons:
  - Security is about even. Plaintext is in the same places, and a
    caller's code never runs inside a native callback.
  - Performance is about even: one promise step and one small object for
    each call, next to a key request.
  - Maintainability is better. The record code is written once for the
    native and wasm builds, and its tests need no Rust.
  - Developer experience is better. The compiler checks the overloads,
    and go-to-definition lands in real code.
- The package exports `Cipher` and `Keyset` as types, and not as classes.
  Stack Encrypt's Rust API has no public constructor for either. A type
  with no class is the closest that TypeScript has to that.
- The language adapter's declarations name precise types, never
  `unknown`.
- The language adapter's error codes are Stack Encrypt's. A code of the
  SDK's own is a stated exception.
- `keyset.encrypt(value)`, with no record, stays in the SDK. It is short
  for an encrypted field with no kind, and returns that field's map,
  `{ c }`. The `Ciphertext` object, the `{ kind }` option, and
  `nullable(..)` go: a field type says each of those.

- A record follows the plan for one walk and for stored types built in the
  host language. A record is an object of field types. A field type has
  five parts:
  - the outputs it asks for;
  - a visitor that builds its encrypted value from the ciphertext tree;
  - a function that returns the sealed leaf for decrypt;
  - a decrypt visitor. It builds what decrypt returns, and decides what a
    missing field means;
  - the queries it answers.

  `record` makes the plan and the record's visitor from them. TypeScript
  has no declaration that is read as data at run time.
- A call takes the type first, as an argument: `keyset.encrypt(User, user)`
  and `cipher.decrypt(User, encrypted)`. This replaces the rule that the
  plaintext comes first, and the options `{ record }` and
  `{ record, field }`. One field of a record is `User.email`.
- The core field types are `encrypted(kind)` and `passthrough<T>()`. The
  index steps have the names of Rust's index types. The documentation
  writes `recipher.encrypted(..)`.
- The encrypted value of an `encrypted(..)` field is the field's map as
  Stack Encrypt returns it, such as `{ c, eq }`. TypeScript renames and
  groups nothing, unless a field type's own visitor does.
- A query takes a field type and an operator function:
  `keyset.query(User.email, eq("ada@example.com"))`.
- Nothing in the core assumes EQL.
- A batch is all or nothing by default. Partial results are a second
  path. That path waits for Stack Encrypt (#2101).
- A decrypt visitor has two methods, `value` and `missing`. `optional`,
  `partial`, `pick`, and `withDecryptVisitor` return a type with other
  decrypt visitors.
- A batch of queries that spans fields is not in this plan.
- An EQL type is a field type written in TypeScript. The cipher has no
  EQL extension. The language adapter has no EQL build.
- A passthrough value goes to Stack Encrypt with its record. The
  passthrough field type reads and writes the value's frame through the
  language adapter. A passthrough value is plain data.
- The SDK makes no check of a record that Stack Encrypt makes.
- Stack Encrypt's Rust API is the reference for an SDK. The Go SDK is not.

Decided on 2026-12-24:

- A context follows the Rust declaration design. A field type states its
  path, its partition, and its bind: `.path(..)`, `.partition(..)`, and
  `.bind(..)`. A record gives each field its path, and states a partition
  and a bind for every field.
- No call takes a context. The caller gives only the value of a `given`
  partition or bind, with `withPartition` or `withBind`. On decrypt,
  `expect` says what a label must be.
- `label(..)` marks a component that is also written beside the
  ciphertext.
- An EQL value takes its path from its declaration, as every other value
  does. The path is a label of two segments: the table, then the
  column. The visitor of the EQL field type builds `i` from that label.

## What was checked

Run on 2026-11-22, on `next` at `38db57856`:

- `cargo check --target wasm32-unknown-unknown -p stack-encrypt --features dynamic`:
  passes.
- `cargo check --manifest-path packages/eql/Cargo.toml -p eql-bindings --features targets --target wasm32-unknown-unknown`:
  passes.
- `stack-kms`'s HTTP connection on `wasm32` uses reqwest's `fetch` backend
  (read in `packages/stack-kms/src/connection/http.rs`).
- `@cipherstash/auth` uses napi-rs 2 with napi's tokio runtime, and a
  `wasm-bindgen` sibling crate (`stack-auth-wasm`), chosen by the `node` and
  `default` export conditions (read in their `Cargo.toml` and
  `package.json`).
- The adapters name columns by table and column name: Drizzle passes
  `{ table, column }` to `encryptQuery` (`stack-drizzle/src/operators.ts`),
  Supabase passes the table and column strings
  (`stack-supabase/src/query-encrypt.ts`), and Prisma Next passes a
  routing key per column (`stack-prisma/src/execution/sdk.ts`).
- The CLI's installer and `@cipherstash/eql` carry no EQL v4 bundle
  (searched `languages/typescript/packages/cli/src` and
  `packages/eql/packages/eql/src`).
- `dynamic::Planned`, `Plan::query`, `Plan::field`, `QueryTerm::domain` and
  the per-call credential exist on `next` and are covered by their
  doctests.

Read on 2026-11-23, on `next` at `e62420d8e`:

- The state of each issue in [Phases](#phases): #1669 and #1398 are
  closed; the others named there are open.
- A plan field declares its context as a list of names
  (`"context": ["users", "email"]`, in the module example of
  `packages/stack-encrypt/src/dynamic/record/planned.rs`), and a `Planned`
  encrypts and decrypts with no context from the caller (`encrypt_into`
  and `decrypt_from` in the tests of `dynamic/record.rs`). An expected
  context is an `Option<Label>` in `planned.rs`, which phase 1 never
  passes.
- Of the conformance case files, only `record-bindings-v1` names a scope
  or a binding; `record-declarations-v1` and `record-reads-v1` have cases
  that name a context field.
- Stack Encrypt separates the EQL types from itself. A plan field is plain
  outputs (`"outputs": ["c", "eq"]`) or one named target. A
  `TargetResolver` that the host links in runs a named target, and
  `NoTargets` is the build without one
  (`packages/stack-encrypt/src/dynamic/mod.rs`). `eql-bindings`' `targets`
  feature is the resolver for the EQL types. Go's `encrypt/eql` embeds a
  second guest build with them.
- Stack Encrypt's documentation order: a scalar, a context, credentials, a
  whole value as one ciphertext (`OpaqueBlob`, `src/blob.rs`), then
  records (`packages/stack-encrypt/src/lib.rs` and `examples/`).
- A whole value is sealed outside `dynamic`: a `ValueFrame` implements
  `Encrypt`, and `keyset.encrypt_tree(value, aad)` seals it
  (`dynamic/mod.rs`, "What is not here").
- `Plan::with_context_field` refuses a field that names an EQL type, with
  `TargetError::ContextField` (`dynamic/record.rs`).

- `@cipherstash/eql` is at `packages/eql/packages/eql`. Its entries are
  the root, `./schema` and `./sql`, and it has no dependencies. The CLI,
  `@cipherstash/stack` and `@cipherstash/stack-prisma` depend on it.

Read on 2026-11-23, in PR #1772 at `docs/adr-context-parts`:

- ADR-0016 has status accepted. It changes no code. Its decision 10 lists
  what every SDK takes from it, and leaves each SDK's form to its plan.
- A value with no parts keeps its stored bytes, and so does a value whose
  whole context is a field path.
- Not decided there: a policy whose value the caller supplies, a label
  for data that is not safe to show, and whether keysets are removed.

Read on 2026-11-23, in `cipherstash/vitaminc` at `222f1ad39`:

- `packages/aead-napi` (`vitaminc-aead-napi`) is a Rust library for a Node
  binding, on napi-rs 3. It is not an npm package and not a wasm binding. It
  supplies `JsRef`, `JsBuilder`, `JsCipherText` and `Wrappers`, and its
  README holds the mapping and the safety rules this plan repeats.
- Its test binding (`tests/addon/src/lib.rs`) exports the wrapper classes
  and seals a frame from `JsRef::to_frame` in an `AsyncTask`.
- vitaminc has no `wasm-bindgen` counterpart to it. Its other bindings are
  for Go: `bindings/go/vcffi` (the transport codec into a wasm guest),
  `vcvalue` and `vcencrypt`.

Found by steps 1 to 3, in #1774 at `872ff2ea2`, #1775 at `30f1d26fd` and
#1776 at `17a20ffa8`:

- Stack Encrypt's pending calls are `Send`. The language adapter runs them with napi's
  `spawn_future_with_callback`, which requires it, for a value and for a
  `Planned` call (`crate/src/cipher.rs`).
- The value bridge builds against the vitaminc 0.10.0 crates Stack Encrypt
  resolves.
- An `OpaqueBlob` is its storage blob sealed as a bytes value: it
  decrypts as a `Vec<u8>` holding the blob, and the blob encrypted as
  bytes decrypts as the `OpaqueBlob`. So a binding reaches the format by
  writing the blob itself. See [A file, and a whole object](#a-file-and-a-whole-object).
- Stack Encrypt's dynamic value model had no UUID at those commits. The
  model has one now (#1929). #1996 makes the language adapter use it. See
  [Values](#values).
- Stack Encrypt reads a plan from a frame (`Plan::from_frame`), and
  the Go guest calls it (`languages/golang/encrypt/guest/src/ops.rs`).
- Stack Encrypt refuses a row with a field that the plan does not name.
  It also refuses a row that lacks a field, unless the field stores a
  null as SQL `NULL` (`source_row` in `dynamic/record.rs`). So no call
  encrypts one field of a plan. Stack Encrypt converts each value to its field's kind
  (`check_field`, in the same file).
- The encrypted tree has no serde. `CipherText` in
  `packages/vitaminc-aead/src/seal/node.rs` derives none, and
  `SealedValue`, the leaf, does.
- A sealed scalar's bytes name its type, so it decrypts as what it was
  encrypted as with no type named. A JSON document's bytes do not say it
  is JSON: with no kind it decrypts as its JSON text, and
  `kinds.json` reads it as a document.

Not checked:

- The largest value one call can seal, which bounds the size of a file.
- That napi-rs 3 packages and publishes as `@cipherstash/auth`'s napi-rs 2
  build does.
- The size of each wasm build, with and without the EQL types.
- How `@cipherstash/eql` declares its platform packages so that an
  install for the SQL entries alone downloads no native build.
- How a prerelease of `@cipherstash/eql` carries the extension while the
  package is at an EQL v3 version.
- napi-rs bindings under Bun and Deno.
- Whether PostgREST can write the EQL v4 query domains.
