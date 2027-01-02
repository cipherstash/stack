# Attributes

All attributes are written inside `#[stash(...)]`. The two derives,
`EncryptTarget` and `DecryptSource`, read the same attributes. The derive
`QueryTarget` reads the attributes of [Query structs](#query-structs).

Encryption takes the plaintext by value. The call
`user.encrypt_into(&keyset)` moves `user` into the encryption, so the
caller has no copy left. The encryption then wipes the plaintext: it
overwrites the memory that held each encrypted field.

## On the struct

| Attribute | Effect |
|---|---|
| `plaintext = Type` | Every field is derived from one whole value of `Type`. You can repeat it: the derive writes one impl for each type you list. Leave it out for one impl that is generic over the plaintext. |
| `struct = Type` | The record encrypts the struct `Type` field by field. Each field is derived from the plaintext field of the same name, under the context `("<scope>", "<field>")`. See [Structs, field by field](#structs-field-by-field). Needs `scope`. Not with `plaintext`. |
| `scope = "..."` | With `struct` only. The record's name, which is the first scope of every field's context. The field's name is the next scope. Required. It must not be empty, and the derive never takes it from the type's name. |
| `context_type = Type` | The context type that the caller passes, for a record whose fields all take the caller's context. The default is `CallerContext`. Use `AeadContext` for a record made only of ciphertexts. See [Which context a record takes](#which-context-a-record-takes). Not with `context_field` or `struct`. |
| `crate = "path"` | The path to `stack_encrypt` in the generated code. The default is `::stack_encrypt`. Set it when you use the derives through a re-export. |

A `plaintext` type must be an owned type, not a reference. The generated
impl has no lifetime to give a reference.

Without `plaintext`, each derive writes one impl that is generic over the
plaintext. The impl accepts any plaintext that every field accepts. For
example, `EncryptedAge` below accepts any `P` that both `StackCipherText`
and `EqualityTerm` accept. With `plaintext`, the record accepts only the
types you list. A record that stores an integer should not accept a
`String`, for example.

`plaintext = User` treats a struct `User` as one value. It derives every
field from the whole `User`. To encrypt a struct field by field, use
`struct = User`.

## On a field

| Attribute | Effect |
|---|---|
| `context_field` | This field stores the record's context, and decryption reads it back. At most one per record. Not with any other field attribute. |
| `identity = "..."` | With `struct` only. The field is derived under `("<scope>", "<identity>")`, in place of the plaintext field's name. One plain segment. |
| `from = field` or `from = 0` | With `struct` only. Derive this field from `plaintext.field`, or `plaintext.0` for a tuple struct, when the names differ. Each plaintext field has one output, so two fields `from` the same plaintext field are refused. A ciphertext with search terms is one `Encrypted<Terms>` field. |
| `default` or `default = expr` | The field is not derived. It is filled with `Default::default()` or `expr`. It is not encrypted and not authenticated. |
| `decrypt` | Decryption opens this field. Use it only when the field types do not decide it. See [Which field decryption opens](#which-field-decryption-opens). |
| `passthrough` | Owned derives, with `struct` only. The plaintext field is moved into the record as it is, and moved back on decryption. It is **not encrypted and not authenticated**. See [Passthrough fields](#passthrough-fields). Not with `identity`, `default` or `decrypt`. |
| `json(ordered = { "$.path": Type, .. }, paths = { "$.path": Type, .. }, names = { "key": word, .. }, sealed_root = false)` | Owned derives, with `struct` only, on a field whose type stores a JSON document (`JsonDocument`, or EQL's `JsonTreeDocument`). The field is sealed under the JSON index options it names: `ordered` maps each path whose numbers and strings carry an ordering term to the type of the values at it, `paths` declares a path's type for equality alone and adds nothing to the options, and `sealed_root = false` turns off the sealed root, which is on by default. The field's reference queries under the same options, and has one typed method per path: `PROFILE.at().age().gt(30)`. See [A field that stores a JSON document](#a-field-that-stores-a-json-document). Without it, the field takes the default options, which order no path. |

A field cannot have a `context = ".."` of its own, on any derive. Every
field of a `plaintext` record shares the caller's context. Every field of a
`struct` record sits under the record's scope, and `identity` changes only
its second part. To write one value under two contexts, encrypt it twice,
once under each context.

**Upgrading from 0.2.0.** Version 0.2.0 accepted a field `context = ".."`
and `#[stash(nested)]`. Each change below derives the field under a
different context from the one 0.2.0 used:

- removing the field's `context = ".."` from a `plaintext` record;
- writing `identity = ".."` in its place on a `struct` record;
- removing `nested`.

Data that 0.2.0 wrote does not decrypt under the new context. Its search
terms do not match new query terms either. Re-encrypt that data.

## The context of each kind of record

| Record | Encryption needs | Decryption needs |
|---|---|---|
| With a `context_field` of type `T` | A `NonEmpty<T>`, which the record stores in that field | Nothing, or the `NonEmpty<T>` the caller expects. See [Check where a record with a `context_field` came from](#check-where-a-record-with-a-context_field-came-from) |
| `struct = ..` | No context from the caller. Each field has its own | The same |
| `plaintext = ..` | A `CallerContext`, built from a `NonEmpty<T>` or an integer | The same |

The type `T` of a `context_field` must implement these traits: Vitamin C's
context traits, `Clone`, `MaybeEmpty`, and `PartialEq`. The stored context is not
encrypted.

No context is ever taken from a Rust type's name.

## Owned records

An owned record is a struct that you derive `EncryptTarget` and
`DecryptSource` on. It takes the attributes above.

- `user.encrypt_into(&keyset)` takes the plaintext by value, encrypts each
  field, and wipes each field it encrypts.
- `Protected::<User>::decrypt_from(record, &cipher)` decrypts the record
  into a `Protected`. The `Protected` wipes the plaintext when it is
  dropped.

The plaintext type must implement `Zeroize`.

### The context a call takes

Each kind of record decides whether the caller must pass a context, may
pass one, or must not pass one. This table shows which:

| Record | Encrypt input | Decrypt input | Example call |
|---|---|---|---|
| `struct = User, scope = "users"` | `DeclaredScopes`, which takes no context from the caller | The same as for encryption | `user.encrypt_into(&keyset)` |
| `plaintext = T` | `RequiredContext<CallerContext>`, or `RequiredContext<AeadContext>` with `context_type = AeadContext` | The same as for encryption | `value.encrypt_into_with_context(&keyset, nonempty!("users/email"))` |
| With a `context_field` of type `C` | The `NonEmpty<C>` that the record stores, which the caller must pass | Nothing, or the `NonEmpty<C>` the caller expects | `T::decrypt_from_with_context(record, &cipher, nonempty!(..))`, which checks the stored context before it decrypts |

#### Check where a record with a `context_field` came from

A `context_field` record stores its own context beside its ciphertext. An
EQL value does this. Its `i` field names the table and column that the value
was written to, such as `users.email`. Decryption reads the context from that
field.

The ciphertext is tied to the context it stores. If someone changes only
the stored context, decryption fails. But the context does not say where
the record should be. If someone copies the whole record, ciphertext and
stored context together, from `users.email` into the `admins.email` column,
it still decrypts there.

So when you know where a record should have come from, say so:

```rust,ignore
// The record stores its column in `#[stash(context_field)] identifier:
// &'static str`. This value was read from the `admins.email` column.
let email = Protected::<String>::decrypt_from_with_context(
    stored,
    &cipher,
    nonempty!("admins.email"),
)
.await?;
```

This refuses a record that stores any other context, with
`Error::ContextMismatch`, before any key is requested.

`decrypt_from(stored, &cipher)`, with no context, does not make this check.
It decrypts under whatever context the record stores. Use it only when you
do not know the expected context, or have checked it another way.

### Fields of a `struct` record

Each field of a `struct` record has its own context, `("users", "<field>")`.
The record's name, `users`, is the first scope. The field's name is the
next.

A caller cannot add to it: `encrypt_into_with_context` does not compile for
a `struct` record. A part that the caller supplies, such as a tenant scope
or a row binding, must be declared on the record. The attributes that
declare one are not built yet.

When the record is a field of another record, the outer field's context
extends each of its fields' contexts. So the field's target must accept a
context from the record. These targets accept one:

- `SealedValue`, whose input is `OptionalContext`.
- A term, or an `Encrypted<Terms>`, whose input is
  `RequiredContext<CallerContext>`.
- `StackCipherText`, whose input is `RequiredContext<AeadContext>`.
- A `plaintext` record.
- A record with a `context_field`, when the stored type implements
  `ContextFromField`. An EQL type is one. It stores the field's own
  context, `("users", "<field>")`, and not the record's scopes or
  bindings. The reader supplies those again.
- Another `struct` record. The outer field's context then extends the
  inner record's own contexts.

Two kinds of target are a compile error at the field. One kind builds its
whole context itself (`NoCallerContext`). The other requires a context of
another type, such as `RequiredContext<u64>`.

The record must name every field of its plaintext, as a sealed field or a
passthrough field. The owned conversion moves the fields out of the
plaintext struct, and a field it did not name would be dropped without
being wiped. So a field that is left out is a compile error at the
`struct = ..` path ("pattern does not mention field").

### Passthrough fields

Most database rows encrypt only some of their columns. A row's `id` and
`created_at` usually stay as they are, so that the database can index,
join, and sort on them. Mark those fields `#[stash(passthrough)]`:

```rust,ignore
#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = User, scope = "users")]
struct EncryptedUser {
    #[stash(passthrough)]
    id: u64,
    name: SealedValue,
    email: SearchableEmail,
    #[stash(passthrough)]
    created_at: i64,
}
```

Encryption moves each passthrough field from the plaintext into the record
as it is, and decryption moves it back. It is never copied.

A passthrough field is stored in the clear, like any unencrypted column. It
is not authenticated either. Someone who can write to the database can
change it, and the encrypted fields beside it still decrypt. So:

- Do not decide who may read a row from a passthrough field alone.
- If a value must be readable and also detect changes, it belongs in the
  record's context. A `struct` record cannot take a caller's context yet.

The field's type must implement `Clone`. Encrypting the record by value
never clones it. The borrowed form of the record's declaration does, and a
record that is a field of another record can run that form.

### Wiping

- The conversion wipes each sealed field before the pending request is
  returned.
- If a field's declaration panics, the sealed fields that are still waiting
  for their own declarations are wiped.
- If the record's declaration panics while it is being built, the whole
  plaintext is wiped.
- On decryption, if a later field is refused, the fields already opened are
  wiped before the error is returned.

#### Decrypt into a `Protected`

The plaintext type itself cannot wipe on drop. The derive moves the fields
out of the plaintext struct. Rust does not allow that for a type that
implements `Drop`, so the type cannot derive `ZeroizeOnDrop`.

So decrypt straight into a `Protected`. It wipes the plaintext when it is
dropped:

```rust,ignore
let user = Protected::<User>::decrypt_from(record, &cipher).await?;
let rows = Vec::<Protected<User>>::decrypt_from(records, &cipher).await?;
```

The derive implements `DecryptSource<Protected<User>>` for every plaintext
type the record names. Keep the value in its `Protected`, and take the
plaintext out only at the one place that needs it. `User::decrypt_from` still works, but it returns a bare
`User` that the caller must wipe.

#### Traits on the plaintext type

| Instead of | Derive | Why |
|---|---|---|
| `Debug` | `OpaqueDebug`, from `vitaminc::protected` | It prints the field names, with each value hidden |
| `PartialEq` | `TimingSafeEq`, from `vitaminc::protected` | It compares in constant time |
| `Clone` | Nothing | Each clone is another copy to wipe |

### Fields of a `plaintext` record

Every field of a `plaintext` record is given the one context the record
requires. So a term field in a record with `context_type = AeadContext` is a
compile error at the term, because a term needs a `CallerContext`. A call
that leaves out a required context is a compile error at the call
(`AllowsNoContext`), even if the context type implements `Default`.

### A record as a field of another record

Each derive also implements the trait that lets a record be a field of
another record:

- `EncryptTarget` also implements `Decryptable`, which says whether the
  record holds a ciphertext that decryption can open.
- `DecryptSource` also implements `DecryptField`, which opens the record
  through its own `DecryptSource`, under the context the outer record
  gives the field.

A hand-written target that will be a record field must implement
`Decryptable` and `DecryptField`, as well as `DecryptSource`.

### Example

```rust
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::target::{DecryptSource, EncryptTarget};
use stack_encrypt::{Controlled, DecryptFrom, EncryptInto, Protected, SealedValue, StackCipher};

// The plaintext derives `Zeroize`. It derives no `Debug`, `Clone` or
// `PartialEq`.
#[derive(zeroize::Zeroize)]
struct User { id: u64, name: String, email: String }

/// An email address you can search for: its ciphertext and an equality
/// term, under the one context that the record field supplies.
#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String)]
struct SearchableEmail { ciphertext: SealedValue, equality: EqualityTerm }

#[derive(EncryptTarget, DecryptSource)]
#[stash(struct = User, scope = "users")]
struct SearchableUser {
    // Not encrypted and not authenticated.
    #[stash(passthrough)]
    id: u64,
    name: SealedValue,        // sealed under ("users", "name")
    email: SearchableEmail,  // derived under ("users", "email")
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let keyset = cipher.default_keyset();
let users = vec![
    User { id: 42, name: "Alice".into(), email: "alice@example.com".into() },
    User { id: 43, name: "Bob".into(), email: "bob@example.com".into() },
];
// One batched key request seals the four sealed fields of both rows.
let rows: Vec<SearchableUser> = users.encrypt_into(&keyset).await?;

// A query term is the same derivation, under the same context.
let wanted: EqualityTerm = String::from("alice@example.com")
    .encrypt_into_with_context(&keyset, stack_encrypt::nonempty!("users").with("email"))
    .await?;
let matched: Vec<SearchableUser> = rows.into_iter().filter(|r| r.email.equality == wanted).collect();

// Each decrypted user is wiped when its `Protected` is dropped.
let opened = Vec::<Protected<User>>::decrypt_from(matched, &cipher).await?;
assert_eq!(opened.len(), 1);
# assert_eq!(opened[0].risky_ref().id, 42);
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

## A field that stores a JSON document

`json(..)` on a field of a `struct` record names the JSON index's options
the field is sealed and queried under. Its `ordered` entry maps each path
whose values carry an ordering term to the type of those values. Its
`paths` entry maps a path compared with equality alone to its type: the
field stores no ordering term for it, so the entry changes no stored or
derived byte.

```rust
use serde_json::json;
use stack_encrypt::index::json::{JsonDocument, JsonPlaintext};
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{EncryptInto, StackCipher};
use zeroize::Zeroize;

#[derive(Zeroize)]
struct Customer {
    profile: JsonPlaintext,
}

#[derive(EncryptTarget)]
#[stash(struct = Customer, scope = "customers")]
struct EncryptedCustomer {
    #[stash(json(
        ordered = {
            "$.age": u32,
            "$.firstName": String,
            "$.visits[*].at": u64,
            "$.visits[*].place": String,
            "$[\"ship to\"].zip": String,
        },
        paths = { "$.vip": bool },
        names = { "ship to": shipping },
    ))]
    profile: JsonDocument,
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let keyset = cipher.default_keyset();
let stored: EncryptedCustomer = Customer {
    profile: json!({
        "age": 35,
        "firstName": "Ada",
        "visits": [{"place": "home", "at": 15}],
        "ship to": {"zip": "3000"},
        "vip": true
    })
    .into(),
}
.encrypt_into(&keyset)
.await?;

// One method per path under `at()`, taking the path's type.
let older = EncryptedCustomer::PROFILE.at().age().gt(30).encrypt(&keyset).await?;
let ada = EncryptedCustomer::PROFILE.at().first_name().eq("Ada").encrypt(&keyset).await?;
let zip = EncryptedCustomer::PROFILE.at().shipping_zip().eq("3000").encrypt(&keyset).await?;
assert!(ada.matches(stored.profile.selector_set()));
assert!(zip.matches(stored.profile.selector_set()));

// A path under `paths` has equality, and no ordering.
let vip = EncryptedCustomer::PROFILE.at().vip().eq(true).encrypt(&keyset).await?;
assert!(vip.matches(stored.profile.selector_set()));

// One method per array under `elements()`, and one per member: every
// condition holds of one element together.
let home = EncryptedCustomer::PROFILE
    .elements()
    .visits()
    .place().eq("home")
    .and().at().gt(10)
    .encrypt(&keyset)
    .await?;
assert_eq!(home.len(), 2);

// A path built at run time is text, checked when the query is encrypted.
let same = EncryptedCustomer::PROFILE.at_text_path("$.age").gt(30).encrypt(&keyset).await?;
assert_eq!(older.selector(), same.selector());
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

The derive parses each path with the engine's grammar when it compiles the
record. A path that does not parse, has no `$`, names an array position
(`[2]`), is given twice, or is given under both `ordered` and `paths` is a
compile error at the path. An `ordered` type is `i8` to `i64`, `u8` to
`u64`, `f64` or `String`; a `paths` type is any of those or `bool`. Any
other is a compile error at the type.

Each path, under either key, gets a method under `at()`. A path under
`paths` has `eq`, `is_null` and `selector`; an ordering of it (`lt`,
`gt`, `between` and the rest) is a compile error that says to declare it
under `ordered`. Each array whose elements have an ordered member gets a
method under `elements()`, with a method for each ordered member: an
element-scoped condition compares ordering terms, even for equality, so
a `paths` member has none. A method's name comes from the path's keys,
under either key:

- A key gives a word: its ASCII letters in lower case, with `_` before an
  upper-case letter that follows a lower-case letter or a digit, and `-`
  read as `_`. `firstName` gives `first_name`, and `user-id` gives
  `user_id`.
- A method's name is the words of its keys joined by `_`, with the
  wildcards left out. `$.visits[*].at` is `at().visits_at()`; its array
  `$.visits[*]` is `elements().visits()`, and the member is `at()`. A path
  or an array with no keys is `root`.
- A name that is a Rust keyword is a raw identifier: `$.type` is
  `at().r#type()`.

A key with any other character, such as a space, gives no word, and is a
compile error until `names = { "key": word }` gives it one. Two paths, two
arrays, or two members of one array that give the same name are a compile
error too; `names` resolves that as well.

A value of another type than the path declares does not compile, and
neither does a member of another array: after a condition, `and()` gives
the members of the same array. An element predicate has `encrypt` only
after its first condition.

`at_text_path(path)` and `elements_text_path(path)` take a path as text,
for a filter a program builds at run time. They check the path when the
query is encrypted, before any key is requested, and derive the same
operand as the typed method for the same path and value. A field that
declares no paths has only these.

## Which context a record takes

A `CallerContext` contains two encodings of the context. A ciphertext is
sealed under the AEAD encoding. A search term is derived under the PRF
encoding. So a `CallerContext` can only be built from a type that has both,
`IntoAad` and `IntoPrfContext`.

A record made only of ciphertexts needs the AEAD encoding alone. Declare it
with `#[stash(context_type = AeadContext)]`. The record then accepts any
context that `StackCipherText` accepts, including a type that implements
only `IntoAad`:

```rust,no_run
use stack_encrypt::{EncryptInto, NonEmpty, StackCipherText};
use stack_encrypt::context::AeadContext;
use stack_encrypt::target::{DecryptSource, EncryptTarget};

#[derive(EncryptTarget, DecryptSource)]
#[stash(plaintext = String, context_type = AeadContext)]
struct SealedName {
    c: StackCipherText,
}

# async fn example<K: stack_encrypt::kms::DataKeySource + stack_encrypt::kms::IndexKeySource + Sync + 'static>(keyset: stack_encrypt::KeysetCipher<'_, K>, name: String, tenant: &str) -> Result<(), Box<dyn std::error::Error>> {
let record: SealedName = name.encrypt_into_with_context(&keyset, NonEmpty::new(tenant)?).await?;
# Ok(())
# }
```

The derive cannot choose this for you, because it sees only the names of
the field types. The type you name must convert into the context of every
field. An `AeadContext` does not convert into a `CallerContext`, so a search
term beside it is a compile error at the record. That is intended.

A record with a `context_field`, or a `struct` record, decides its own
context. It refuses `context_type`.

A hand-written target implements the same methods that the derives write:
`EncryptTarget::encryption` and `DecryptSource::decryption`. Neither method
is given the plaintext together with a cipher.

Every attribute except `plaintext` may be given once. Repeating one is a
compile error. You can repeat `plaintext`. You can list each type only
once.

## Structs, field by field

A `struct = ..` record needs no attribute on its fields. With
`#[stash(struct = User, scope = "users")]`:

- the field `age` is derived from `user.age`, under the context
  `("users", "age")`;
- the field `email` is derived from `user.email`, under
  `("users", "email")`.

Each context has two parts: the record's `scope`, then the name of the
plaintext field. ZeroKMS logs it as the descriptor `users/age`. The same
context at a call site is `nonempty!("users").with("age")`.

Both parts must be plain descriptor segments, so that the ZeroKMS log names
the column. A plain segment has none of these:

- a `/`, `(` or `)`;
- a control or invisible character;
- a start of `b64:`, a digit, or `-`.

So the derive refuses a scope such as `"public/users"`. Write `"users"`.

A tuple field's name is its index, and an index starts with a digit. So a tuple
field must name its segment with `identity = ".."`.

Both parts name the stored data, not the encrypted struct. With
`#[stash(from = email_address)] email: ..`, the field is derived under
`("users", "email_address")`. Nothing is made plural or guessed.

`#[stash(identity = "nickname")] name: ..` replaces the second part only.
The field is derived under `("users", "nickname")`.

Each plaintext field has exactly one output, with its own segment. A
ciphertext with search terms beside it is one field of type
`Encrypted<Terms>`, such as `email: Encrypted<(EqualityTerm, MatchTerms)>`.
It is not a ciphertext field and term fields `from` the same plaintext
field.

A field whose type is another `struct` record is an ordinary field. It is
given its own context, and that context extends the contexts of the inner
record's fields.

A `struct = ..` record takes no context from the caller. A `plaintext = ..`
record and a record with a `context_field` do take one. See [The context a
call takes](#the-context-a-call-takes). A record that lists a scope, such
as `scope(tenant: u64)`, extends each field's context with it. Under the
tenant `7u64`, the `age` field is derived under `(("users", "age"), 7u64)`.

### Why the scope is required

The context is part of the stored data's identity. It is the associated
data of every ciphertext in the column, and the domain of every search
term. So the derive never takes the scope from the Rust type's name:

- Two types with the same name in different modules would share every
  context. Equal plaintexts would give equal search terms in both tables.
  A ciphertext could be moved from one table to the other.
- Renaming the type would change the context of everything stored.

### Renaming a plaintext field

The second part of each context is the plaintext field's name. So renaming
a plaintext field changes that field's context, and stored data no longer
decrypts. Nothing warns you when it compiles. ZeroKMS refuses the key
request under the changed descriptor, with `Error::Kms`. A key source that
ignores descriptors, such as the fake one in tests, fails at the AEAD with
`Error::Aead` instead.

Before you rename a field, pin its old name with
`#[stash(identity = "old_name")]`. The field keeps the context
`("<scope>", "old_name")`.

`from` and `identity` work only with `struct`. A `struct` record has no
field derived from the whole plaintext. A `plaintext` record has no field
derived from a part of it. So you cannot give both `struct` and
`plaintext`.

## Which field decryption opens

Usually the field types decide it. Each field type says whether it is a
ciphertext or a one-way search term (`Decryptable`). The derive requires
exactly one ciphertext:

- among all the fields of a `plaintext` record;
- among the fields derived from each plaintext field, in a `struct` record.

Too few or too many is a compile error at the record's definition. For a
generic record, the error is at its first use.

A derived record is itself `Decryptable` if any of its fields is, so a
record can be a field of another record. A type of your own implements
`Decryptable` and `DecryptField` by hand.

Mark a field `decrypt` when the types do not decide it:

- the record has two ciphertexts, of which decryption opens one;
- a field's type is not `Decryptable`.

Once any field is marked, only the marked fields count. One marked field is
opened as the whole plaintext. Several marked fields, each with
`from = ..`, rebuild the plaintext field by field. The record's own
`Decryptable` impl is then `true`, so a marked record can still be a field
of another record.

Decryption consumes the record, and moves each opened field out of it. So
the record type must not implement `Drop`. That rules out `ZeroizeOnDrop`.
Wrap the fields that need wiping instead.

A search term opens nothing, so decryption ignores the context given to a
term field. The ciphertext field is what is checked, under the context it
was sealed under.

## Stored structs

A struct with `#[stash(error = Type)]` is a stored struct. It stores the
encrypted components of the typed output of one declaration: one sealed
value, with its path, its terms, and its labels. Such a struct gets the typed half of the
derives. The attributes above are for the other kinds of record, and a
stored struct refuses them, with one exception below.

An encrypted component is one of the things an output has: the sealed
value, the path, one term, or one label. It is not a component of an
encryption context. The type of each field says which encrypted component
it stores, as a field type tells serde how to read it. A field needs no
attribute for its component.

A stored struct with the typed half only derives `EncryptTarget` alone.
`#[derive(EncryptTarget)]` writes both ways of it:

- the way in: the visitor `NameVisitor<T>`, with the visibility of the
  struct, and a `Transcode` impl. Build the struct with
  `output.transcode::<Name>()`. That route is checked: an output of
  another plaintext, or with its terms in another order, does not compile.
- the way back: an `IntoOutput` impl. Call `name.into_output()` to give
  the output to `decrypt_typed`.

`output.read(NameVisitor::<T>::new())` builds the struct too. `read` is
the route for an output whose type is known only when the code runs, such
as the output of a dynamic declaration.

The visitor takes an output of any type. The visitor makes no check of
the plaintext of the output. The visitor stores each term in the field of
its kind, in any order. Two later checks find a sealed value of another
plaintext:

- `into_output` checks the width of the sealed value for a plaintext of a
  fixed width. That check comes before any key request. The check refuses
  the sealed value of an `i64` in a struct of an `i32`.
- Decryption checks the opened value, after the key request. Decryption
  refuses the sealed value of a `u64` in a struct of a `String`.

Neither check refuses a plaintext with the same sealed form. A `String`
and an `Option<String>` that is not a null have one sealed form. So the
output of a `String`, read with the visitor for `Option<String>`, opens as
`Some`. The output of `Some` text, read with the visitor for `String`,
opens as the text. Decryption refuses a null read as a `String`.

A stored struct with `path` on the struct is encrypted and decrypted in one
call: `keyset.encrypt_stored(plaintext)` and `cipher.decrypt_stored(row)`.
See [The declaration of a stored struct](#the-declaration-of-a-stored-struct).

`#[derive(DecryptSource)]` writes nothing of the typed half. On a stored
struct with the typed half only, it does not compile. The error says to
remove `DecryptSource` and derive `EncryptTarget` alone. The crate
documentation has an example.

On the struct:

| Attribute | Effect |
|---|---|
| `plaintext = Type` | Required. The struct is built from an output of `Type`, such as `String` or `Option<String>`. Repeat it for each plaintext. |
| `error = Type` | Required. The error of the visitor and of the way back. Name `TranscodeError` from `stack_encrypt::output::stored`, or a type of your own that implements `VisitorError` from the same module. `Type` converts the error of each field type. |
| `path = "segment"` | The one segment of the path of the declaration. With it, the struct gets one `Declared` impl for each plaintext. See [The declaration of a stored struct](#the-declaration-of-a-stored-struct). |
| `partition(..)` | The partition of the declaration. Needs `path`. |
| `bind(..)` | The bind of the declaration. Needs `path`. |
| `crate = "path"` | The path to `stack_encrypt` in the generated code. The default is `::stack_encrypt`. |

On a field:

| Attribute | Effect |
|---|---|
| no attribute | The field stores the component that its type names. |
| `default` or `default = expr` | No component. The field is built with `Default::default()` or `expr`, and the way back drops it. |

The type of a field implements `EncryptedFrom<T>` from
`stack_encrypt::output::stored`, for each plaintext `T`. Its associated
type `Component` names the component:

| Encrypted component | The field stores | The engine type |
|---|---|---|
| `SealedValue` | The sealed value. One field only. | `SealedValue` |
| `Path` | The labelled path, such as `users` and `email`. At most one field. | `stack_encrypt::output::Path` |
| a term | One term. The fields of the terms are in the order of the terms of the output. | `EqualityTerm`, `OreTerm<T>`, `OpeTerm<T>`, `OreBlockTerm<T>`, `MatchTerms<C>` |
| a label | One label of its own kind, such as `TenantId<u64>`. Two fields of one kind take two labels of that kind, in the order of the fields. | `TenantId<V>`, `UniqueId<V>` |
| a type that implements `StoredLabels` | Every label, of any kind. At most one field. Not with a field of one label. | none |

The engine types store themselves. A struct of them needs no type of its
own. A field that stores a component in another form has a type that
implements `EncryptedFrom`, and names the engine type as its component.
This one stores the sealed value as hex text:

```rust
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::{EncryptedFrom, TranscodeError};
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

/// The sealed value as hex text, as a text column stores it.
struct HexSealed(String);

/// Text that is not the hex of a sealed value.
#[derive(Debug)]
struct NotSealed;

impl std::fmt::Display for NotSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the text is not the hex of a sealed value")
    }
}

impl std::error::Error for NotSealed {}

/// A struct that names `TranscodeError` converts the error of the field.
impl From<NotSealed> for TranscodeError {
    fn from(error: NotSealed) -> Self {
        TranscodeError::field(error)
    }
}

/// The sealed value of every plaintext.
impl<T> EncryptedFrom<T> for HexSealed {
    type Component = SealedValue;
    type Error = NotSealed;

    fn from_component(sealed: SealedValue) -> Result<Self, NotSealed> {
        let hex = sealed.to_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(HexSealed(hex))
    }

    fn try_into_component(self) -> Result<SealedValue, NotSealed> {
        let bytes = (0..self.0.len())
            .step_by(2)
            .map(|at| self.0.get(at..at + 2).and_then(|hex| u8::from_str_radix(hex, 16).ok()))
            .collect::<Option<Vec<u8>>>()
            .ok_or(NotSealed)?;
        SealedValue::from_bytes(&bytes).map_err(|_| NotSealed)
    }
}

/// An email as a row stores it, with its sealed value in hex.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct EmailRow {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: HexSealed,
    hm: EqualityTerm,
}

impl EmailRow {
    /// The version of each stored email.
    const VERSION: u8 = 1;
}

let text = HexSealed("not hex".to_owned());
assert!(
    <HexSealed as EncryptedFrom<String>>::try_into_component(text).is_err(),
    "text that is not hex should be refused"
);
```

The struct of such a field converts `NotSealed` into its error. Here
`TranscodeError::field` does it, and keeps `NotSealed` as the source.

`TranscodeError` is the error of both ways of a stored struct: of
`transcode`, of `read` with the visitor, and of `into_output`.
`TranscodeError` converts into `stack_encrypt::Error`, so `?` works in a
function that returns it.

The messages of `TranscodeError` quote no value. A message names a field,
or the key of a term or a label. The `Field` variant keeps the error of a
field type as its source. `Debug` and the source chain show that error.
So the error of a field type must quote no value.
A type of your own implements `VisitorError` instead, as the
documentation of that trait shows.

The type of each field says which kind of term it stores. So an output
whose terms are in another order does not compile at `transcode`.
Neither does an output of another plaintext. An order index has no term
for a null. So a field of an order term does not compile for a plaintext
that can be null.

The compiler checks the fields too. These do not compile:

- a field whose type does not implement `EncryptedFrom` for a plaintext of
  the struct;
- a struct with no field of the sealed value;
- a second field of the sealed value, or of the path;
- a field of one label beside a field of every label.

The labels of the output follow the fields:

- With a field of every label, the struct is built from an output with
  any labels. The way back reads each label of the output's type from it.
- With fields of one label, the output's labels are those of the fields,
  in their order.
- With neither, the output has no labels.

The visitor refuses an output that the types do not rule out:

- an output with a path, for a struct with no field of the path;
- an output with no path, for a struct with a field of the path;
- a term that no field takes: no field stores its kind, or each field of
  its kind already has a term;
- a label that no field takes: no field stores its kind, or each field of
  its kind already has a label.

The visitor gives a second term of one kind to the next field of that
kind. Labels go to their fields the same way.

So a struct with two fields of one kind of label, such as two
`TenantId<u64>` fields, compiles. An output with two tenants fills both
fields, in the order of the fields. The visitor refuses an output with
one tenant as a missing label, because the second field gets no label.

A declaration gives at most one label of each kind. A partition is a
`TenantId`. A bind is a `UniqueId`.

The way back reads only what the struct stores, and requests no key. The
way back refuses a sealed value of the wrong width for a plaintext of a
fixed width. The sealed value of an `i64` in a struct of an `i32` is one.

A stored struct with a field marked `#[stash(context_field)]` gets both
halves: the typed half, and the older half that the sections above
describe. An EQL type is such a struct. The older target and a
declaration both build it. Each one opens what the other stored when the
declaration states only the labelled path of the column. With a partition
or a bind, the older target does not open what the declaration stored.

Such a struct derives both names. `EncryptTarget` writes the encrypt code
of the older half, and both ways of the typed half. `DecryptSource`
writes the decrypt code of the older half. Each half ignores the
attributes of the other:

- The older half reads the struct without `error`, `path`, `partition`,
  and `bind`. Its code is the code of the struct without them.
- The typed half ignores `context_field` and `default`. So every field
  stores an encrypted component. The field of the context stores the path,
  through its type. The version field of an EQL type has
  `#[stash(default)]` for the older half, because its type,
  `SchemaVersion`, gives the version. Its type has the encrypted component
  `Nothing`, so the typed half builds it from no component. `Nothing`
  leaves with the older half. A new stored struct marks its version field
  `#[stash(default = Self::VERSION)]`.

With no `context_field`, a stored struct gets the typed half only.

A field takes none of the attributes `ciphertext`, `path`, `labels`, or
`label`. The type of the field says its encrypted component. The derive refuses each
one, and says to remove it.

A stored struct has named fields and no generic parameters. The visitor has
no `Debug`.

The derive copies each field type and each default expression into the
visitor. Each `Self` in them names the struct, as it does in the struct
itself. So `#[stash(default = Self::VERSION)]` reads a constant of the
struct, and `PhantomData<Self>` is a marker of the struct. The tokens of a
macro call are copied as they are. An item declared inside a default
expression keeps its own `Self`, as `impl L { fn make() -> Self { L } }`
does.

### The declaration of a stored struct

A stored struct with `path` on the struct gets its declaration: one
`Declared<T>` impl for each plaintext, from `stack_encrypt::output::stored`.
`<Note as Declared<String>>::declaration()` returns the declaration that
encrypts a `String` into a `Note`, and decrypts it again. It is a static
declaration: its type is the type of the same declaration written by hand.

`path` takes one segment, because a path has one segment for each node.
A stored struct with a `path` is a value of its own, with no parent in its
context. So a note encrypted alone has another context than a note that
is a field of a user. A value under a parent is a field of a record, and
the record states the segment of the parent.

Two calls use it:

- `keyset.encrypt_stored(plaintext)` encrypts a `T` into the struct that
  the `let` names;
- `cipher.decrypt_stored(row)` decrypts the struct into the `T` that the
  `let` names.

Each call takes the value of each partition and bind that the caller
gives, with `with_partition` and `with_bind`. A decrypt call takes
`expect` for each label that the caller gave. A call that lacks one does
not compile, and the message names what is missing.

```rust
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, equality, Declaration as _};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::{Declared, TranscodeError};
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{segment, SealedValue, StackCipher};

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "notes", partition(label, TenantId<u64>), bind(label, UniqueId<u64>))]
struct Note {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    hm: EqualityTerm,
    tenant: TenantId<u64>,
    id: UniqueId<u64>,
}

impl Note {
    /// The version of each stored note.
    const VERSION: u8 = 1;
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let note: Note = cipher
    .default_keyset()
    .encrypt_stored(String::from("call Ada"))
    .with_partition(TenantId(42u64))
    .with_bind(UniqueId(7u64))
    .await?;
assert_eq!(note.id, UniqueId(7), "the note should store its ID");

let text: String = cipher
    .decrypt_stored(note)
    .expect(TenantId(42u64))
    .expect(UniqueId(7u64))
    .await?;
assert_eq!(text, "call Ada", "the note should open to its text");

// The derive writes this declaration for `Note`. Its type is the type of
// the declaration of `Note`. Code that composes it with others names it.
let by_hand: <Note as Declared<String>>::Declaration = ciphertext()
    .of::<String>()
    .index(equality())
    .path(label(segment!("notes")))
    .partition(label(given::<TenantId<u64>>()))
    .bind(label(given::<UniqueId<u64>>()));
let derived = <Note as Declared<String>>::declaration();
# let _ = (by_hand, derived);
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

The declaration has these parts, in this order:

1. `ciphertext().of::<T>()`, for the plaintext `T`. A plaintext that can
   be null, such as `Option<String>`, states that it can be null.
2. One index for each field whose encrypted component is a term, in the
   order of the fields. The index comes from the term: a field of the type
   `EqualityTerm` adds `equality()`, and a field of the type
   `OreBlockTerm<String>` adds `ore_block::<String>()`. A field of the
   type `MatchTerms<C>` adds `matching().under::<C>()`: its match index
   has the options of the `MatchConfig` `C`. A field type of your own
   whose component is an `EqualityTerm` adds `equality()` too.
3. The segment of `path`. The segment is a label when a field stores the
   `Path`. With no such field, the path is in the key context only.
4. The partition of `partition(..)`, then the bind of `bind(..)`.

A field of a label, a field of every label, and a field with a default add
nothing to the declaration. The derive reads no type by its name: what
each field adds comes from its encrypted component, when the program
compiles.

`partition(..)` and `bind(..)` take the same forms. The kind is a Rust
type, such as `TenantId<u64>`:

| Written | The value | In the declaration |
|---|---|---|
| `partition(TenantId<u64>)` | The caller gives it at each call, with `with_partition`. | `given::<TenantId<u64>>()` |
| `partition(TenantId<u64> = 7)` | Fixed in the struct. A fixed value is an integer literal, such as `7` or `-1`. For any other value, leave the value out. | `TenantId::<u64> { 0: 7 }` |
| `partition(label, ..)` | Either of the two above. The value is stored as a label too. | `label(..)` |

A stored record takes one more form, `= field(name)`. See "A bind read
from a field" under "Stored records". A stored struct refuses it, because
its plaintext is one value, with no fields.

A kind can be a type alias, such as `partition(Tenant = 7)` with `type
Tenant = TenantId<u64>;`.

A declaration has one partition and one bind. A partition or a bind that
is not a label is in the key context only. Decryption takes its value
again: `with_partition` or `with_bind` for a value that the caller gives.
Decryption takes `expect` for a label that the caller gives. A label that
differs from the value in `expect` is refused before any key request.

A `Vec` of stored structs is a batch. `keyset.encrypt_stored(texts)` with
`let rows: Vec<Memo>` encrypts each text into one row. Encryption of a
batch makes one request to generate the keys. `cipher.decrypt_stored(rows)`
with `let texts: Vec<String>` opens the rows again. Decryption of a batch
makes one request to retrieve the keys for each keyset that the rows were
sealed under.

A value that the caller gives is given to each stored struct of the
batch: a partition and a bind alike. So a batch of the `Note` above with `.with_bind(UniqueId(7u64))`
binds every note to the ID 7. Give a bind to a batch only when the whole
batch has one ID. A stored record reads the ID of each record from a field
of its plaintext: see "A bind read from a field". The `Memo` below takes a
tenant from the caller, and no bind.

```rust
use stack_encrypt::context::TenantId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{SealedValue, StackCipher};

#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
#[stash(path = "memos")]
#[stash(partition(label, TenantId<u64>))]
struct Memo {
    #[stash(default = Self::VERSION)]
    version: u8,
    body: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

impl Memo {
    /// The version of each stored memo.
    const VERSION: u8 = 1;
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let memos: Vec<Memo> = cipher
    .default_keyset()
    .encrypt_stored(vec![String::from("call Ada"), String::from("call Grace")])
    .with_partition(TenantId(42u64))
    .await?;
assert!(
    memos.iter().all(|memo| memo.tenant == TenantId(42) && memo.version == Memo::VERSION),
    "each memo should store the tenant and have the version"
);

let texts: Vec<String> = cipher
    .decrypt_stored(memos)
    .expect(TenantId(42u64))
    .await?;
assert_eq!(texts, ["call Ada", "call Grace"], "the memos should open to their texts in order");
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

The type in `error = ..` implements `std::error::Error`, `Send`, and
`Sync`. The calls return `stack_encrypt::Error`. A refusal of the struct is
`Error::Other`, with the error of the struct in its box. `Error::Other` is
transparent, so its `source()` is not the error of the struct. To read the
error of a note, match `Err(Error::Other(boxed))` and call
`boxed.downcast_ref::<TranscodeError>()`.

The derive checks, when the program compiles, that the struct stores the
typed output of its declaration. Each labelled partition or bind needs a
field for its label. That is a field of a label of its kind, such as
`tenant: TenantId<u64>`, or a field of every label. A field of a label
with no labelled partition or bind of its kind does not compile either.

The fields of the labels are in the order of the labels: the label of the
partition, then the label of the bind. The derive refuses two such fields
in the other order when their types are the two kinds as written. With a
kind under another name, such as a type alias, the two fields fail the
check of the declaration instead. That error names the labels of the
output and of the fields.

A declaration gives at most one label of each kind. So with `path`, a
second field of one kind of label, such as a second `TenantId<u64>`
field, fails the same check. Without `path`, the visitor fills both
fields from an output with two labels of that kind.

Each term field adds its index to the declaration. A declaration refuses
two indexes that answer one operator, such as two equality indexes. So
with `path`, two fields of one kind of term do not compile.

That error comes from the declaration, not from the visitor. Without
`path`, the visitor gives the second term of that kind to the second
field.

The derive refuses these, with a message that says what to write:

- a segment that is empty, that has a control character, or that begins
  or ends with whitespace (the rule of `segment!`);
- a list, such as `path = ["users", "note"]`: a path has one segment for
  each node. The message says that a value under a parent is a field of a
  record;
- a `path` that is not a string;
- a second `path`, `partition(..)`, or `bind(..)`;
- `partition(..)` or `bind(..)` with no `path`;
- a fixed value that is not an integer literal, such as text or a
  constant;
- a value read from a field of the plaintext, `= field(name)`: only a
  stored record reads one;
- `field = ".."` or `name: Type` in `partition(..)` or `bind(..)`: the
  grammar of the older derive;
- a kind that is not a type path, and `label` with no kind;
- the label of the bind in a field above the label of the partition.

A stored struct with no `path` gets no `Declared` impl. An EQL type alone
is such a struct: it has no table and no column.

## Stored records

A struct with `#[stash(record = User, path = "users")]` is a stored
record. A stored record stores the encrypted form of one plaintext
struct, such as a `User`, field by field. Each encrypted field of the
stored record stores the encrypted form of the plaintext field of the
same name. A passthrough field stores its plaintext field in the clear.

The type of an encrypted field is a stored struct, such as `Email`. The
stored struct names the type of the plaintext field with
`plaintext = ..`. A field marked `#[stash(passthrough)]` stores the
plaintext field as a passthrough value, with the same type and no
encryption.

The type of a passthrough field is a scalar, such as `u64`, or an
`Option` of one. The value keeps its type both ways. No frame is
written or parsed.

`#[derive(EncryptTarget)]` writes both ways of a stored record, and its
declaration. The two stored calls use them:

- `keyset.encrypt_stored(user)` encrypts a `User` into the stored record
  that the `let` names;
- `cipher.decrypt_stored(stored)` decrypts the stored record into the
  `User` that the `let` names.

The example of `KeysetCipher::encrypt_stored` in `stack_encrypt` is a
whole program. The program encrypts a `User` into the stored record
`EncryptedUser`, and decrypts it into the `User` again.

The plaintext of a stored record derives `Encrypt` and `Decrypt`. Each
field type is a stored struct. Such a type compiles on its own:

```rust
use stack_encrypt::context::TenantId;
use stack_encrypt::index::{EqualityTerm, OreBlockTerm};
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

/// An email as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

impl Email {
    /// The version of each stored email.
    const VERSION: u8 = 1;
}

/// An age as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = i32, error = TranscodeError)]
struct Age {
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    order: OreBlockTerm<i32>,
}
```

`Email` and `Age` state no `path`. The record that uses them gives the
path of each value: the segment of the record, then the segment of the
field. The segment of a field is its `#[stash(path = "..")]` attribute,
or its name. In a record with `path = "users"`, the field
`email: Email` has the path `users`, then `email`.

The `path: Path` field stores that path as a label: beside the value,
in the clear. A field type with no `Path` field does not store the
path. The path is then in the key context only.

On the struct:

| Attribute | Effect |
|---|---|
| `record = Type` | Required. The plaintext struct that the stored record encrypts, such as `User`. Give it once. |
| `path = "segment"` | Required. The one segment of the record, such as `users`. |
| `partition(..)` | The partition of the record, in the forms of a stored struct, or read from a field with `= field(name)`. |
| `bind(..)` | The bind of the record, in the forms of a stored struct, or read from a field with `= field(name)`. |
| `crate = "path"` | The path to `stack_encrypt` in the generated code. |

A stored record takes no `error`. Its error is always `TranscodeError`,
from `stack_encrypt::output::stored`. The error of each field type
converts into it.

On a field:

| Written | The field stores |
|---|---|
| `email: Email` | The encrypted form of the plaintext field `email`, in the stored struct `Email`, under the segment `email`. |
| `#[stash(path = "mail")] email: Email` | The same, under the segment `mail`. |
| `#[stash(passthrough)] id: u64` | The plaintext field `id`, as a passthrough value with no encryption. |

The type of an encrypted field is a stored struct. An `Option` of a
stored struct is not. A plaintext field that may be null, such as an
`Option<String>`, is stored by a stored struct that lists
`plaintext = Option<String>`.

### The segment of each field

The path of an encrypted field is the segment of the record, then the
segment of the field. The segment of a field is always written on the
field: the text of its `#[stash(path = "..")]` attribute, or its name
when it has no such attribute. The `path` of the field type is only
checked.

| The field type | The field | The segment of the field |
|---|---|---|
| States no `path`, such as `Text` | `email: Text` | `email`: the name of the field. |
| States no `path` | `#[stash(path = "mail")] backup: Text` | `mail`: the attribute. |
| States `path = "notes"`, such as `Notes` | `#[stash(path = "user_note")] user_note: Notes` | `user_note`: the attribute. |
| States `path = "notes"` | `notes: Notes` | `notes`: the name of the field, which is the path of `Notes`. |
| States `path = "notes"` | `user_note: Notes`, with no attribute | Does not compile. |
| Any | Two fields of one record with one segment | Does not compile. |

A program that reads `user_note: Notes` could expect the segment
`user_note`, or the path `notes` of the type. So a field whose type
states a path of another text states its segment with an attribute.

A stored struct encrypted alone keeps its own path. `Notes` alone has
the path `notes`. As the field `user_note` of the record `members`, it
has the path `members`, then `user_note`.

The attribute takes one string. The derive makes the segment with
`segment!`, at the span of the string. So a segment that breaks the rule
of a path segment does not compile there. A passthrough field has no
path, so it takes no `path` attribute.

These field types compile on their own. `Text` states no `path`.
`Notes` states `path = "notes"`, so it is also a value alone:

```rust
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::SealedValue;

/// A text as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Text {
    path: Path,
    sealed: SealedValue,
    hash: EqualityTerm,
}

/// A note, alone or as a field of a record.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError, path = "notes")]
struct Notes {
    path: Path,
    sealed: SealedValue,
    hash: EqualityTerm,
}
```

The record `EncryptedMember` has a field for each line of the table
above that compiles. The path of each field is in the comment beside it:

```rust
# use stack_encrypt::index::EqualityTerm;
# use stack_encrypt::output::stored::TranscodeError;
# use stack_encrypt::output::Path;
# use stack_encrypt::target::EncryptTarget;
# use stack_encrypt::{Decrypt, Encrypt, SealedValue};
#
# #[derive(EncryptTarget)]
# #[stash(plaintext = String, error = TranscodeError)]
# struct Text {
#     path: Path,
#     sealed: SealedValue,
#     hash: EqualityTerm,
# }
#
# #[derive(EncryptTarget)]
# #[stash(plaintext = String, error = TranscodeError, path = "notes")]
# struct Notes {
#     path: Path,
#     sealed: SealedValue,
#     hash: EqualityTerm,
# }
#
# #[derive(Encrypt, Decrypt, zeroize::Zeroize)]
# struct Member {
#     email: String,
#     backup: String,
#     user_note: String,
#     notes: String,
# }
#
#[derive(EncryptTarget)]
#[stash(record = Member, path = "members")]
struct EncryptedMember {
    email: Text,                  // members, email
    #[stash(path = "mail")]
    backup: Text,                 // members, mail
    #[stash(path = "user_note")]
    user_note: Notes,             // members, user_note
    notes: Notes,                 // members, notes
}
```

#### What does not compile

A field with no attribute, whose type states a path of another text:

```text
#[derive(EncryptTarget)]
#[stash(record = Member, path = "members")]
struct EncryptedMember {
    user_note: Notes,
}
```

The compiler says: "the field `user_note` has the type `Notes`, and
`Notes` states a path of its own. A field of such a type states its
segment, unless its name is that path. Add
`#[stash(path = "user_note")]` to the field".

Two fields with one segment. Two such fields would have one key context,
so a sealed value of one would open as the value of the other:

```text
#[derive(EncryptTarget)]
#[stash(record = Member, path = "members")]
struct EncryptedMember {
    email: Text,
    #[stash(path = "email")]
    backup: Text,
}
```

The derive refuses the second field, and names both fields and the
segment.

### The declaration of a stored record

The declaration of a stored record is a record with the path of the
struct. Each encrypted field states one segment: its `path` attribute,
or its name. The partition and the bind of the struct are on the record.

The record `EncryptedUser` of the example has the path `users` and a
labelled `TenantId<u64>` as its partition. It has a passthrough `id`,
and the fields `email: Email` and `age: Age`. For that record, the
derive writes the declaration that this record written by hand has:

```text
record()
    .path(label(segment!("users")))
    .partition(label(given::<TenantId<u64>>()))
    .field("id", passthrough().of::<u64>())
    .field("email", ciphertext().of::<String>().index(equality())
        .path(label(segment!("email"))))
    .field("age", ciphertext().of::<i32>().index(ore_block::<i32>())
        .path(label(segment!("age"))))
```

The passthrough states the type of its field. So the typed output of the
record has an `Entry<output::Passthrough<u64>>` for `id`: the value
itself. The visitor of the record reads the `u64` from it.

Each encrypted field is the declaration of its stored struct: the
ciphertext of the plaintext field, with the index of each term field. The record reads
each field under its whole path: the segment of the record, then the
segment of the field. So the field `email` has the key context of the
ciphertext `users`, then `email`, written by hand.

The field types decide whether the path is a label. A stored struct with
a `Path` field stores the path, so each segment is a label. With no such
field, the path is in the key context only.

The record stores its path once, as a label or not. So each encrypted
field stores the path, or none does. Field types that disagree do not
compile.

A stored struct with a `path` of its own gets a `Declared` impl, so it
is also a value alone. Encrypted alone, it has no parent in its context.
As the type of a field, it is under the segment of the record. A value
under a parent is a field of a stored record, and the record states the
segment of the parent.

A record stores its labels once, around its map. The reader gives them
to the visitor of each field, so a stored struct with a field of a label
stores them. So each field keeps a copy of each label of the record.

On the way back, the first encrypted field gives the labels of the
record. The labels of a later field are dropped. A later field sealed
under other labels does not open: the AEAD refuses it with
`Error::Aead`, and the error names no field.

In a record with a labelled partition or bind, the type of each field
stores the labels. The derive never drops a label.

A field takes the partition and the bind of its record. So the type of
an encrypted field states no `partition(..)` and no `bind(..)` of its
own. A field type that does, such as a `Notes` with
`partition(label, TenantId<u64>)`, does not compile. State the partition
and the bind on the record, and give the field a type with neither.

A `Vec` of stored records is a batch, as a `Vec` of stored structs is.
Encryption of a batch makes one request to generate the keys. Decryption
of a batch makes one request to retrieve the keys for each keyset that
the records were sealed under.

### A bind read from a field

A stored record can read its bind, or its partition, from one of its
passthrough fields. Each record is then bound to the value of its own
field, such as its primary key. The caller gives no value.

In this example, each account is bound to its own `id`. The account with
the `id` 7 has the key context and the AAD of the same record with
`bind(UniqueId<u64>)` and `.with_bind(UniqueId(7u64))`. A batch of
accounts binds each one to its own `id`:

```rust
use stack_encrypt::context::UniqueId;
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue, StackCipher};

/// An email as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    #[stash(default = Self::VERSION)]
    version: u8,
    sealed: SealedValue,
    hash: EqualityTerm,
}

impl Email {
    /// The version of each stored email.
    const VERSION: u8 = 1;
}

#[derive(Debug, PartialEq, Encrypt, Decrypt, zeroize::Zeroize)]
struct Account {
    id: u64,
    email: String,
}

/// An account, bound to its own `id`. The `id` is stored in the clear.
#[derive(EncryptTarget)]
#[stash(record = Account, path = "accounts", bind(UniqueId<u64> = field(id)))]
struct EncryptedAccount {
    #[stash(passthrough)]
    id: u64,
    email: Email,
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
let ada = Account { id: 7, email: String::from("ada@example.com") };
let grace = Account { id: 8, email: String::from("grace@example.com") };
let stored: Vec<EncryptedAccount> = cipher
    .default_keyset()
    .encrypt_stored(vec![ada, grace])
    .await?;
assert_eq!(stored[1].id, 8, "each account should keep its own id");

let accounts: Vec<Account> = cipher.decrypt_stored(stored).await?;
assert_eq!(accounts[0].email, "ada@example.com", "the accounts should open in order");
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

| Written | The value | In the declaration |
|---|---|---|
| `bind(UniqueId<u64> = field(id))` | The passthrough field `id` of each record. | `from_field::<UniqueId<u64>>("id")` |
| `partition(TenantId<u64> = field(tenant))` | The passthrough field `tenant` of each record. | `from_field::<TenantId<u64>>("tenant")` |
| `bind(label, UniqueId<u64> = field(id))` | The same, stored as a label beside each encrypted field too. | `label(from_field::<UniqueId<u64>>("id"))` |

Encryption reads the value from the plaintext. Decryption reads it from
the passthrough field of the stored record, before any key request.

- A call that reads its bind from a field takes no `with_bind(..)`, at
  encryption or at decryption. Each record has its own value.
- A decrypt call takes no `expect(..)` for that bind. With `label`, the
  record compares the label of each field with the passthrough field. A
  label that differs is refused with `Error::ContextMismatch`, before any
  key request.
- A partition read from a field takes `expect(..)` at decryption, such as
  `expect(TenantId(42u64))`. A record of another tenant is refused before
  any key request. A call with no `expect(..)` does not compile.

The source field is stored in the clear, as each passthrough field is.
Nothing authenticates it. But its value is in the key context of each
encrypted field, so:

- an encrypted field moved to a record with another `id` does not open;
- a changed `id`, or two `id`s that change places, stop the encrypted
  fields from opening;
- a whole record copied over another record opens as the record that it
  copies, with its own `id`;
- two records with one `id` have one key context. Read the bind from a
  unique field, such as the primary key.

The derive refuses these when the code compiles:

- a name that the record has no field of;
- an encrypted field: the source is a passthrough field;
- a field whose type is not the type of the value of the kind, such as a
  `u32` field for a `UniqueId<u64>`. A field that may be null, such as an
  `Option<u64>`, is refused too: a `None` has no ID;
- `field(..)` with anything but the name of one field, such as
  `field("id")`.

On a stored record, the refusal of a fixed value that is not an integer
names `= field(name)` too. So does the refusal of the grammar of the older
derive.

### One field alone

The derive writes a field reference for each encrypted field of a stored
record. It is a constant of the record, with the name of the field in
capitals and the visibility of the field. `EncryptedUser::EMAIL` is the
field `email`. A passthrough field has no field reference.

A field reference is the first argument of `encrypt_with` and
`decrypt_with`. These calls encrypt and decrypt one field alone, as an
`UPDATE` of one column does. The field has the path, the partition, and
the bind that it has in the whole record. So a value encrypted alone
opens as that field of the whole record, and a field of the whole record
opens alone. `query::<Op>()` gives the query of the field.

```rust
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::index::EqualityTerm;
use stack_encrypt::output::stored::TranscodeError;
use stack_encrypt::output::Path;
use stack_encrypt::target::EncryptTarget;
use stack_encrypt::{Decrypt, Encrypt, SealedValue, StackCipher};

#[derive(Encrypt, Decrypt, zeroize::Zeroize)]
struct User {
    id: u64,
    email: String,
}

/// An email as a field of a record stores it.
#[derive(EncryptTarget)]
#[stash(plaintext = String, error = TranscodeError)]
struct Email {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    sealed: SealedValue,
    tenant: TenantId<u64>,
    hash: EqualityTerm,
}

impl Email {
    /// The version of each stored email.
    const VERSION: u8 = 1;
}

/// A user as a stored record of `users`. The caller gives the tenant.
/// Each field is bound to the ID of the user, read from the field `id`.
#[derive(EncryptTarget)]
#[stash(record = User, path = "users", partition(label, TenantId<u64>))]
#[stash(bind(UniqueId<u64> = field(id)))]
struct EncryptedUser {
    #[stash(passthrough)]
    id: u64,
    email: Email,
}

# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
// `with_detected_credentials` reads the credentials from the environment,
// or from the profile that `npx stash auth login` writes.
# async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
let cipher = StackCipher::with_detected_credentials().await?;
# drop(cipher); Ok(()) }
# let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
// An UPDATE of the email of the user 7.
let email: Email = cipher
    .default_keyset()
    .encrypt_with(EncryptedUser::EMAIL, String::from("ada@ada.org"))
    .with_partition(TenantId(42u64))
    .with_bind(UniqueId(7u64))
    .await?;

// The new email opens alone, and as the email of the user 7.
let stored = EncryptedUser { id: 7, email };
let user: User = cipher
    .decrypt_stored(stored)
    .expect(TenantId(42u64))
    .await?;
assert_eq!(user.email, "ada@ada.org", "the record should open to the new email");
# Ok::<(), stack_encrypt::Error>(())
# }).unwrap();
```

The `let` names the stored type, such as `Email`, or an EQL type such as
`TextEq`. A field alone takes from the caller each value that the record
takes from the caller. It also takes from the caller each value that the
record reads from a field. A field alone has no other field to read it
from.

| The record has | `encrypt_with` takes | `decrypt_with` takes |
|---|---|---|
| `partition(label, TenantId<u64>)` | `with_partition(..)` | `expect(..)` |
| `partition(TenantId<u64>)` | `with_partition(..)` | `with_partition(..)` |
| `partition(TenantId<u64> = 7)` | nothing | nothing |
| `bind(UniqueId<u64>)` | `with_bind(..)` | `with_bind(..)` |
| `bind(UniqueId<u64> = field(id))` | `with_bind(..)` | `with_bind(..)` |
| `bind(label, UniqueId<u64> = field(id))` | `with_bind(..)` | `expect(..)` |

A call that lacks one does not compile. The error names the value and
the method that gives it: "the call lacks a partition of the type
`TenantId<u64>`: give it with `.with_partition(..)`". A label that
differs from the value in `expect(..)` is refused with
`Error::ContextMismatch`, before any key request. A value that is not a label is checked only by the key. So
an unlabelled partition of another tenant fails as `Error::Aead`, after
the key request.

A field alone by hand, `record()..only(..)`, takes the same
values. Its record can read a partition or a bind from a field, such as
`bind(from_field::<UniqueId<u64>>("id"))`. The field alone then takes
that value from the caller. A decryption of the field alone must expect
a labelled value with `expect(..)`. The field alone has no field to
compare the label with.

These do not compile:

- a field alone into a type that is not built from its output, such as
  an `Age` from the field reference of an email;
- a plaintext of another type than the field, such as a `u32` for an
  email;
- the field reference of a passthrough field, such as
  `EncryptedUser::ID`;
- `query::<op::Gt>()` of a field with no order index;
- `encrypt_with` or `decrypt_with` of a declaration that cannot encrypt
  or decrypt, such as `ciphertext().of::<String>()` with no path;
- a constant of the record with the name of a field reference, such as
  `EncryptedUser::EMAIL` written by hand.

These are the limits of a field alone:

- `encrypt_with` takes any declaration that the stored type is built
  from. It does not check that the stored type states that declaration.
  So a `Note` encrypted under another path compiles. `decrypt_stored`
  then refuses it: with `Error::ContextMismatch` when the note stores its
  path, and with `Error::Aead` when it does not.
- A field alone has no form for the dynamic interface.
- A query of a field encrypts into a `StackCipherText`, and not into a
  stored type.
- A JSON tree has no field reference. A `JsonDocument` is not a
  component of a stored struct, so no stored record has a JSON tree
  field. A JSON tree with no `of` has no typed output. So `encrypt_with`
  and `decrypt_with` refuse it. Written by hand, `only(..)` gives its
  field alone. The tree route seals and opens it, and
  `query::<op::Contains>()` gives its query.

### What a stored record checks

When the program compiles:

- The plaintext is a struct with named fields. `record = String` does not
  compile.
- The plaintext has a field of each name. `#[derive(Encrypt)]` writes the
  type of each field of the plaintext, through the hidden trait `FieldOf`
  in `recipher_aead`. A field of the record with no plaintext field of its
  name does not compile.
- The record has a field for each field of the plaintext. A record that
  leaves out a plaintext field, such as `age`, does not compile. The
  message names the field, and says to add it. `#[derive(Encrypt)]` lists
  the name of each field of the plaintext in the hidden constant
  `NamedFields::NAMES`.
- The stored struct of each field encrypts the type of its plaintext field.
  A stored struct that does not, such as `Email` for an `i32`, does not
  compile. Neither does a plain type with no attribute, such as
  `id: u64`, or an `Option` of a stored struct, such as
  `nickname: Option<Text>`.
- A passthrough field has the type of its plaintext field. That type is
  a scalar, or an `Option` of one.
- A field type with no field for a label of the record does not compile.
- A field with no `path` attribute, whose type states a path of another
  text than the name of the field, does not compile.
- A field type with a partition or a bind of its own does not compile.
- A partition or a bind read from a field reads a passthrough field of
  the record, of the type of the value of its kind.
- Each encrypted field stores the path, or none does.
- `plaintext = User` on a stored struct does not compile when `User` is a
  struct. The message says that `User` is not the Rust type of a kind. A
  struct is the plaintext of a stored record: write `record = User`.

When the code runs, before any key request:

- a label that differs from the value in `expect`;
- a label of a bind read from a field that differs from the field;
- a field in the place of another, when its stored struct stores the
  path: the stored path is not the path of the place;
- a field whose stored path does not begin with the path of the record:
  `TranscodeError::PathOutsideRecord`.

When the key is requested, the AEAD refuses a field sealed under other
labels than the first encrypted field, with `Error::Aead`. The error
names no field.

A passthrough field is not authenticated. A record opens to the value in
its passthrough field.

The derive refuses these, with a message that says what to write:

- `record` twice, `record` beside `plaintext`, and an `error`;
- a record with no `path`, and a `path` of two segments;
- a record with generic parameters, with no field, or with a field that
  has no name;
- a record whose every field is `#[stash(passthrough)]`: the record
  would encrypt nothing and request no key;
- a field whose name is a raw identifier, such as `r#type`. A record
  stores each field under its name. `#[derive(Encrypt)]` keys the
  plaintext field `r#type` with its `r#`. Name the field without `r#`,
  and give the plaintext field the same name, or
  `#[aead(rename = "..")]`;
- two encrypted fields with one segment;
- an attribute on a field other than `passthrough` and `path`, and
  `passthrough` on a field of a stored struct;
- `path` on a passthrough field, `path` twice on one field, and a `path`
  that is a list or is not a string;
- `#[derive(DecryptSource)]`: `EncryptTarget` writes both ways of a
  stored record.

## Query structs

A struct that derives `QueryTarget` is a query struct: the operand of a
query, such as the value that SQL compares a column with. It stores the
terms of the query, and may store its path. It has no sealed value and no
label, because a query is never decrypted.

`#[derive(QueryTarget)]` writes these, and no way back:

- one `Satisfies<OP, Self>` impl for each pair of an operator `OP` and a
  stored type. `keyset.encrypt_with(EncryptedUser::EMAIL.query::<OP>(),
  value)` finds the query struct from it, so the `let` names no type;
- one `DeclaredQuery<FIELD, OP, T>` impl for each operator and each
  plaintext `T`. The query struct takes the query of the field for `OP`.
  The value given to the call picks the impl;
- the visitor `NameVisitor`, with the visibility of the struct, and one
  `Transcode<NoCiphertext, EncryptedQuery<..>>` impl. The output of the
  query is the same for each operator, so the struct has one visitor.

On the struct:

| Attribute | Effect |
|---|---|
| `plaintext = T` | Required, once or more. `T` is a plaintext of the query: the type of the value that the call takes, such as `String`. A range takes a pair, such as `(u32, u32)`. A borrowed text or byte string, such as a `&str`, takes the impl for its owned type. |
| `satisfies(OP = Stored, ..)` | Required. The struct is the query struct of `OP` on the stored type `Stored`. List each pair, comma separated, or repeat the attribute. `(OP, OP) = Stored` lists several operators of one stored type. |
| `crate = "path"` | The path to `stack_encrypt` in the generated code. The default is `::stack_encrypt`. |

On a field:

| Attribute | Effect |
|---|---|
| no attribute | The field stores the component that its type names: the term of the query, or the path. |
| `default` or `default = expr` | No component. The field is built with `Default::default()` or `expr`. |
| `low`, `high` | The field stores the term of the low bound, or of the high bound, of a range. |

The type of a field implements `EncryptedFrom<T>` from
`stack_encrypt::output::stored`, for each plaintext `T`. The derive
checks each field for each plaintext. `Path` and `EqualityTerm` implement
it for every `T`. An order term over `T` implements it for `T`, and for
the pair `(T, T)` of a range. The match terms implement it for `String`.

The plaintext of the query is not always the plaintext of the field. A
field of an age is a `u32`, and a range of ages takes `(u32, u32)`. A
value of a plaintext that the struct does not state does not compile,
even where the query of the field takes it.

The call takes the value of a number, not a borrow of one. So
`keyset.encrypt_with(EncryptedPerson::AGE.query::<op::Gte>(), &age)`
does not compile: "the trait bound `&u32: QueryInput` is not satisfied".
Give `age`. A literal with no suffix, such as `18`, takes the plaintext
that the struct states.

The query of the field alone,
`EncryptedPerson::AGE.query::<op::Gte>().encrypt(&age, &keyset)`, takes
the borrow. That call builds no query struct.

The visitor returns `TranscodeError` from `stack_encrypt::output::stored`.
It converts the error of each field type.

A query of one operator derives one term. So a query struct has one field
for the term. It may have one field for the path. A struct with no path
field drops the path of the query.

A query of `op::Between` derives
the terms of two bounds. The type of a field cannot say which bound it
stores, so the two fields are marked `low` and `high`. They have one type.

```
use stack_encrypt::index::OreTerm;
use stack_encrypt::output::Path;
use stack_encrypt::target::QueryTarget;
use stack_encrypt::op;
# use stack_encrypt::context::TenantId;
# use stack_encrypt::output::stored::TranscodeError;
# use stack_encrypt::target::EncryptTarget;
# use stack_encrypt::SealedValue;
#
# #[derive(EncryptTarget)]
# #[stash(plaintext = u32, error = TranscodeError)]
# struct Age {
#     path: Path,
#     sealed: SealedValue,
#     tenant: TenantId<u64>,
#     ore: OreTerm<u32>,
# }

/// The operand of `<`, `<=`, `>`, and `>=` on an age.
#[derive(QueryTarget)]
#[stash(plaintext = u32, satisfies((op::Lt, op::Lte, op::Gt, op::Gte) = Age))]
struct AgeQuery {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    ore: OreTerm<u32>,
}

impl AgeQuery {
    /// The version of each operand of an age.
    const VERSION: u8 = 1;
}

/// The operand of `BETWEEN` on an age: the terms of its two bounds.
#[derive(QueryTarget)]
#[stash(plaintext = (u32, u32), satisfies(op::Between = Age))]
struct AgeRange {
    #[stash(default = Self::VERSION)]
    version: u8,
    path: Path,
    #[stash(low)]
    low: OreTerm<u32>,
    #[stash(high)]
    high: OreTerm<u32>,
}

impl AgeRange {
    /// The version of each range of ages.
    const VERSION: u8 = 1;
}
```

These do not compile:

- a field for the sealed value or for a label. The error points at the
  field: "a query struct stores no sealed value and no label";
- a struct with no term field, with two term fields, or with two path
  fields. The first two say "a query struct stores the term of its query,
  and may store the path";
- a query whose term is not the type of the term field. An equality term
  field does not take the query of `op::Lt`: "`AgeQuery` is not built from
  the output `EncryptedQuery<..>`".

The derive refuses these, with a message that says what to write:

- a struct with no `plaintext`, and a plaintext listed twice;
- a struct with no `satisfies`, and a pair listed twice;
- one operator written two ways, such as `op::Eq` and
  `stack_encrypt::op::Eq`. A derive reads the text of a type, not the
  type. So it cannot tell one operator written two ways from two operators
  of one name;
- one bound alone, two fields of one bound, and bounds of two types. The
  derive compares the types of the two bounds by the last segment of each
  path in them. So `OreTerm<u32>` and
  `stack_encrypt::index::OreTerm<core::primitive::u32>` are one type to
  the derive, and the compiler checks that they are. A type alias is not
  the type that it names: `Ore` beside `OreTerm<u32>` is refused;
- `partition(..)` or `bind(..)`: a query struct stores no label. The query
  takes the partition of the field;
- a struct with generic parameters, or with a field that has no name;
- any other attribute, on the struct or on a field, except the key
  below.

A struct can derive both the older `EncryptTarget` and `QueryTarget`, as
the query types of EQL do. Both read `plaintext = T` on the struct. So
one `plaintext` serves both. `QueryTarget` ignores `context_field` on a
field, a key of the older `EncryptTarget`.

A derive cannot see the other derives of the struct. So `QueryTarget`
cannot refuse `context_field` on a struct that derives it alone. There it
does nothing. `EncryptTarget` ignores `satisfies(..)` in the same way on
a struct with no `error` and no `record`. A stored struct or a stored
record refuses `satisfies(..)`.

The derive does not see the indexes of a stored type. So a pair whose
stored type has no index for the operator compiles. The query of that
operator on a field of the stored type does not.

A program that needs the terms alone, with no query struct, writes
`EncryptedUser::EMAIL.query::<op::Eq>().encrypt(value, &keyset).typed()`.
That call returns the `EncryptedQuery` of the query.
