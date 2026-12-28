
## [Unreleased]

### Breaking

- **Breaking:** a struct that derives `Encrypt` and not `Decrypt` has a new rule. The type of each named field in the map is at least as visible as the struct. The `FieldOf` impl of the field names that type as a public associated type. Before, a `pub` struct that derived `Encrypt` alone compiled with a named field of a private type. Now it fails with E0446. A struct that derives `Decrypt` too is not affected: `#[derive(Decrypt)]` already names the same field types. No struct in this repository is affected. Make the field type `pub` inside a private module, or skip the field.

- **Breaking:** the crate is renamed `recipher-derive`. Its old name was `vitaminc-aead-derive`. crates.io's `vitaminc-aead-derive` 0.10.0 is the last release under that name.
  The crate holds the same two derives, `Encrypt` and `Decrypt`, with the same `aead` attribute.
  By default the generated code names `::recipher_aead`, the new name of the encryption crate.
  `recipher-aead` re-exports the derives, so use them through that crate.

- **Breaking:** the derives write code for the `Sink` traits of `recipher-aead`, which are split by shape.
  - `#[derive(Encrypt)]` on a struct with fields also writes `EncryptMap`, for the type and for a borrow of it. The walk is in `visit_map`, which takes a sink that takes a map only, and `visit` calls it.
  - `#[derive(Encrypt)]` on a fieldless enum also writes `Scalar`, in the same way. If you wrote `impl Scalar` for such an enum by hand, remove it.
  - A newtype gets the trait of the shape of its inner type. The next entry says how.
  - A passthrough field is lent to the sink that the entry sink's `passthrough` returns.
  - `#[derive(Decrypt)]` writes a sink that takes a map only. Its `Checked` refuses every other shape by the name of the struct, as before.
  - The ciphertext of a derived type does not change.

- **Breaking:** `#[derive(Encrypt)]` on a newtype writes `recipher_aead::Transparent`, for the type and for a borrow of it (#2012).
  A newtype has the shape of its inner type.
  The impl names the inner type once: `impl Transparent for Email { type Inner = String; .. }`, and `impl Transparent for &Email { type Inner = &String; .. }`.
  The derive writes no impl of `Scalar`, `EncryptSeq`, or `EncryptMap` for a newtype. The blanket impls of `recipher-aead` over `Transparent` give the newtype the shape of its inner type.
  So `struct Email(String)` is a `Scalar`, `struct Tags(Vec<String>)` is an `EncryptSeq`, and a newtype over a struct is an `EncryptMap`, with no other code.
  - A newtype over an `Option`, such as `struct Nickname(Option<String>)`, is not a `ScalarOrNull`, although `Option<String>` is one.
    Rust cannot tell a blanket impl of `ScalarOrNull` for such a newtype apart from the impl for every `Scalar`. So `recipher-aead` has no such impl.
    Write the `Option` outside the newtype: `Option<Nickname>`, with `struct Nickname(String)`. That value is stored as the same value.
    `docs/attributes.md` shows both forms.
  - A hand-written impl of `Scalar`, `EncryptSeq`, or `EncryptMap` for a newtype that derives `Encrypt` can conflict with the blanket impl of the same trait (E0119).
    The compiler reports the conflict when the inner type has that shape.
    It also reports the conflict when the inner type comes from another crate, such as `Vec<String>`. Rust assumes that a later version of `recipher-aead` could give that type the shape.
    Change your code only when the compiler reports E0119:
    - When the inner type has that shape, delete the hand-written impl. The newtype has the trait through `Transparent`.
    - When the inner type does not have that shape, stop deriving `Encrypt` for the newtype, and write `Encrypt` by hand too.

    A hand-written impl that still compiles needs no change. One example is `impl Scalar` for a newtype over a struct of your own crate that is not a `Scalar`.
  - A `pub` newtype over a private type no longer compiles (E0446).
    Before, `#[derive(Encrypt)] pub struct Pin(Digits)` compiled when `Digits` was private.
    Now the impl of `Transparent` names `Digits` as `Inner`, and a public impl cannot name a private type.
    So the inner type has to be at least as visible as the newtype. A field type of a struct that derives `Decrypt` already has the same rule.
    Declare the inner type `pub` inside a private module. Other crates still cannot name it.
    Or write `Encrypt` by hand in place of the derive. `docs/attributes.md` shows both.
  - The by-value method of `Transparent` moves the field out and passes it to the walk, as `visit` does. A field with `#[aead(take)]` is taken with `mem::take`, so a newtype with a `Drop` impl is dropped holding an empty value.
    The newtype is dropped after the walk of the value, as after `visit`. So a `Drop` impl that panics runs after the walk has taken the value. The taken value is not dropped unwiped while the stack unwinds.
  - A newtype with a type parameter bounds the parameter as `Encrypt` does. A newtype over a newtype has the shape of the innermost type.
  - Only the impl for the newtype writes the field's type. The impl for a borrow names the inner type through that impl: `type Inner = &'r <Email as Transparent>::Inner`.
    So the impl for a borrow of a newtype with a type parameter has the bounds of both impls. `&Wrapper<T>` has the shape of `&T` only when `Wrapper<T>` implements `Encrypt`.
  - A newtype that names itself, such as `struct Forest(Vec<Forest>)` or `struct Forest(Vec<Self>)`, gets the same impls.
  - A field type that passes `Self` to a macro, such as `struct Handle(text!(Self))`, reaches the macro as written.
  - The ciphertext of a derived newtype does not change.

- **Breaking:** `#[derive(Encrypt)]` writes an impl of `EncryptNull` in place of `NULL_TYPE`.
  `recipher-aead` replaced the constant with `EncryptNull::SEALED_NULL`. Before, the derive wrote `NULL_TYPE` twice, in the impl for the type and in the impl for a borrow of it. It now writes one impl of `EncryptNull`, for the type. A borrow takes the answer of the type from `recipher-aead`. A newtype has its inner type's `SEALED_NULL`, and its impl bounds the inner type on `EncryptNull` and on nothing else. A fieldless enum has the typed null of `ValueKind::UInt32`, the same typed null as before. A struct and a recursive newtype keep the default, `SealedNull::Plain`: the null leaf.
  The ciphertext of a derived type does not change.

### Added

- `#[derive(Encrypt)]` on a struct with named fields also writes the hidden trait `recipher_aead::FieldOf` for each field with an entry in the map, and `recipher_aead::NamedFields` once. Its constant `NAMES` lists the name of each of those fields, in the order of the struct. The key is `field_key` of the name in the map, so the key of a renamed field comes from its new name. A skipped field gets no impl. A tuple struct and an enum get none. The derive of a stored record in `stack-encrypt` reads them.
- `#[derive(Encrypt)]` on a fieldless enum also writes `recipher_aead::plaintext::StoredAs<u32>`, for the type and for a borrow of it, with `Null = NeverNull` (#2207). A declaration that states a `u32` plaintext takes the enum, as the enum is sealed as its `u32` discriminant. The impl names the primitive as `::core::primitive::u32`, so a local type named `u32` does not change it.

### Changed

- `#[derive(Decrypt)]` on a struct gives `None` for a missing field of an `Option` type (#2126). Before, the derived code refused every missing field with `DecodeError::MissingField`, a field of an `Option` type included. A missing field of another type is still refused. The next entry says how a newtype reads one.
  The derived code asks the type of the field, through the hidden method `Decrypt::missing_field` of `recipher-aead`. It does not read the spelling of the type. So an alias of `Option`, a full path of it, and a type parameter that is an `Option` each give `None`.
  A database query can select some of the columns of a row. A field of an `Option` type takes a column that the query did not select. Which entries a stored map has is not authenticated, so a missing field is a matter of shape, not of tampering.
- `#[derive(Decrypt)]` on a newtype reads a missing field as its inner type does (#2012).
  So a missing field of `struct Nickname(Option<String>)` is `Nickname(None)`, as a missing `Option<String>` field is `None`.
  A newtype over that newtype reads a missing field in the same way: a missing `DisplayName(Nickname)` is `DisplayName(Nickname(None))`.
  Before, the derived code refused such a field with `DecodeError::MissingField`.
  A newtype refuses a missing field only when its inner type refuses one, as `struct Email(String)` does.

### Fixes

- A type now compiles with either derive when it uses one of the names of the generic parameters that the derived code declares (#2127).
  In 0.10.0, `#[derive(Encrypt)]` declared the type parameter `__S` on each walk method. It declared the lifetime `'__r` on the impls for a borrow.
  The `Decrypt` derive declared the lifetime `'__s` on the entry sink of a struct.
  So `struct Wrapper<__S>(__S)`, `struct Label<'__r>(&'__r str)`, and a struct with a lifetime `'__s` that derives `Decrypt` did not compile (E0403, E0496).

  Now each of those parameters has a name that the type does not use: in its generics, in its field types, or as its name.
  The name is `__S`, or `__S` with the first free number after it, such as `__S1`.
  A type alias named `__S` in a field type counts as a use, and so does a raw identifier such as `r#__S`.
  The path of `#[aead(crate = "..")]` counts too. In 0.10.0, `use recipher_aead as __S;` with `#[aead(crate = "__S")]` did not compile, because `__S::plaintext::AnySink` named the type parameter.

- A type now compiles with either derive when a const parameter of the type has the name of a binding in the derived code (#2127).
  In 0.10.0, the derived code bound `__sink`, `__map`, `__entry`, and `__err` in its walks, and `__key`, `__value`, `__ty`, and `__int` in the code of `Decrypt`.
  A const parameter of the same name took the place of the binding. So `struct Chunk<const __key: usize>([u8; __key])` with `#[derive(Decrypt)]` did not compile (E0308, E0530).
  The new `__walk` of `Transparent` had the same fault.

  Now each binding has a name that the type does not use, by the rule for the generic parameters above.
  A constant that a field type names counts as a use too, such as `__err` in `[u8; __err]`.
  A constant in scope that the type does not name can still take the place of a binding. Its name would start with `__` and be in lower case. The naming lints of Rust warn about such a name.

## [0.10.0] - 2026-11-19

### Breaking

- **Breaking:** `#[aead(passthrough, take)]` is now a compile error.
  The derived code lends a passthrough field to the sink, and never moves it out of `self`.
  So `take` has no effect on a passthrough field.
  Remove `take` from your passthrough fields.
  A passthrough field of a type that implements `Drop` no longer needs `Default`.

### Fixes

- A generic struct with a `Vec<T>` or `Option<T>` field can now be encrypted inside a container.
  In 0.9.1, the derived code failed to compile with error E0275, an overflow in the trait solver.
- A struct with a lifetime parameter can now be encrypted inside a container when the lifetime is shorter than `'static`.
- The type of a passthrough field now needs to implement only `Encrypt` for a reference to it.
  In 0.9.1, the type also had to implement `Encrypt` by value, and `Clone`.

## [0.9.1] - 2026-11-06

## [0.9.0] - 2026-11-04

### Breaking

- **Breaking:** the crate now needs Rust 1.89 or later.
  Version 0.8.1 needed Rust 1.88.

## [0.8.1] - 2026-10-26

## [0.8.0] - 2026-10-21

### Breaking

- **Breaking:** A derived type knows its fixed width, so a `None` of a derived newtype over a fixed-width type, or of a fieldless enum, now seals as a typed null padded to a `Some`'s length, and reads back as `None` wherever the inner type's, or a `u32`'s, would. A struct is a map and has no fixed width. No derive input changes, but the sealed bytes do: see `vitaminc-aead` 0.8.0 for what a typed null is, and which readers accept one.

## [0.7.0] - 2026-10-20

## [0.6.1] - 2026-10-18

## [0.6.0] - 2026-10-17

### Breaking

- **Breaking:** the crate now declares a minimum supported Rust version of 1.88. 0.5.1 declared none.
- **Breaking:** `#[derive(Encrypt)]` and `#[derive(Decrypt)]` keep their names but generate `vitaminc-aead` 0.6's sink-based traits (ADR 0001), and need `vitaminc-aead` 0.6. `Encrypt` is generated for both `T` and `&T`. Code that called the generated impls directly must move to the 0.6 entry points (`encrypt`, `decrypt`). Types derived with 0.5 produce ciphertext that 0.6 does not open; see `vitaminc-aead`.
- **Breaking:** a `#[aead(passthrough)]` field's type must now implement `Encrypt + Clone` on the way in and `Decrypt` on the way out, instead of `Any + Send + 'static`. Borrowed types such as `&'a str` are now allowed.
- **Breaking:** a field's type must be at least as visible as the struct, because the generated decrypt sink names it in a public type. Otherwise the derive fails with E0446. A type that should stay private can be declared `pub` inside a private module.

### Features

- A fieldless enum can be derived. It encrypts as one `u32` leaf holding the variant's discriminant, so every variant has the same ciphertext length. Data-carrying enums are still refused.
- `#[aead(skip)]` leaves a field out and rebuilds it with `Default` on decryption. `#[aead(take)]` moves a field out with `mem::take`, so a `ZeroizeOnDrop` type can derive.
- A derived type nested deeper than `MAX_DEPTH` fails to compile, so it is never refused as too deep at runtime unless it is recursive. Mark mutually recursive types with `#[aead(recursive)]`, or rustc reports a const-evaluation cycle (E0391).

## [0.5.1] - 2026-10-05

## [0.5.0] - 2026-09-20

### Breaking

- **Breaking:** one canonical context encoding shared by AAD and PRF derivations

## [0.4.0] - 2026-09-12

## [0.3.0] - 2026-09-07

## [0.2.0] - 2026-09-03

First release.

### Features

- `#[derive(Encrypt, Decrypt)]` encrypts structs field by field with no hand-written impls.
- `#[aead(passthrough)]` stores chosen fields in the clear — those fields are unencrypted and **not authenticated**.

### Documentation

- The `#[aead(...)]` attribute reference is written once and inlined everywhere it applies.
