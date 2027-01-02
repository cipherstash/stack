# Changelog

All notable changes to `recipher-aead` will be documented in this file.
Up to 0.10.0 the crate was named `vitaminc-aead`.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Breaking

- **Breaking:** the crate is renamed `recipher-aead`. Its old name was `vitaminc-aead`. crates.io's `vitaminc-aead` 0.10.0 is the last release under that name.
  Change the dependency to `recipher-aead`. Then rename the paths from `vitaminc_aead::` to `recipher_aead::`.
  The derive macros come from `recipher-derive`. Their generated code names `::recipher_aead`.
  Leaves, frames and ciphertexts are the same bytes as in 0.10.0. No domain label changes.

- **Breaking:** `Sink` is split, one trait for each shape, and a value has a trait for its shape.
  - `Sink` is the base. It has `Ok`, `Error`, and `Checked` with `checked()`. It has no method for a shape.
  - `TakesScalar`, `TakesNull`, `TakesSeq`, `TakesMap` and `TakesPassthrough` each have the method of one shape. `AnySink` is all five. A sink of one shape implements the trait of that shape only, and has no method that only refuses.
    `TakesScalar` was an empty marker in `decrypt`. A null is `TakesNull::null`: a source calls it where it called `scalar(None, Physical::Null)`.
  - `TakesPassthrough::passthrough` takes no value. It returns the sink that the source walks the subtree into.
  - `MapSink` and `SeqSink` keep their names and what they mean. The sink of an entry or of an element is an `AnySink`.
  - `Checked<S, M>` is new. It is a sink of one shape, as a sink that accepts every shape. It refuses the other shapes when the code runs: with `Error::wrong_shape` from `Checked::new`, or with the sink's own error from `Checked::refusing`. The markers are `ScalarOnly`, `ScalarOrNullOnly`, `SeqOnly`, `MapOnly` and `PassthroughOnly`.
  - `Encrypt::visit` and `EncryptRef::visit_ref` take an `AnySink`. They took a `Sink`. A value whose shape is known only when the code runs is walked into `sink.checked()`.
  - `Scalar` has a method, `visit_scalar`, which takes a sink that takes a scalar and nothing else. It was an empty marker. An impl writes its walk there, and its `visit` calls it.
  - `ScalarOrNull` is new: a `Scalar`, or an `Option` of one. Its method, `visit_scalar_or_null`, takes a sink that takes a scalar and a null. This crate has every impl. The impls are for a `Scalar`, for an `Option` of one by value and by reference, and for a protected `Option` of one.
  - `EncryptMap` and `EncryptSeq` are new, with `visit_map` and `visit_seq`. `HashMap`, `BTreeMap`, `Vec<T>`, `&Vec<T>` and `&[T]` have them.
  - `Encrypt::FIXED`, `EncryptRef::REF_FIXED` and `FromScalar::FIXED` are renamed `NULL_TYPE`, `REF_NULL_TYPE` and `NULL_TYPE`.
  - `plaintext::Error` has `wrong_shape`, with a default. `plaintext::Shape` names a shape.
  - The decrypt sink `Clear` is renamed `Passthrough`.

- **Breaking:** `plaintext::Path` is renamed `plaintext::Location`. A location is a place in a caller's value: the field names and positions from the top of the value to one scalar, such as the second element of the field `tags`. An error names where it happened with one, and a term of `recipher-normalize` names its scalar with one. The name `Path` read as the labelled path of a ciphertext.
  `Refusal::path` is renamed `Refusal::location`, and `SourceError::path` is renamed `SourceError::location`. Rename the type, and call `location()` where you called `path()`. `Step` and the methods of the type keep their names.
  - The sinks that are built from another sink take the sink as a type parameter: `Forward<S, O>`, `ForwardEnd<Q, O>`, `Optional<T, S>` and `ProtectedOptional<T, S>`. Each takes a shape when the inner sink takes it.
  - `walk` and `decrypt_into` take an `AnySink`. `decrypt` walks into `T::sink().checked()`.
  - No stored byte changes, and no refusal of a decrypt target changes.

- **Breaking:** a newtype that derives `Encrypt` has the shape of its inner type (#2012).
  - `Transparent` is new. It names the type that a newtype wraps, as `Inner`. The derive in `recipher-derive` implements it for every newtype, and for a borrow of one: `impl Transparent for Email { type Inner = String; .. }`.
  - This crate has three blanket impls over `Transparent`. A `Transparent` type has the shape of its `Inner`. Such a type is a `Scalar`, an `EncryptSeq`, or an `EncryptMap` when its `Inner` is one.
  - So `#[derive(Encrypt)] struct Email(String)` is a `Scalar`, and a `ScalarOrNull` too. `struct Tags(Vec<String>)` is an `EncryptSeq`. A newtype over a struct is an `EncryptMap`.
  - A newtype over an `Option`, such as `struct Nickname(Option<String>)`, is not a `ScalarOrNull`, although `Option<String>` is one. Rust cannot tell a blanket impl of `ScalarOrNull` for such a newtype apart from the impl for every `Scalar`. So this crate has no such impl. Write the `Option` outside the newtype: `Option<Nickname>`, with `struct Nickname(String)`. That value walks as the same value, so it is stored as the same value.
  - The method of `Transparent` is hidden. The method is not part of the API. Only the derive and this crate implement `Transparent`.
  - A blanket impl drops a derived newtype after the walk of its value, as `visit` does. So a `Drop` impl that panics runs after the walk has taken the value. A field taken with `#[aead(take)]` is not dropped unwiped while the stack unwinds.
  - A hand-written impl of `Scalar`, `EncryptSeq`, or `EncryptMap` for a derived newtype, or a borrow of one, can conflict with a blanket impl (E0119). The compiler reports the conflict when the inner type has that shape, or when the inner type comes from another crate. Change your code only when the compiler reports E0119. Delete the hand-written impl when the inner type has that shape. When the inner type does not have that shape, write `Encrypt` by hand too, in place of the derive. A hand-written impl that still compiles needs no change.
  - `Transparent::Inner` names the inner type of a newtype. So a `pub` newtype over a private type no longer compiles (E0446). Before, `#[derive(Encrypt)] pub struct Pin(Digits)` compiled when `Digits` was private. The changelog of `recipher-derive` says how to keep the inner type out of reach of other crates.
  - `&&T` implements `Transparent`, with `&T` as its `Inner`, in place of `impl Scalar for &&T`. So `&&T` is a `Scalar` when `&T` is one, as before. `&&T` is now also an `EncryptSeq` or an `EncryptMap` when `&T` is one.
  - In this crate, a shape impl for a generic borrow, `Box<T>`, or `Pin<T>` goes through `Transparent`. Decision record 0001 has the rule.
  - A newtype of the wrong shape gives an error that names the newtype: "the trait bound `Tags: Scalar` is not satisfied". The error no longer names the inner type.
  - No stored byte changes.

- **Breaking:** `ScalarOrNull` is sealed. Only this crate implements it (#2128).
  An impl of `ScalarOrNull` in another crate no longer compiles. No such impl is known.
  A type that is one scalar implements `Scalar` in its place. This crate's impls then make the type a `ScalarOrNull`, and an `Option` of the type too.
  A type with an `Option` of a scalar inside, such as `struct Reading(Option<u32>)`, cannot implement `Scalar` in its place. `visit_scalar` cannot write the typed null that an `Option<u32>` writes for a `None`. Do one of these instead:
  - Pass the `Option<u32>` inside it.
  - Derive `Encrypt` on `struct Reading(u32)`, and pass an `Option<Reading>`. That value is stored as the same value. The entry for `Transparent` above gives the same advice for `struct Nickname(Option<String>)`.
  Every type that was a `ScalarOrNull` through this crate's impls still is one. `Scalar`, `EncryptSeq`, and `EncryptMap` stay open.
  The first decision record of the crate has an amendment for the traits of each shape.

- **Breaking:** one rule says how a null of a type is sealed.
  Every null is sealed. AES-GCM keeps the length of the plaintext, so the rule picks the null whose length shows the least.
  - `EncryptNull::SEALED_NULL`, a `SealedNull`, takes the place of `Encrypt::NULL_TYPE` and of `EncryptRef::REF_NULL_TYPE`.
    The value is `ValueKind::sealed_null()` of the type's kind:
    - `SealedNull::Typed`, a typed null as long as a value, for an int, a float, a decimal, a date, a timestamp, or a UUID;
    - `SealedNull::Plain`, the one-byte null leaf, for a bool, text, bytes, a container, or a JSON document.
    The null leaf is as long as the leaf of a bool, of an empty text, and of empty bytes. So the length of a null of text or bytes shows only what the length of any value of the type shows.
    Before, `NULL_TYPE` was the `FixedType` of the typed null, and `None` meant the plain null.
    Change `const NULL_TYPE: Option<FixedType> = FixedType::plain(Width::I32);` to `const SEALED_NULL: SealedNull = ValueKind::Int32.sealed_null();`, and move it into an impl of `EncryptNull`. Change `const NULL_TYPE: Option<FixedType> = None;` to an impl of `EncryptNull` with no items: the default is `SealedNull::Plain`.
  - `ValueKind::sealed_null()` is new, and returns a `SealedNull`. `ValueKind::is_fixed_width()` is new: it is true for a bool and for each kind with a typed null.
  - `EncryptNull` is a new trait, and a supertrait of `Encrypt` and of `EncryptRef`. Its one item is `SEALED_NULL`. This crate implements it for `&T`, for every `T`, with the answer of `T`. So a borrow has no answer of its own. `None::<T>`, `&None::<T>`, `None::<&T>`, `Protected<Option<T>>`, and a lent `Option<T>` seal their `None` alike.
    Before, a type had two answers: `NULL_TYPE` in its impl of `Encrypt` for `T`, and `NULL_TYPE` in its impl of `Encrypt` for `&T`. `REF_NULL_TYPE` was the second, and a borrowed or protected `Option<T>` read it. A hand-written type could set only the first. Its borrowed `None` was then a one-byte null, and its owned `None` a typed null as long as a value.
    Every hand-written impl of `Encrypt` for an owned type compiled before with no other impl. It now needs an impl of `EncryptNull` for that type: `impl EncryptNull for Blob {}` for a type whose null is the null leaf. So does a type whose only impl is for its borrow. Remove each `NULL_TYPE` from an impl of `Encrypt` for `&T`. The constant is not a member of `Encrypt` any more. The borrow takes the answer of `T`.
  - A test checks the constant of each Rust type of this crate against the rule of its kind. Another checks that a sealed `None::<String>` is as long as a sealed `""`, and a sealed `None::<Vec<u8>>` as long as sealed empty bytes.
  - A null of a container is the one-byte null leaf. An empty sequence or map is a marker with an empty plaintext. So a sealed null of a container is one byte longer than a sealed empty container. The null of a JSON document is the null leaf too. It is one byte shorter than the shortest document.
  - `FromScalar::NULL_TYPE` does not change. The constant says which typed null a target reads as `None`.
  - A struct field of a `Protected` type that the stored map lacks is what the type in it gives. So a missing `Protected<Option<T>>` field is a protected `None`, as a missing `Option<T>` field is `None`. Before, `Protected<T>` refused every missing field with `DecodeError::MissingField`.
  - The wire format does not change, so every stored value still opens. One value is sealed with new bytes. A hand-written type with a typed null sealed its borrowed `None` as the one-byte null leaf. It now seals it as its typed null, so the bytes and the length of that `None` change. A hand-written type whose impl for `&T` set a typed null, and whose impl for `T` did not, changes the other way. Its borrowed `None` is now the one-byte null leaf, so it is shorter and shows that the value is absent. To keep the typed null, set `SEALED_NULL` to a typed answer on `T`. That changes the owned `None` too.

- **Breaking:** `output::NoCiphertext` is a unit struct with one value, `NoCiphertext`. The type was an empty enum.
  The type marks an encrypted value with no ciphertext of its own. An index that stores the whole value in its term gives such a value. A JSON document stored as a tree is an example. The tree is one term, with a ciphertext in each entry.
  - `Encrypted<NoCiphertext, TERMS, LABELS>` is read by a visitor of any leaf type, alone, in a `Map`, in a `Vec`, and inside an `UnderContext`. The reader gives the visitor the full path, the labels of each enclosing context, its own labels, and its terms. The reader does not call `OutputVisitor::ciphertext`. So one visitor reads a record with a sealed value and a value with no ciphertext. `NoCiphertext` does not implement `IntoLeaf`. The visitor traits have no new method.
  - It is still the leaf type of the visitor of an `EncryptedQuery`. No reader calls `ciphertext` for a query.
  - A visitor of a query wrote `fn ciphertext(self, leaf: NoCiphertext) -> Result<Self, E> { match leaf {} }`. That body no longer compiles, because the type has a value. Write `fn ciphertext(self, _: NoCiphertext) -> Result<Self, E> { Ok(self) }`. A visitor that matched on the value in any other way changes the same way.
  - Its definition moved beside `Ciphertext`. Its path, `recipher_aead::output::NoCiphertext`, does not change.
  - The docs of `Term` say what a term is: what an index gives for a plaintext. A term can have sealed parts. Nothing in this crate authenticates a term.

### Added

- The output of a query: `output::EncryptedQuery<TERMS>` and `output::NoCiphertext`. A query derives terms and seals no value, so its output is a path and a list of terms. `NoCiphertext` is the leaf type of that output, a unit struct. No reader calls `OutputVisitor::ciphertext` for a query. `EncryptedQuery` implements `Reader<NoCiphertext>` and `OutputsReader<NoCiphertext>`: the reader gives the path when it has a segment, then each term in order. A struct that is built from it implements `Transcode<NoCiphertext, EncryptedQuery<..>>`. `stack-encrypt` builds the query structs of EQL this way.
- `Vec<STORED>` implements `output::Transcode<LEAF, Vec<OUTPUT>>` when `STORED` implements `Transcode<LEAF, OUTPUT>`, and `output::IntoOutput<Vec<OUTPUT>>` when `STORED` implements `IntoOutput<OUTPUT>` (#2079). The visitor of the `Vec` reads a sequence only, and builds each element with the visitor of `STORED`, in order. The first element that is refused gives the error of the whole `Vec`, both ways. `stack-encrypt` builds a batch of stored structs through these impls. **Breaking:** a crate with its own `LEAF` type could implement `Transcode<LEAF, Vec<OUTPUT>>` for a `Vec` of a stored type before. That impl does not compile now, because it overlaps the new one. No crate in this repository has such an impl.
- Hidden items for the derive of a stored record in `stack-encrypt`: the trait `FieldOf<KEY>`, the `const fn` `field_key`, and the marker trait `NamedFields`. They give the type of a field of a struct by its name, when the program compiles. `KEY` is `field_key` of the name, the 64-bit FNV-1a (Fowler–Noll–Vo) hash of its bytes, because a trait takes no text as a parameter. `#[derive(Encrypt)]` writes one `FieldOf` impl for each named field, and one `NamedFields` impl for a struct with named fields. The constant `NamedFields::NAMES` lists the name of each field in the map, in the order of the struct. It lists a renamed field by its new name. It leaves out a skipped field. A stored record reads it, so a record that leaves out a field of its plaintext does not compile. The code that the derives write names these items, so they are public, and hidden from the docs. **Breaking:** a `pub` struct that derives `Encrypt` and not `Decrypt` fails with E0446 when a named field in the map has a private type. The `FieldOf` impl of the field names that type as a public associated type. Before, such a struct compiled. A struct that derives `Decrypt` too is not affected. No struct in this repository is affected. Make the field type `pub` inside a private module, or skip the field.
- `output::Passthrough<T>`: a value in the clear, as its own type, such as a `u64`. It is the typed output of a passthrough that states its plaintext. `new` makes one, `into_value` gives the value back, and `value` gives a reference to it. It derives `Debug`, `Clone`, `PartialEq`, and `Eq`, as the other shapes do. It is not encrypted, and nothing authenticates it.
  An entry of a map in a typed output, or an element of a sequence, can be one. The reader gives the value to `Visitor::passthrough` as it is, with no context. No frame is written or parsed. A record with a passthrough field of a `u64` has an `Entry<Passthrough<u64>>` for it.
  A `Passthrough<T>` alone is a whole output too, and implements `output::Reader`.
- `output::IntoOutput<OUTPUT>`: a stored type gives back the typed output that it was built from (#2079). `Transcode` builds a stored type from an output. `into_output` turns it back, so that the decryption of a declaration opens it. `into_output` requests no key. The error of the stored type refuses a stored encrypted component that is not a component of the output. The derive macros of `stack-encrypt-derive` implement it for a stored struct. Nothing that existed changes.
- The module `output`: the output of encryption as types, and the visitor traits that read it (#2206). An output is what an engine returns when it encrypts one declaration, such as a sealed email with its equality term and its tenant label. A program reads it with a visitor to build the stored form, such as an EQL value or a row. Nothing that existed changes. The tree `CipherText` and the struct `Term` stay as they are.
  - `Encrypted<CIPHERTEXT, TERMS, LABELS>` is one encrypted value: one ciphertext, with its labelled path, its terms, and its labels. The two lists are empty by default.
  - The ciphertext of an encrypted value is its sealed leaf. Its type can also record the type of its plaintext. `IntoLeaf` gives the leaf of a ciphertext, and its associated type `Leaf` is the one leaf type of that ciphertext. A visitor reads an `Encrypted` whose ciphertext implements `IntoLeaf`.
  - `Path` is the labelled path segments that a declaration states, such as `users` and `email`. Each segment is a `PathSegment`. A segment is not empty. It has no control character, and no whitespace at its start or end. `SegmentError::for_text` is the rule. A `const` item can call it. `PathSegment::from_static` checks a literal when the program compiles, in a `const` item. `PathSegment::from_text` and `Path::from_texts` check text read when the program runs. `PathError` says which text of a path is refused, and why. `Path::from_segments` takes segments that are already checked.
  - The trait `output::Label` is a kind of label, with a key and a value that a visitor serializes. The trait `output::Term` is a kind of term. The trait gives no name and no bytes of a term. `Term::downcast` gives a visitor the real type of a term when the visitor names the kind. A refusal of a term names its Rust type, from `std::any::type_name`. This crate names no kind. The trait `output::Term` is not at the crate root, because the struct `Term` is there.
  - A list of terms or labels can be a list of types: `HNil` and `HCons`, written with the macros `HList!` and `list!`. A list can also be a `Vec` of a `MaybeTerm` or `AnyLabel` type. Every `Term` is a `MaybeTerm`. Every `Label` is an `AnyLabel`. So a `Vec` of one kind is a list. So is a `Vec` of an enum of the kinds. `Concat` joins two lists. `Get` finds the one item of a type. A list with two items of that type does not compile at the call. A list with no item of that type does not compile either.
  - An item of a list of terms is a `Term` type, or an `Option` of one. The trait `output::MaybeTerm` covers both. An index that derives no term for some values has an `Option` in the list. A visitor is given the term of `Some`, and nothing for `None`.
  - A sequence is a `Vec`. A record is a `Map` of `Entry` values. `UnderContext` is a record or a sequence with the context that a declaration states on it once: its labels and its labelled path segments.
  - A developer implements `Visitor` for the stored form of a whole output, `OutputVisitor` for one encrypted value, and `EntryVisitor` for a record's fields. This crate implements `Reader`, `OutputsReader`, `SequenceReader`, and `MapReader`. Each trait takes the leaf type as its parameter, and never the type of a plaintext. So one visitor reads the fields of a record whose plaintexts have different types. The `OutputVisitor` of an encrypted value is given each part whole: the leaf of its ciphertext, the full path, each label, and each term. The labels and the path of each enclosing `UnderContext` come first, outermost first. A visitor has no method for an `UnderContext`. A visitor reads a list of types and a `Vec` with the same calls.
  - Each method of `Visitor` refuses with `UnsupportedShape` by default. A visitor names its own error type, and the refusal converts to it.
- `output::Ciphertext<T, LEAF>`: the sealed leaf of a typed output, with `T`, the type of its plaintext (#2207). An `Encrypted` of a typed output stores one as its ciphertext. A `Ciphertext` is one sealed leaf. A `CipherText` is a tree of them.
  - `Ciphertext::try_from(bytes)` reads stored bytes, and `Ciphertext::try_from_leaf(leaf)` takes a leaf that is read already. Each refuses a leaf that this build cannot read. When the leaf type can tell the length of the unsealed leaf, each also refuses a length that no value of `T` seals to. An `Option` also takes the plain null, one byte long. Neither reads the type of the plaintext, because the type is sealed: decryption checks it. `Ciphertext` implements `IntoLeaf`, so a visitor is given the leaf, without `T`. `T` must be an `AsValueKind` type.
  - The trait `output::SealedLeaf` is a sealed leaf that says how long it was before it was sealed, read without its key. `SealedLeaf::unsealed_len` returns `None` for a scheme whose sealed length does not give that length, such as a scheme that pads. The leaf type decides the structure of the sealed bytes and the cipher, so it implements the trait.
  - `ValueKind::fixed_leaf_len` is the length of the leaf that every value of a fixed-width kind, and its typed null, seals to. It is `None` for a kind of no fixed length.
- `output::Push`: a list of types, and the same list with one more item at its end (#2208). `push` adds the item. `pop` takes the last item off again. An engine that builds a list of terms from the inside of a declaration out adds each term with `push`. So the list is in the order of the declaration.
- `plaintext::AsValueKind` and `plaintext::StoredAs`: the Rust type of each `ValueKind`, and the type that a value is stored as (#2207). A declaration in `stack-encrypt` states its plaintext with them.
  - The types of `AsValueKind` are `bool`, each integer type but `u8`, `f32`, `f64`, `String`, `Vec<u8>`, `Date`, `Timestamp`, `Decimal`, and `Uuid`. An `Option` of each is one too. `AsValueKind::KIND` is the kind of a value of the type, such as `ValueKind::Int32` for `i32`. `AsValueKind::NULLABLE` is `true` for an `Option`. Only this crate implements `AsValueKind`.
  - The associated type `AsValueKind::Null` is `NeverNull`, or `MaybeNull` for an `Option`. `AsValueKind::Scalar` is the type without its `Option`. So code can compare two types by their kind and by their nulls when the program compiles.
  - Four kinds have no type. The scalar sources take no `u8` alone, so `uint8` has none. `array`, `object`, and `json` are not the kind of one scalar.
  - `StoredAs<S>` says that a value is stored as the scalar type `S`, such as `i64`. Its associated type `Null` is `NeverNull`, or `MaybeNull` for a value that can be null. A borrow is stored as its owned type. A `&str` is stored as a `String`. A `&[u8]`, a `[u8; N]`, and a `Bytes` are stored as a `Vec<u8>`. A `Protected` value is stored as the value inside it. An `Option` of a value that is never null can be null. A derived newtype is stored as the type inside it, through `Transparent`.
  - `S` is a parameter of the trait, so an integer or float literal with no suffix takes the type `S`. A declaration of an `i64` takes `7`.
  - A type with a hand-written `Scalar` or `FromScalar` impl implements `StoredAs` itself, to say which type it is stored as: `impl StoredAs<i16> for Celsius { type Null = NeverNull; }`. `Raw` has no impl, because its kind can change from one value to the next.
- `output::Transcode` and `output::Reader::transcode` build an output into a stored type that names its visitor (#2196). `output.transcode::<T>()` is `output.read(T::visitor())`.
  - `Transcode<LEAF, OUTPUT>` names the type of the output that the stored type is built from. An output of another type does not compile at the call of `transcode`. A list of terms in another order is another type. So is a ciphertext of another plaintext.
  - `output::DeserializeLabel` reads a label back from the form that a visitor stored its value in. It is the way back of `Label::value`. A value of another type is refused.
- `output::Tree`: an output whose shape is read when the code runs (#2210). An engine that encrypts a declaration read from JSON returns one. Nothing that existed changes.
  - Each variant is one of the typed shapes. `Value` is an `Encrypted`. `Sequence` is a `Vec` of trees. `Map` is the key and the tree of each field, in order. `UnderContext` has an `UnderContext` with a tree inside. `Passthrough` is the frame of a value in the clear.
  - Each value is a whole `Encrypted`, with its terms and its labels in a `Vec`.
  - A `Visitor` reads a tree with the same calls as a typed output. It is given the same full path and the same labels for each value. A tree inside a typed shape is read under the context of that shape.
- `Visitor::passthrough` takes a value in the clear (#2210). The value walks itself (`Encrypt`). The reader of a tree calls it for `Tree::Passthrough`, with the `PassthroughFrame`. The reader of a typed output calls it for an `output::Passthrough<T>`, with the `T`. A visitor that builds a `T` walks the value into the sink of `T`. Its default refuses with `UnsupportedShape`, as the other methods of `Visitor` do, so a visitor that implements none of it still compiles.
- `output::CiphertextOfKind<LEAF>`: a sealed leaf with the kind of its plaintext as a value, and whether it can be null (#2210). It is the ciphertext of an output whose types are read when the code runs, such as a `uint32` that can be null.
  - `try_from_leaf(leaf, kind)` takes the leaf of a value that is never null. `try_from_nullable_leaf(leaf, kind)` also takes a null. Each makes the checks of `Ciphertext::try_from_leaf` for a type of that kind, with the same code.
  - A `Ciphertext<T, LEAF>` converts to one with `From`, with no check. `into_typed::<T>()` turns one back into a `Ciphertext<T, LEAF>` when `T` states the same kind and the same nullness. It returns the ciphertext unchanged when `T` states another plaintext.
  - It implements `IntoLeaf`, so a visitor reads it as it reads a `Ciphertext`.
  - It implements `Clone`, `PartialEq`, and `Eq` when its leaf does, and so does `output::Ciphertext`. A host copies an output to store it twice, or compares two outputs.
- `plaintext::IntoSlot` and `plaintext::Slot`. An `IntoSlot` is a sink whose result goes into a `Slot` when the sink finishes. It forwards every call to the sink inside it.
  A container that has a place for each child uses it. A source drops what the sink of a child returns, so the child writes into that place instead. `&mut Option<T>` is a slot.
  A sequence, a map, or a subtree in the clear that an `IntoSlot` opens puts the result when it ends. A sink that fails puts nothing. A hand-written `Encrypt::visit` can still return an error of its own after its sink has put the result.
- `frame::OwnedFrameSink` and `frame::OwnedFrameContainer` have a type parameter for the error of the walk. Its default is `DecodeError`, so code that names them does not change. `OwnedFrameSink::new()` makes a sink.
  With `EncryptError<E>`, the sink keeps the frame of a value that an encrypting walk gives it. It refuses a value for the reasons that the encrypting sink gives, as a `FrameWriter` with that error does.
- `Seq<I>` makes an iterator a sequence: `Seq(rows.map(..))`. `Seq` takes a value that has `into_iter`. Each item is one element, in the order of the iterator. `Seq` is an `Encrypt` and an `EncryptSeq`, and nothing else. The walk of a `Seq` gives the elements that a `Vec` of the same items gives, so the stored form is the same (#2123).
  The walk opens the sequence with no length. The `size_hint` of an iterator can be wrong, and the frame writer refuses a wrong length.
  A `Seq` walks with `plaintext::visit_seq`, as a `Vec` does, so the two fail in the same way. When the walk fails, the walk still draws the items that are left, up to the first `None`. The walk gives each to a sink that discards it. So the owned scalars among them are wiped, as for a `Vec`.
  The walk ends at the first `None` of the iterator, as `collect` does. The walk draws no item that the iterator gives after that `None`.
  An iterator is still not a sequence on its own, so a `Vec<u8>`, an `Option`, and a map keep their shapes.
- A protected value has the shape of the value inside it. `Protected<T>`, `&Protected<T>`, `ProtectedRef<'_, T>`, and `&ProtectedRef<'_, T>` are an `EncryptMap` when `T` is a map, and an `EncryptSeq` when `T` is a sequence. The same four forms of an `Option` of a scalar are a `ScalarOrNull`. Each form was already a `Scalar` when `T` is one.
- A struct field of an `Option` type is `None` when the stored map has no entry for it (#2126). `Decrypt` has a hidden method, `missing_field`, that `#[derive(Decrypt)]` calls for each missing field. Its default refuses with `DecodeError::MissingField`, as the derive did for every missing field. The impl for `Option<T>` returns `None`. So the type of the field decides, and an alias or a full path of `Option` gets `None` too.
  Which entries a stored map has is not authenticated, so a missing entry is a matter of shape, not of tampering. A database query can select some of the columns of a row.
- `plaintext::Discard<E>`: a sink that takes every shape and keeps nothing. `E` is the error type of the walk. A sink that ignores a passthrough subtree hands one out.
- The encrypting sink writes a passthrough subtree to a frame in a buffer of its own, through the sink that its `passthrough` returns. `recipher-normalize` opens the same sink for its terms sink, through `shape::PassthroughSink` and `shape::Slot`. The `shape` module is hidden from the docs, and is not a stable interface.

- `CipherText::Label`: a label node of the ciphertext tree. A label is a part of a context that is safe to show, and it is kept beside what it is bound to.
  The node contains the frame of the label's value. The map key above the node says which label it is.
  A label is an entry of a map. Opening and walking a tree skip it, as they skip a term, and refuse one at the root or as an element of a sequence.
  Nothing in this crate writes a label or reads its value.

- `Unencryptable` has three more reasons: `UnknownKey`, `MissingKey`, and `NotAMap`. They are for a sink that takes a fixed set of keys, such as the fields of a record. The decode error already refuses the same three things.
  `Refusal::new(reason, location)` makes a refusal, so that a sink in another crate can give one.
- `decrypt::Nothing` and `decrypt::Never` have a type parameter for the error of the walk. Its default is `DecodeError`, so code that names `Nothing` or `Never<T>` does not change. A sink of another walk, such as a sink that encrypts, can now use them: `Nothing<EncryptError<E>>`.
  No sink in this crate gives the new reasons.
- `Unencryptable` has two more reasons. A sink that takes only a sequence gives `NotASequence` for a value of another shape. A sink that takes only one scalar or a null gives `NotAScalar` for a value of another shape. No sink in this crate gives either reason.
- `Unencryptable::WrongType` is a new reason. A sink that takes values of some types only gives it for a value of another type. A sink of order terms over integers is one: it takes no text. No sink in this crate gives the reason.
- `SourceError::downcast` gives the error that a `SourceError` wraps, owned, as the caller's own error type. When the wrapped error is of another type, it gives the `SourceError` back unchanged.
- `Unencryptable::Undefined` is a new reason. A sink that takes no undefined value gives it for a scalar of the logical type `Undefined`. A sink for a JSON document is one: JSON has no undefined value. No sink in this crate gives the reason.
- `Location::under`, `Refusal::under`, and `EncryptError::under` put one step in front of a location (#2157). A sink in another crate that hands out the sinks of a container's children uses them. It puts the step of each child in front of each refusal from that child.
  `EncryptError::under` changes a `Shape` refusal and a `Source` error. It returns a `Cipher` error as it is.
- `Refusal::into_location` moves the location out of a refusal, and `Vec::<Step>::from(location)` moves the steps out of a location. A sink in another crate uses them to take the location of a refusal without a copy.
- `SourceError` has a location: `SourceError::location` returns it, and `SourceError::under` puts a step in front of it. A sink teed beside another, such as an index that refuses a value, returns its error in a `SourceError`. So a record or a sequence can now say where that sink refused the value. A new `SourceError` has no steps. `SourceError::downcast` gives the location with the error.
- **Breaking:** `output::Visitor::passthrough` is generic over the value: `fn passthrough<VALUE>(self, value: VALUE) where VALUE: Encrypt`. It took a `PassthroughFrame`. So a typed output gives its value with no frame, and a tree gives its frame.
  Change an impl to the generic signature. A visitor that keeps the frame walks the value into the sink of an `OwnedFrame`: `value.visit(OwnedFrame::sink().checked())`.
- `TakesScalar::json_text` is new. It gives a sink a JSON document, as its JSON text. A sink that builds a JSON document reads the document, and not a string. The default calls `scalar` with no logical type, and writes the same bytes as before.
  `Either`, `IntoSlot`, `Tee`, and `Checked` pass the call on to the sink inside them.

### Wire format

- A timestamp is always sealed in nanoseconds.
  `leaf::write_leaf` and the encrypting sink convert a timestamp in seconds, milliseconds or microseconds to the same instant in nanoseconds, under the `TIMESTAMP` tag.
  A typed null of a timestamp in any unit is sealed as a nanosecond timestamp's null, so it is as long as a value.
  A leaf sealed in another unit by an earlier version still decrypts.
- Transport frames are unchanged: a frame keeps the unit it was given.

### Added

- **`CipherText::Term`**, a search term: bytes an index derived from a value.
  A term is not encrypted and not authenticated.
  It is an entry of a map. The new type `Term` contains its bytes. Its `Debug` output shows no bytes.
  - Sealing keeps a term where it is. `Node::seal` does not check the tree's shape.
  - Opening does not count a term as a sealed leaf.
    So `open_with` refuses a container that contains only terms and passthroughs as malformed.
  - `walk` leaves a term out: the sink is not given that entry, and a map's length counts only the other entries.
  - A term at the root or as an element of a sequence is refused as malformed.
  Code that matches every variant of `CipherText` needs an arm for `Term`.

- `ScalarTarget` (also `typed::ScalarTarget`): a trait for a decrypt target that is built from one scalar.
  `ScalarTarget` is the decrypt-side counterpart of `Scalar`.
  Code that decrypts exactly one leaf bounds its target on `ScalarTarget`, so a target that needs a sequence or a map does not compile.
  No one can implement `ScalarTarget` directly: a target has it when its sink implements `TakesScalar`.
  So every `FromScalar` type is a `ScalarTarget`, and a fieldless enum that derives `Decrypt` is one too.
  An `Option` of a `ScalarTarget`, a newtype that derives `Decrypt` over one, and `OwnedFrame` are also `ScalarTarget`s.
  So is a `Protected` of a scalar, or of an `Option` of a scalar.
  A `Vec<T>` other than `Vec<u8>`, a map, a derived struct with named fields, and a newtype of one of those are not `ScalarTarget`s.
  The compile error for a target that is not a `ScalarTarget` names the target, and says what a scalar target is.
  Nothing in this crate bounds on `ScalarTarget`, so no existing code changes.
- `TakesScalar` (also `typed::TakesScalar`): a trait for a sink that builds its value from one scalar.
  `ScalarSink`, `ScalarProtected`, and `OwnedFrameSink` implement it.
  `Optional`, `ProtectedOptional`, `Wrapped`, and `Wrap` implement it over a sink that implements it.
  A hand-written sink opts in with an empty impl.
  That impl makes the target of the sink a `ScalarTarget`.
- `plaintext::ValueKind`: what a value is, without the value, with the text name a schema spells it with (`"int32"`, `"timestamp"`, `"object"`, `"json"`, …).
  It covers every scalar, an array, an object and a JSON document.
  `ValueKind::Uuid` (`"uuid"`) is a UUID: `Logical::Uuid` over sixteen bytes. Its zero is sixteen zero bytes, its null is a typed null as long as a UUID leaf, and it holds only a UUID.
  It does not depend on the `uuid` feature, which gates only the conversions to and from `uuid::Uuid`.
  It differs from `Kind`, which is the physical storage of one scalar leaf alone.
  `ValueKind::of` gives the kind of a scalar (never `Json`: a document crosses as text or bytes), and `ValueKind::zero` a scalar of the kind.
  `ValueKind::holds` says whether a value of one kind is a value of a declared kind.
  `ValueKind::sealed_null` says how an absent value of the kind is sealed (`SealedNull`), so that it is as long as a present one.
  `ParseValueKindError` is the error from parsing a name.
- `leaf::sealed_null_type`, the type a typed null is sealed as.
- `frame::OwnedFrame` (also at the crate root): a `Buffer` that holds exactly one frame, wiped when it drops.
  It is for a value kept past the call that wrote it, and for what a ciphertext opens into.
  A value read only within a call is borrowed as a `Frame` instead.
  `OwnedFrame::of` writes any source as `to_frame` does, `from_buffer` keeps a `Buffer` a `FrameWriter` filled once `Frame::parse` accepts it, with no copy, and `null` and `typed_null` make a null.
  `frame` lends the frame as a `Frame`, and `into_buffer` hands the `Buffer` back.
  It is a source (`Encrypt`) that walks its bytes in place, and a decrypt target (`Decrypt`, through `frame::OwnedFrameSink`): a ciphertext opens into one buffer, its containers' children written in place, with no copy of any child.
  It has no `==`: compare two with `Frame`'s, which runs in constant time. `Debug` masks the bytes.
  `zeroize` wipes the bytes and leaves the plain null, so a zeroized frame is still one frame.
  No frame or sealed byte changes: an `OwnedFrame` holds the bytes `to_frame` writes.
- `Frame::kind`, `Frame::is_null` and `Frame::has_passthrough` read a frame in place, and `Frame::elements` lends a sequence's elements as `Frame`s, in order, through `frame::Elements`, with no copy.
  An element keeps the bytes it has in the sequence, so a typed null stays a typed null.
- `FrameWriter`, `FrameSeq` and `FrameMap` take a second type parameter, the error they report, which defaults to `FrameWriteError`.
  Code that names `FrameWriter<'_>` is unchanged.
  The decrypt sink of `OwnedFrame` writes through them, reporting `DecodeError`.
- `DecodeError` implements `From<FrameWriteError>`: a scalar its logical type does not admit is `DecodeError::Expected`, a source's failure is `DecodeError::Source`, and any other refusal is `DecodeError::Source` with the writer's error as its source.

### Removed

- The deprecated names `Aad` and `AadPiece`. Use `Context` and `ContextPiece`.
- The AES-256-GCM cipher and the leaf layout are no longer in this crate.
  They moved to `stack-encrypt`, where they are private.
  These items of 0.10.0 are removed: `LocalCipherText`, `CipherTextBuilder`, `WIRE_VERSION`, `Nonce`, `NonceGenerator`, and `RandomNonceGenerator`.
  The crate no longer depends on `bytes` or `vitaminc-random`.
  A leaf is the same bytes as before.
- These items of 0.10.0 are removed too.
  - `AsyncCipher`, `encrypt_async`, `decrypt_async`, and `decrypt_into_async`. A cipher seals and opens one leaf through `Cipher`.
  - `seal::seal_all`, `seal::open_all`, `Pending`, `Opened`, `SealError`, `LeafCount`, and `decrypt_to_frame`. `Node::seal` and `seal::open_with` take a closure that seals or opens one leaf.
  - `ContextTag`, `LeafTypeAad`, and the `hlist` module.

### Security

- `plaintext::visit_seq` wipes the owned items that a failed walk did not reach (#2123).
  When the walk fails, the walk gives every item that is left, up to the first `None`, to a sink that discards it. The item that was drawn for a refused element goes there too.
  Before, `visit_seq` stopped at the first error, and the items that were left dropped with no walk. So an owned `String` among them was freed without a wipe.
  The walk now draws every item up to the first `None`, also when it fails. An iterator with side effects, such as one that reads rows, runs to its end.
  A walk that ends well is the same as before. `Vec<T>`, `&Vec<T>`, `&[T]`, and `Seq` all walk with `visit_seq`, so each of them fails in the same way.
- A failed walk of `plaintext::visit_map`, `HashMap`, or `BTreeMap` wipes each owned value that is left.
  When the walk fails, the walk gives every value that is left to a sink that discards it. The value that was drawn for a refused entry goes there too.
  Before, the walk stopped at the first error, and the values that were left dropped with no walk. So an owned `String` among them was freed without a wipe.
  That was so when the sink refused the map or an entry, and when the walk of a value failed. A sink refuses a map that nests too deep, for example.
  The owned `HashMap` and `BTreeMap` now walk as `visit_map` does. So a map fails in the same way as a sequence. A walk that ends well is the same as before.
  A key is not wiped, as before: a key is stored in the clear.
- `plaintext::SourceError` prints `SourceError(..)` in `Debug`, and none of the error it wraps.
  The wrapped error comes from the caller's code, and its text can include the value that failed.
  Before, `Debug` printed that text, so `{:?}`, a log line, or a panic from `unwrap` could print the value.
  The errors that contain a `SourceError` now print the same placeholder in `Debug`: `EncryptError::Source`, `DecodeError::Source`, and `FrameWriteError::Source`.
  `Display`, `inner`, and `source()` are unchanged, so a caller that needs the text still gets it.

## [0.10.0] - 2026-11-19

### Wire format

- Sealed leaves and frames are written the same way as in 0.9.1.
  The supported range of dates and timestamps is narrower.
  The range is now years -9999 to 9999.
  Version 0.9.1 allowed years -262143 to 262142.
  The exact limits are the limits of the `jiff` crate:

  - dates from `-009999-01-01` to `9999-12-31`
  - timestamps from `-009999-01-02T01:59:59Z` to `9999-12-30T22:00:00.999999999Z`

- Version 0.10.0 decrypts every value that version 0.9.1 encrypted, except a date or timestamp outside the new range.
  A leaf like that still passes authentication.
  The reader then refuses it as an invalid scalar.
  Version 0.9.1 decrypts every value that version 0.10.0 encrypts.
- Encryption now refuses a date or timestamp outside the new range.
  Every binding uses the same range, so a value that one binding encrypts, every binding can decrypt.

### Breaking

- **Breaking:** dates and timestamps now come from the `jiff` crate, not `chrono`.
  RUSTSEC-2026-0543 marks `chrono` as unmaintained.
  To upgrade:

  - Enable the `jiff` feature in place of the `chrono` feature.
  - Encrypt and decrypt `jiff::civil::Date` in place of `chrono::NaiveDate`.
  - Encrypt and decrypt `jiff::Timestamp` in place of `chrono::DateTime<Utc>`.
  - Use the `plaintext::kinds::jiff` module in place of `plaintext::kinds::chrono`.

- **Breaking:** `Timestamp::new` now takes a `jiff::Timestamp`, and returns `Result<Timestamp, OutOfRange>`.
  `Timestamp::to_datetime` is renamed `to_jiff`, and returns a `jiff::Timestamp`.
  `jiff` has no leap seconds, so the `LeapSecond` error is removed.
  `OutOfRange` replaces it.
  `jiff` 1.0.0 can create an instant up to one second before its own minimum, when it parses text with a UTC offset.
  `Timestamp::new` refuses that instant, so a `Timestamp` still always encrypts.
  Encrypting a `jiff::Timestamp` directly refuses it as well.
- **Breaking:** `Sink::passthrough` now takes a reference, `&P`, where `P: ?Sized + EncryptRef`.
  In 0.9.1, it took `P` by value, where `P: Encrypt + Clone`.
  If you implement `Sink`, walk the passthrough value with `visit_ref`.
  If you call `passthrough`, pass a reference.
  A passthrough type no longer needs to implement `Clone`.
- **Breaking:** remove the bound `'a: 'r` from any `impl Encrypt for &'r Foo<'a>` that you wrote by hand.
  With that bound, the compiler cannot encrypt a `Foo` inside a `Vec`, `Option`, or map, unless `'a` is `'static`.

### Features

- The new `EncryptRef` trait lets generic code encrypt a value that it only borrows, without copying the value.
  Every type whose borrow implements `Encrypt` also implements `EncryptRef`.
  Bound a type parameter `T` on `EncryptRef` to accept a `&T`.
  In 0.9.1, the bound `for<'a> &'a T: Encrypt` failed to compile with error E0275, an overflow in the trait solver, when the compiler still had to infer `T`.
  So a caller that held a borrow had to clone the value.
- `EncryptRef::lend` returns the new `Lent` type, a borrowed value that you can encrypt.
  A `Vec`, `Option`, or derived struct of `Lent` values encrypts the same way as the values they borrow.
- The new `Date`, `Decimal`, and `Uuid` types protect a date, a decimal, and a UUID, as `Timestamp` protects an instant.
  The `jiff`, `rust_decimal`, and `uuid` features enable them.
  Each type:

  - wipes its value when it is dropped
  - hides its value in `Debug` output
  - compares in constant time
  - does not implement `Copy` or `Clone`

  Each type encrypts to the same leaf as the type it wraps.
  So you can change a field to the new type without changing its ciphertext.
  Creating one from `jiff::civil::Date`, `rust_decimal::Decimal`, or `uuid::Uuid` cannot fail.

- The new `Decimal` type keeps its scale, so `1.50` stays `1.50`.
  Two `Decimal` values compare by value, as `rust_decimal` compares them: `1.5` equals `1.50`.
  The comparison uses no division instruction.
  On wasm32, and in builds without optimisation, the time a division takes can depend on the values it divides.

### Performance

- Encrypting a passthrough field no longer copies its frame a second time.

## [0.9.1] - 2026-11-06

### Wire format

- Sealed leaves and frames are the same as in 0.9.0.
  Version 0.9.1 decrypts data that version 0.9.0 encrypted, and the other way round.

### Features

- You can now encrypt the bytes in a `vitaminc_protected::Buffer` without reading them first.
  A `Buffer` lends a `ProtectedRef<[u8]>`. That borrow seals as a byte leaf.
  A `Protected<Vec<u8>>` or `Protected<[u8; N]>` reaches the same leaf through the new `ProtectedRef::as_deref` and `ProtectedRef::as_ref_of` methods.
  The 0.9.1 changelog for `vitaminc-protected` has the details.

## [0.9.0] - 2026-11-04

### Wire format

- Sealed leaves and frames are the same as in 0.8.1.
  Version 0.9.0 decrypts data that version 0.8.1 encrypted, and the other way round.

### Breaking

- **Breaking:** `to_frame` and `decrypt_to_frame` now return a `vitaminc_protected::Buffer`, not `Protected<Vec<u8>>`.
  `FrameWriter::new` now takes `&mut Buffer`, not `&mut Vec<u8>`.
  To read the bytes in a `Buffer`, call `Controlled::risky_ref`.
  To take the `Vec<u8>` out of it, call `Controlled::risky_unwrap`.
- **Breaking:** when you lend a `&str` or `Cow<str>` through `as_protected_ref()`, you now need to name the target type.
  Name `str` to seal the string as text, or `[u8]` to seal the string as bytes.
  In 0.8.1, a string could be sealed as bytes by mistake, and then fail to decrypt as a `String`.
  The 0.9.0 changelog for `vitaminc-protected` has the details.
- **Breaking:** the crate now needs Rust 1.89 or later.
  Version 0.8.1 needed Rust 1.88.

### Features

- The new `Scalar` trait marks an `Encrypt` source that seals as exactly one leaf.
  Generic code can require `Scalar` to accept only single values, and the compiler checks the requirement.
  A bound on `DEPTH` cannot do this, because stable Rust cannot bound a generic type on a constant.
  These types implement `Scalar`:

  - every built-in leaf type except `u8`
  - the borrowed, `Protected`, and `ProtectedRef` forms of those types
  - `Timestamp`
  - the chrono, `rust_decimal`, and uuid types, behind their features

  `Option<T>` does not implement `Scalar`, because a caller that asks for a scalar expects a value to be present.
  You can implement `Scalar` for your own type that wraps one leaf.
  The function `depth::is_scalar` checks a `DEPTH` value at compile time.
- You can now encrypt a `ProtectedRef` or a `&ProtectedRef` directly.
  The value seals exactly as the `&Protected` it borrows from.
  A derived struct can now contain `ProtectedRef` fields.

### Fixes

- In debug builds, writing a leaf into a `Vec<u8>` without enough spare capacity now panics.
  A `Vec` that grows frees its old memory without wiping it.
  The old memory contains plaintext.
  To avoid the panic, size the `Vec` with `leaf::max_len` before you write to it.
  Release builds do not run this check.
- Two code paths no longer leave plaintext in memory that is not wiped:

  - The check for a repeated map key now reads the key where it lies in the frame.
    In 0.8.1, the check copied the key out, and freed the copy without wiping it.
  - The `Int` and `TimeUnit` helpers are now inlined into their callers.
    Callers in other crates, such as `vitaminc-normalize`, no longer receive plaintext through a stack slot that is not wiped.

### Performance

- The frame validator no longer allocates a hash set for an object with 16 keys or fewer.
  Measurements for this change showed record reads 18% faster in the storage format.
  Record reads in the transport format were 23% faster.
- Frame writers now wipe outgrown buffers 16 bytes at a time, not 1 byte at a time.

### What is not authenticated

- Encryption does not authenticate which entries a map contains.
  Encryption also does not authenticate the order or length of a sequence.
  Architecture decision record (ADR) 0002 records this design decision.
  The behavior is the same as in 0.8.1.
  If an entry is removed from a map, the remaining leaves still decrypt.
  If the decrypt target needs the missing entry, the target reports a shape mismatch, not an authentication failure.
  Each leaf is still bound to its context, key, role, type, and wire version.
  An empty map or sequence is sealed as an authenticated marker.
  A container with entries can lose some of them.
  If every entry is removed, decryption fails.

## [0.8.1] - 2026-10-26

### Features

- `tags::STORAGE_SOME` (`0xF5`) and `tags::STORAGE_MAP` (`0xF6`) name the two bytes the storage profile in `vitaminc-aead-frame` uses. Neither is a leaf or frame tag: `Frame::parse` refuses both, as it did in 0.8.0, and no sealed leaf or frame changes.

## [0.8.0] - 2026-10-21

Ciphertexts written by 0.7 still decrypt: the one-byte null it wrote for a `None` opens as `None` as before. The reverse does not hold. A `None` of a fixed-width type now seals as a new kind of leaf, which a 0.7 reader refuses, so upgrade readers before writers.

### Breaking

- **Breaking:** A `None` of a fixed-width type (an integer, a float, a date, a timestamp, a decimal, a uuid) seals as a typed null, padded to the length of a `Some` of the type. AES-GCM keeps the plaintext's length, and a one-byte null stood in for a value of up to seventeen, so anyone holding the ciphertexts could list the absent rows of a column without a key. A typed null is the new `TYPED_NULL` tag, the header a value of the type starts with, then zero padding; it opens only as `None` of an `Option` of a type that reads values of that type, so a widened field (`u32` to `u64`, `f32` to `f64`) reads its old `None`s as it reads its old values, and any other target refuses it as the wrong kind. A `None` of a bool, text or bytes still seals as the one-byte null, since those types have no fixed length to pad to.
- **Breaking:** `Sink` has a new required method, `typed_null`. A sink that only needs to know a value is absent treats it as a null. A sink that forwards to other sinks must forward it as it is, or the padding is lost and absent values show again.
- **Breaking:** `Encrypt` gains a `FIXED` constant, the type's fixed width if it has one, and `Decrypt` gains `reads_null`, which says whether an `Option` of the type reads a given typed null as `None`. Both have defaults, so existing impls compile. A hand-written scalar type sets `FromScalar::FIXED` only if it refuses zero, such as a fieldless enum with no variant at zero, so that its own `None` reads back.

### Not guaranteed

- Padding belongs to the sealed leaf, not to a frame. A frame is never sealed, so every frame this crate writes (`decrypt_to_frame`, `to_frame`, a passthrough subtree) carries the plain one-byte null, and a frame a host sends may carry either.

## [0.7.0] - 2026-10-20

## [0.6.1] - 2026-10-18

### Features

- `FrameWriter::at_depth` and `FrameWriter::depth`, for writing a subtree to a buffer of its own while `MAX_DEPTH` still counts from the top of the document.

## [0.6.0] - 2026-10-17

### Breaking

- **Breaking:** the crate now declares a minimum supported Rust version of 1.88. 0.5.1 declared none.
- **Breaking:** the encryption data model is replaced (ADR 0001). A type now describes itself once, by walking into a sink, and a cipher only seals and opens single leaves. For a caller upgrading from 0.5.1:
  - `Encrypt` keeps its name but is a new trait: `fn visit<S: Sink>(self, sink: S)` instead of `encrypt_with_aad(self, cipher, aad)`. Implement it for both `T` and `&T` (the derive does this for you). `Protected<T>` walks the value by reference and never moves it out.
  - `Decrypt<'c>` becomes `Decrypt` with no lifetime: it names a `Sink` that builds the type (`type Sink; fn sink()`). Single-scalar types implement `FromScalar` instead.
  - `Decipher`, `DecipherVisitor`, `SeqAccess`, `MapAccess`, `SeqCipher`, `MapCipher`, `Element` and `Passthrough` are removed. The old `Cipher` trait (eight methods with sequence and map sub-ciphers) becomes `Cipher` with `seal` and `open` over one leaf, plus `AsyncCipher` for a cipher that has to be awaited. Container rules (entry and element AAD, empty markers, duplicate keys) now live once in the crate, not in each cipher.
  - Call the free functions instead of trait methods: `encrypt(value, &cipher, aad)` and `decrypt::<T, _, _>(&cipher, node, aad)`, with `encrypt_async` and `decrypt_async` for an `AsyncCipher`, and `decrypt_into` to decrypt into any sink. Failures are `EncryptError` and `DecryptError` instead of `Unspecified`. A cipher's own failure comes back as `DecryptError::Cipher`, so a key service outage is not reported as tampering.
  - `CipherText::None` is removed: `None` encrypts as a null leaf, the same as a host `null`. A passthrough payload is now a `PassthroughFrame`, not a `Box<dyn Any + Send>`.
  - `ContextTag` no longer implements `Encrypt`. Use its `encrypt`, `encrypt_with_aad`, `decrypt` and `decrypt_with_aad` methods, or their `_async` forms. The AAD it binds is unchanged.
  - `Equatable<T>` is no longer a source or a target.
- **Breaking:** leaves are now sealed as wire version 2, and every leaf's plaintext starts with a type tag. 0.6.0 ciphertext does not decrypt under 0.5.x. A 0.5 leaf (version 1) is refused by default, not misread. What you can still open depends on how it was written:
  - Written through 0.5's `Encrypt` trait or derive: those leaves hold raw, untagged bytes and do not open under 0.6.0. Decrypt the data with 0.5 and encrypt it again with 0.6.
  - Written through the tagged 0.5 `Value` path (`vitaminc-aead-value`, `vitaminc-aead-napi` and the Go binding): those leaves open through `vitaminc-encrypt`'s `Aes256Cipher::opening_version_1`.

### Security

- Opening a leaf now wipes the working buffer when the cipher refuses it. A backend decrypts in place and checks the tag afterwards, so in 0.5.x a genuine ciphertext with a tampered tag left its plaintext in freed memory.

### Features

- More scalar types encrypt and decrypt: `bool`, every integer width except `u8` (8, 16, 32, 64 and 128 bits, signed and unsigned), `f32` and `f64`. Behind the new `chrono`, `rust_decimal` and `uuid` features: `NaiveDate`, `DateTime<Utc>`, `Decimal` and `Uuid`. A scalar is a physical kind (`Physical`, `Kind`) plus an optional logical type (`Logical`, `KnownLogical`) that says what it means. `u8` is left out so that `Vec<u8>` and `[u8; N]` stay byte strings.
- A logical type this build does not know is carried through encryption and decryption unchanged (`Logical::Unknown`).
- `Timestamp`, behind `chrono`: a UTC instant that cannot be a leap second, so a field of this type always encrypts. It encrypts to the same leaf as `DateTime<Utc>`. Its equality is constant time and it is wiped on drop.
- `#[derive(Encrypt, Decrypt)]` supports fieldless enums, `#[aead(skip)]`, `#[aead(take)]` and `#[aead(recursive)]`, and refuses at compile time a type nested too deep to encrypt.
- `EncryptError::Shape` says why a value was refused (`Unencryptable`) and where (`Refusal::path`). A value that could not be decrypted back, such as one nested deeper than `MAX_DEPTH`, is refused at encryption. `Display` shows only the reason, and `Debug` masks map keys.
- `Tee` feeds one walk to two sinks, for example to encrypt and compute index terms in one pass. The shape rules are public in `vitaminc_aead::shape`, so another sink refuses exactly what encryption refuses.
- Decrypt into `Protected<T>` containers (`Protected<Vec<T>>`, `Protected<Option<T>>` and nested forms) through `DecryptProtected`. A failure part way wipes what was already decoded.
- `AsyncCipher::seal_many` and `open_many` seal or open every leaf of a document in one call, for a key service with a batch API. A document with no leaves makes no cipher call.
- `Frame`, `FrameWriter` and `to_frame` carry a value as transport bytes, for host-language bindings.
- `LeafTypeAad`, moved here from `vitaminc-aead-value`, binds a column's expected physical kind and logical type into the AAD, under the domain `vitaminc/aead/leaf-type/v2`. Build it with `LeafTypeAad::physical`, `logical` or `unknown`. A ciphertext bound with 0.5's `vitaminc_aead_value::LeafTypeAad` does not open under it. The binding is opt-in, and it is a declaration both ends make: nothing checks it against the value being sealed.
- The new plaintext types (`Physical`, `Int`, `Float`, `Raw`, `Bytes`, `Frame`, `Timestamp`) and `ContextTag` redact their value in `Debug`. `Physical`, `Int`, `Float`, `Frame` and `Timestamp` compare in constant time.

### Documentation

- A sequence's order and length are not authenticated. Each element is bound to its sequence, not to its index, so elements can be reordered or dropped without a cipher failure. This was also true in 0.5. Put them in a map or in the AAD if you need that.

## [0.5.1] - 2026-10-05

## [0.5.0] - 2026-09-20

### Breaking

- **Breaking:** one canonical context encoding shared by AAD and PRF derivations

### Documentation

- show the typed context in the Element example, not the raw-byte escape hatch

## [0.4.0] - 2026-09-12

### Breaking

- **Breaking:** Context display now renders unit as `()` and an empty list as `None`. ([#338](https://github.com/cipherstash/vitaminc/pull/338))

### Features

- Runtime `AadPiece` contexts now support PRF derivation and `NonEmpty`, matching equivalent Rust contexts. Existing ciphertexts remain compatible. ([#338](https://github.com/cipherstash/vitaminc/pull/338))

## [0.3.0] - 2026-09-07

### Breaking

- **Breaking:** rename `IsEmpty` to `MaybeEmpty`

### Features

- `NonEmpty::with` and `From<integer>` for `NonEmpty`
- a context exposes its parts as an `AadPiece` tree, not only its bytes
- `ContextTag` hands its cipher the context's parts at no extra cost

## [0.2.0] - 2026-09-03

### Breaking

- **Breaking:** Ciphertexts written by 0.2.0-pre.1 do not decrypt with this release. Every leaf now begins with an authenticated wire-version byte, container shape, map keys and empty composites are authenticated, and several AAD encodings changed. Re-encrypt prerelease data; there is no migration path.
- **Breaking:** Decryption now takes the same AAD the encrypt side was given — the decrypt path mirrors encrypt, so callers that supplied AAD when encrypting must supply it again to decrypt.
- **Breaking:** The ciphertext container is now the generic `CipherText<Leaf, P>` (`AesCipherText` is an alias) and ciphers carry a `Passthrough` associated type; code that matched on the old container or used `T: Any` passthrough needs updating.
- **Breaking:** Map keys are authenticated, may be derived at runtime, and duplicates are rejected on both encrypt and decrypt.
- **Breaking:** Composite AAD is captured once at sub-cipher construction, closing bypasses where absence markers and passthrough entries escaped authentication; static nested map entries now bind their outer key.

### Features

- Derive `Encrypt`/`Decrypt` on structs (via `vitaminc-aead-derive`), including `#[aead(passthrough)]` to store chosen fields in the clear — passthrough values are unencrypted and **not authenticated**.
- `ContextTag` returns on the revised `Cipher`/`Decipher` traits, with `context`, `decrypt` and `decrypt_with_aad` helpers.
- Self-describing decryption: `decrypt_any` plus a typed passthrough channel re-homes unencrypted subtrees without knowing the plaintext type up front.
- `Element` wrapper for row-at-a-time sequence access — element order is a caller obligation, not an authenticated fact.
- Contexts must be non-empty, checked once at construction (`NonEmpty`); `Equatable` values encrypt directly; `Aad::for_leaf_type` binds the expected plaintext type on the decrypt side.

### Fixes

- Hostile input can no longer force quadratic scans or eager allocations during decode.
- A decipher without a passthrough channel now inherits a refusal instead of accepting values it cannot represent.

### Documentation

- The `#[aead(...)]` attribute reference is written once and inlined everywhere it applies; intra-doc links are fixed and gated in CI.


### Documentation

- rewrite READMEs for revised Cipher/Decipher traits
- rustdoc public items and link TODOs to tracking issues

### Features

- revised Cipher/Decipher traits with visitor pattern
- add encrypt_some/encrypt_none/passthrough
- add HList-based static cipher shape behind `hlist` feature

### Fixes

- enforce MapCipher key→value pairing; route u32 via array path
- address #175 review on the hlist static cipher

### Refactoring

- address PR #148 review feedback
- thread Protected<T> through cipher boundary
- thread Protected<T> through the hlist Cipher boundary

### Style

- cargo fmt


### Features

- add IntoAad impls for [u8; N] and &[u8; N]

### Testing

- assert None IntoAad produces PAE zero-piece encoding


### Documentation

- update doctests to show vitaminc::* import paths


### Fixes

- update codebase for rand 0.9 breaking changes

### Miscellaneous

- bump quickcheck from 1.0.3 to 1.1.0
- release v0.1.0-pre4.1


### Fixes

- update codebase for rand 0.9 breaking changes

### Miscellaneous

- bump quickcheck from 1.0.3 to 1.1.0

### Added

- `Encrypt` and `Decrypt` traits with lifetime at the trait level (`Encrypt<'a>`)
  to support borrowed AAD like `&str` without higher-ranked trait bounds.
- `ContextTag` for binding AAD to plaintext values at the type level, with
  `refine()` for building hierarchical context.
- `ContextTag::decrypt` and `ContextTag::decrypt_with_aad` for symmetric
  decryption without exposing internal AAD encoding details.
- PAE (Pre-Authentication Encoding) for compound AAD types, preventing
  canonicalization attacks where different AAD components could produce
  identical byte strings.

### Changed

- **Breaking:** Tuple `(A, B)` AAD is now PAE-encoded instead of naively
  concatenated. Existing ciphertexts encrypted with tuple AAD will not decrypt.
- **Breaking:** `Option<T>` AAD is now domain-separated using PAE.
  `None` encodes as `PAE([])` and `Some(v)` encodes as `PAE([v])`, making them
  distinct from each other, from `()`, and from bare values. Existing
  ciphertexts encrypted with `Option<T>` AAD will not decrypt.
- **Breaking:** `ContextTag` fields `inner` and `aad` are now private.
  Use `ContextTag::new()` to construct values.

### Removed

- **Breaking:** `Extend<u8>` impl for `Aad`. This prevented bypassing PAE
  encoding by manually extending AAD with raw bytes.
