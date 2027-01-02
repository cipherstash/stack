//! A plaintext becomes encrypted.
//!
//! A [`Declaration`] says how one value is encrypted, and how it is
//! decrypted. To encrypt, a declaration has two steps ([`EncryptFold`]):
//!
//! 1. **A sink.** The value is walked into it once. The sink stages what
//!    the declaration needs, such as the plaintext to seal. Nothing is
//!    sealed. The sink has no context.
//! 2. **A fold.** [`fold_encrypt`](EncryptFold::fold_encrypt) takes
//!    what the walk staged, the cipher, and the
//!    [`OuterContext`](crate::context::OuterContext). That is the
//!    accumulator of the fold: the components of the context that the adapters
//!    outside the declaration have added. The fold
//!    makes the key requests, and returns a [`Pending`](crate::Pending). When
//!    the `Pending` is awaited, the keys are requested. The staged value
//!    is then sealed into the outputs.
//!
//! An operation starts a declaration. An adapter takes a declaration and
//! returns another one.
//!
//! | Operation | What it writes |
//! |---|---|
//! | [`ciphertext()`] | One output under `c`: the sealed value, one scalar or a null |
//! | [`passthrough()`] | One output under `passthrough`: the value in the clear, not authenticated |
//! | [`sequence()`] | A sequence: what the declaration inside writes, for each element |
//! | [`record()`] | A map: what each field's declaration writes, under the field's name |
//! | [`equality()`] | One output under `eq`: the equality term of the value. See [An index](#an-index) |
//! | [`ore::<T>()`](ore()), [`ope::<T>()`](ope()), [`ore_block::<T>()`](ore_block()) | One output under `ore`, `ope`, or `ore_block`: the order term of the value, as a `T`. None for a null. See [An index](#an-index) |
//! | [`matching()`] | One output under `match`: the match terms of text. None for a null. See [The match index](#the-match-index) |
//! | [`json_tree()`] | One output under `json`: the whole stored JSON tree. None for an absent value. See [A JSON tree](#a-json-tree) |
//!
//! A [`ciphertext()`] and a [`json_tree()`] also write one node for each
//! [label](crate::context::label()) of their context, after their own
//! output:
//!
//! | Label | Output key | The node |
//! |---|---|---|
//! | A path, with every segment labelled | `path` | The list of the segments, in the clear |
//! | A labelled [`TenantId`](crate::context::TenantId) | `tenant_id` | The value, in the clear |
//! | A labelled [`UniqueId`](crate::context::UniqueId) | `unique_id` | The value, in the clear |
//!
//! Each adapter returns a small struct. That struct is a declaration too,
//! as an adapter of [`Iterator`] is an iterator.
//!
//! | Adapter | Struct | What it changes |
//! |---|---|---|
//! | [`a.path(path)`](Declaration::path) | [`Path`] | `path` is the next component of the context of `a` |
//! | [`a.partition(tenant)`](Declaration::partition) | [`Partition`] | `tenant` is the next component of the context of `a` |
//! | [`a.bind(id)`](Declaration::bind) | [`Bind`] | `id` is the next component of the context of the ciphertext of `a`. A term is never derived under it |
//! | [`a.index(i)`](Declaration::index) | [`Indexed`] | The term of the index `i`, beside the ciphertext of `a`, from the same walk. Each path and partition after it is a component of both. A bind after it is a component of the ciphertext only |
//!
//! A [`record()`] and a [`sequence()`] contain other declarations. A
//! record has one declaration for each field. A `sequence()` has one
//! declaration for every element.
//!
//! # An index
//!
//! A ciphertext cannot be searched. An index derives a term of the value,
//! and the database compares terms. [`index`](Declaration::index) puts the
//! term of an index beside a ciphertext.
//!
//! | Index | Output key | The operators it answers | Its term |
//! |---|---|---|---|
//! | [`equality()`] | `eq` | `op::Eq` | [`Equality`](crate::target::Equality): two equal values under one context have one term |
//! | [`ore::<T>()`](ore()) | `ore` | `op::Lt`, `op::Lte`, `op::Gt`, `op::Gte`, and `op::Between`. And `op::Eq` when `T` is not text | [`Ore`](crate::Ore), of a `T` |
//! | [`ope::<T>()`](ope()) | `ope` | The same as `ore()` | [`Ope`](crate::Ope), of a `T` |
//! | [`ore_block::<T>()`](ore_block()) | `ore_block` | The same as `ore()` | [`OreBlock`](crate::OreBlock), of a `T` |
//! | [`matching()`] | `match` | `op::Matches` | [`MatchIndex`], or [`MatchIndexUnder`] after [`under`](MatchIndex::under): a filter of the tokens of the text |
//!
//! The docs of each index type say what its term reveals.
//!
//! A declaration takes one order index at most. An order index of every
//! type except text answers `op::Eq` too. So it takes no equality index
//! beside it. An order index of text, `ore::<String>()`, does not answer
//! `op::Eq`. The equality index can go beside it.
//!
//! The match index takes text. It can go beside the equality index, and
//! beside an order index of text.
//!
//! The index goes on [`ciphertext()`], before the path. The value is walked
//! once, into the ciphertext and into the index. Each path and each
//! partition after the index is a component of both. A bind after the
//! index is a component of the ciphertext only. So the term is derived
//! under the paths and the partitions, and never under the bind.
//!
//! One declaration serves three calls:
//!
//! | Call | What it gives |
//! |---|---|
//! | [`encrypt`](EncryptionDeclaration::encrypt) | `c`, then the term under `eq`. When the path is a [label](crate::context::label()), the `path` node is after `c` |
//! | [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt) | The value. The term is not read, so a value with no term decrypts |
//! | [`query::<op::Eq>()`](Declaration::query) | A declaration of the term that a query for `op::Eq` sends. Its output is the term under `eq`. The label nodes of the stored value come first: `path` when the path is a label, then each labelled partition. A query has no bind, so it has no node for a labelled bind, such as `unique_id` |
//! | [`query::<op::Between>()`](Declaration::query) | The same, for a range. It takes the two bounds as a pair, `(low, high)`. Its output is a sequence of two terms under the key of the order index: the low bound, then the high bound |
//! | [`query::<op::Matches>()`](Declaration::query) | The same, for a search of text. Its output is a filter under `match`. [`with_result_verifier`](EncryptCall::with_result_verifier) also gives a [`MatchVerifier`](crate::index::MatchVerifier) to check each row |
//!
//! ```
//! use stack_encrypt::context::{given, TenantId, UniqueId};
//! use stack_encrypt::decrypt::DecryptionDeclaration as _;
//! use stack_encrypt::encrypt::{
//!     ciphertext, equality, Declaration as _, EncryptionDeclaration as _,
//! };
//! use stack_encrypt::{op, segment, CipherText, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//!
//! // The term is under `((users, email), (tenant_id, tenant))`. The
//! // ciphertext is under that context and `(unique_id, id)`.
//! let email = ciphertext()
//!     .index(equality())
//!     .path(segment!("users"))
//!     .path(segment!("email"))
//!     .partition(given::<TenantId<u64>>())
//!     .bind(given::<UniqueId<u128>>());
//!
//! let stored = email
//!     .encrypt("ada@example.com", &keyset)
//!     .with_partition(TenantId(42))
//!     .with_bind(UniqueId(7))
//!     .await?;
//! assert!(matches!(&stored, CipherText::Map(outputs) if outputs[1].0 == "eq"));
//!
//! // A query takes the partition, and no bind.
//! let query = email
//!     .query::<op::Eq>()
//!     .encrypt("ada@example.com", &keyset)
//!     .with_partition(TenantId(42))
//!     .await?;
//! assert!(matches!(&query, CipherText::Map(outputs) if outputs[0].0 == "eq"));
//!
//! let opened: String = email
//!     .decrypt(stored, &cipher)
//!     .with_partition(TenantId(42))
//!     .with_bind(UniqueId(7))
//!     .await?;
//! assert_eq!(opened, "ada@example.com");
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```
//!
//! A declaration with the ORE index of a `u32` gives a query for each
//! ordering operator and for `op::Eq`. Two `u32` values have equal ORE
//! terms exactly when they are equal, so the ORE index answers `op::Eq`
//! too:
//!
//! ```
//! use stack_encrypt::encrypt::{
//!     ciphertext, ore, Declaration as _, EncryptionDeclaration as _,
//! };
//! use stack_encrypt::{op, segment, CipherText, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//! let age = ciphertext()
//!     .index(ore::<u32>())
//!     .path(segment!("users"))
//!     .path(segment!("age"));
//!
//! // `c`, then the ORE term under `ore`.
//! let stored = age.encrypt(36u32, &keyset).await?;
//! assert!(matches!(&stored, CipherText::Map(outputs) if outputs[1].0 == "ore"));
//!
//! // The ORE index answers `op::Lt` and `op::Eq`. A literal takes the
//! // type of the order index: `40` is a `u32`.
//! let younger = age.query::<op::Lt>().encrypt(40, &keyset).await?;
//! assert!(matches!(&younger, CipherText::Map(outputs) if outputs[0].0 == "ore"));
//! let exactly = age.query::<op::Eq>().encrypt(36u32, &keyset).await?;
//! assert!(matches!(&exactly, CipherText::Map(outputs) if outputs[0].0 == "ore"));
//!
//! // A range takes its two bounds as a pair.
//! let adults = age.query::<op::Between>().encrypt((18, 65), &keyset).await?;
//! assert!(matches!(
//!     &adults,
//!     CipherText::Map(outputs) if matches!(&outputs[0].1, CipherText::Sequence(bounds) if bounds.len() == 2)
//! ));
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```
//!
//! An order term depends on the type of the value, as well as on the
//! value. A `u32` and a `u64` of the same number have two terms, and
//! neither query finds the other. So an order index names the type of its
//! value: `ore::<u32>()`. Each value and each query of the index is a
//! `u32`, and the term of each is the term of a `u32`.
//!
//! The compiler checks the type of the value given to a call. The index
//! takes a value of its type, or a reference to one. An index of
//! `String` takes a `&str` too. A value of another type does not compile.
//! An integer literal takes the type of the index.
//!
//! The compiler does not take the type of the index from a value, so
//! `ore()` alone does not compile. The types are listed at
//! [`OrderValue`].
//!
//! A null has no order term. So an order index takes a null only when the
//! declaration states a plaintext that can be null, with
//! [`of`](Ciphertext::of): `ciphertext().of::<Option<u32>>().index(ore::<u32>())`.
//! The match index takes a null in the same way, under
//! `of::<Option<String>>()`.
//!
//! An order index over `T` states `T` when nothing is stated. So the
//! declaration `ciphertext().index(ore::<u32>())` takes no `Option`, and
//! refuses a null. A stated plaintext of another type does not compile:
//! `ciphertext().of::<i64>().index(ore::<u32>())`.
//!
//! In a field of a record, or an element of a sequence, the compiler does
//! not check the value. A frame built at run time can hold `34` as a
//! `u16` or as a `u64`. Where no plaintext is stated, the index converts
//! each scalar to its type, as a record plan converts the value of a
//! field. So both frames have the term of `34u32`.
//!
//! A stated plaintext takes a scalar of its own kind only. So under
//! `of::<Option<u32>>()`, a `u16` is refused. A null is sealed there. No
//! declaration takes both a `u16` and a null under `ore::<u32>()`.
//!
//! A scalar that does not convert is refused before any key is requested,
//! with [`Reason::FieldType`](crate::error::refusal::Reason::FieldType).
//! Text for a number is refused, as is a boolean or an integer that does
//! not fit. So is a null, unless the plaintext can be null. Under a
//! plaintext that can be null, a null gets no order term. The ciphertext
//! beside it still seals the null.
//!
//! The rules come from the [`op`](crate::op) module, and the compiler
//! checks them:
//!
//! - A declaration has at most one index for each operator. Each index
//!   says once which operators it answers
//!   ([`OperatorAnswer`](crate::op::OperatorAnswer)). A second index that
//!   answers an operator does not compile, and the error names the
//!   operator.
//!   An order index over every type except text answers `op::Eq`, so it
//!   takes no equality index beside it. An order index over text does not
//!   answer `op::Eq`: its terms fold case and accents.
//! - A query runs on the one index that answers its operator. A
//!   declaration with no such index has no `query::<Op>()`.
//! - What a query of an index refuses is the index's
//!   [`Supports`](crate::op::Supports) impl for the operator. The query is
//!   refused before any key is requested. A query of a JSON tree has
//!   refusals of its own: see
//!   [The queries of a JSON tree](#the-queries-of-a-json-tree).
//! - A query sends the term that the index derives under the paths and
//!   the partitions of the declaration. So a query takes every path that
//!   the declaration takes.
//! - An index goes before the path. A term alone and a query take no
//!   bind.
//! - A query takes one value, or for `op::Between` a pair of two bounds
//!   of one type. A query at a path of a JSON tree takes the path
//!   too. A query is not the declaration of each element of a sequence, a
//!   field of a record, or an index.
//!
//! A field of a record can have an index. The term of a field of a record
//! is derived under the paths and the partitions of the record too. So the
//! same field in two records has two terms, and a query of the field's
//! declaration alone is a query of another context. The query of a field
//! of a record is the query of its field alone:
//! [`only(..)`](RecordDeclaration::only), then `query::<Op>()`. The field
//! reference of a stored record gives the same query, with
//! [`FieldReference::query`](crate::output::stored::FieldReference::query).
//!
//! ## The match index
//!
//! [`matching()`] is the match index: 3-grams of the text, with no token
//! filter. Its methods set the other options. Each method takes the index
//! and returns an index whose type has the state of that option. So the
//! options are written in one chain. A result does not go back in a
//! variable of the first type:
//!
//! - [`with_tokenizer`](MatchIndex::with_tokenizer) sets how the text is
//!   tokenized;
//! - [`with_filter`](MatchIndex::with_filter) adds a token filter,
//!   [`downcase()`] or [`short_words()`];
//! - [`with_bloom_filter`](MatchIndex::with_bloom_filter) sets the number
//!   of positions for each token, and the size of the filter;
//! - [`with_expected_tokens`](MatchIndex::with_expected_tokens) sets the
//!   number of tokens that a stored value is expected to have.
//!
//! Each method is called once, in any order. A second call does not
//! compile. The method `with_filter` is called once for each filter.
//!
//! [`under`](MatchIndex::under) takes every option and the prior from a
//! [`MatchConfig`](crate::index::MatchConfig) instead:
//! `matching().under::<C>()`. The method `under` is called on
//! `matching()` alone. After another method, the call does not compile.
//! The terms of that index are `MatchTerms<C>`, so their type names the
//! options. A stored struct with a field of that type adds that
//! index to its declaration.
//!
//! With no token filter, a query finds text only in the same case. Add
//! [`downcase()`] to fold the case. The stored terms are the terms that
//! the older match index derives under the same options. A query is made
//! from its declaration, so it has the options of the stored terms.
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, downcase, matching, Declaration as _};
//! use stack_encrypt::segment;
//!
//! let name = ciphertext()
//!     .index(matching().with_filter(downcase()))
//!     .path(segment!("users"))
//!     .path(segment!("name"));
//! # let _ = name;
//! ```
//!
//! The index tokenizes text, so it takes text: a `String`, a
//! `&str`, or a `&String`. A value of another type does not compile. In a
//! field of a record, or an element of a sequence, a scalar that is not
//! text is refused at its location, with
//! [`Reason::FieldType`](crate::error::refusal::Reason::FieldType). Text
//! that has no normal form, and options that the index cannot use, are
//! refused too, at the location of the value. Each refusal is before any key
//! is requested.
//!
//! A null gets no match terms, as for an order index. The ciphertext
//! beside it still seals the null. Text with no token is stored as the
//! empty filter. A query of text with no token is refused, because its
//! filter would find every row.
//!
//! A query of `op::Matches` sends the filter of the tokens of its text. A
//! stored filter that contains every position of it may be a match. The
//! filter can find a row that does not match.
//!
//! A caller that needs exact matches decrypts each row, and checks it
//! against the tokens of the query. [`with_result_verifier`](EncryptCall::with_result_verifier)
//! gives a [`MatchVerifier`](crate::index::MatchVerifier) with those
//! tokens, beside the filter that the query sends. The method is
//! optional: without it, the query gives the filter alone.
//!
//! # A JSON tree
//!
//! [`json_tree()`] seals a JSON document as the JSON tree: the form of a
//! document that can be searched. It is not an index beside a ciphertext.
//! The tree has a ciphertext for each node of the document, beside the
//! selector of the node. So the declaration takes no index. Its methods
//! [`ordered`](crate::index::json::JsonTree::ordered) and
//! [`unsealed_root`](crate::index::json::JsonTree::unsealed_root) set its
//! options.
//!
//! The output has an entry under the key `json`. The value of that entry is
//! the whole stored tree, as JSON text. In that text, the entries of the
//! tree are under `sv`. The selector set is under `q`.
//!
//! Each label of the context adds an entry after `json`, as for
//! [`ciphertext()`]. Decryption refuses a stored value that lacks one of
//! those entries.
//!
//! The older code stores the same tree for the same keyset, context,
//! options, and document. One data key is requested for each document.
//!
//! The selectors are derived under the paths and the partitions. The
//! entries are sealed under the paths, the partitions, and the bind.
//!
//! At the top of a call, it takes a `serde_json::Value`, a
//! [`JsonPlaintext`](crate::index::json::JsonPlaintext), or a struct or a
//! map inside [`AsJson`](crate::AsJson). Each can be in an `Option`.
//! `None` is an absent value. An absent value at the root stores no
//! document.
//!
//! [`of`](crate::index::json::JsonTree::of) states the document, as
//! `ciphertext().of::<T>()` states a plaintext. A declaration of
//! `json_tree().of::<serde_json::Value>()` takes a `serde_json::Value`. A
//! declaration of an `Option` takes the value, or an `Option` of it. A
//! stated document has a typed output, an
//! [`EncryptedTerms`](crate::output::EncryptedTerms): its one term is the
//! stored tree. In a field or an element, a declaration of a document that
//! is not an `Option` refuses an absent value.
//!
//! A struct or a map in a field of a record or an element of a sequence
//! needs no `AsJson`. A `String` is never read as JSON text.
//!
//! The declaration decrypts the whole document, into a
//! `serde_json::Value`, a `JsonPlaintext`, or its JSON text. A
//! `serde_json::Value` is not wiped when it is dropped. A `JsonPlaintext`
//! is.
//!
//! ## The queries of a JSON tree
//!
//! [`query::<Op>()`](Declaration::query) on a JSON tree gives a
//! [`JsonTreeQuery`]. Encrypt the value to search for. The output is the
//! query term, under the key `json`. The query term finds the documents
//! that the same declaration stored.
//!
//! | Operator | Finds the stored documents | The value to encrypt |
//! |---|---|---|
//! | [`op::Contains`](crate::op::Contains) | That contain the given document | A document: a `JsonPlaintext` or a `serde_json::Value` |
//! | [`op::ContainedBy`](crate::op::ContainedBy) | That the given document contains | A document, as for `op::Contains` |
//! | `op::AtPath<op::Eq>` | With the scalar at the path | A path and a scalar: `("$.name", "Ada")`. Or a path and `()` for a JSON `null`: `("$.left_at", ())` |
//! | `op::AtPath` of `op::Lt`, `op::Lte`, `op::Gt`, or `op::Gte` | Whose number or text at the path is less than, at most, greater than, or at least the value | A path and a number or text: `("$.age", 30)` |
//! | `op::AtPath<op::Between>` | Whose number or text at the path is in the range of the two bounds | A path and two bounds of one type: `("$.age", (30, 40))` |
//!
//! A path is JSONPath text, such as `$.name` or `$.visits[*].at`. An
//! ordering needs a path that the declaration orders, with
//! [`ordered`](crate::index::json::JsonTree::ordered).
//!
//! ```
//! use serde_json::json;
//! use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::index::json::JsonPath;
//! use stack_encrypt::{op, segment, StackCipher};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! // `with_detected_credentials` reads the credentials from the environment,
//! // or from the profile that `npx stash auth login` writes.
//! # #[cfg(feature = "http")]
//! # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
//! let cipher = StackCipher::with_detected_credentials().await?;
//! # drop(cipher); Ok(()) }
//! # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
//! let keyset = cipher.default_keyset();
//!
//! let profile = json_tree()
//!     .ordered([JsonPath::parse("$.age")?])
//!     .path(segment!("users"))
//!     .path(segment!("profile"));
//!
//! // The rows whose profile contains this document.
//! let staff = profile
//!     .query::<op::Contains>()
//!     .encrypt(json!({"tags": ["staff"]}), &keyset)
//!     .await?;
//!
//! // The rows whose profile has the name "Ada".
//! let named = profile
//!     .query::<op::AtPath<op::Eq>>()
//!     .encrypt(("$.name", "Ada"), &keyset)
//!     .await?;
//!
//! // The rows whose profile has an age from 30 to 40.
//! let thirties = profile
//!     .query::<op::AtPath<op::Between>>()
//!     .encrypt(("$.age", (30, 40)), &keyset)
//!     .await?;
//! # let _ = (staff, named, thirties);
//! # Ok::<(), stack_encrypt::Error>(())
//! # }).unwrap();
//! ```
//!
//! The query checks its value before any key is requested.
//! The docs of [`JsonTreeQuery`] list what it refuses, with the error for
//! each. The same docs say how a path is read, and what the term is.
//!
//! A JSON tree has no query of another operator. So `query::<op::Eq>()`,
//! `query::<op::Matches>()`, and `query::<op::AtPath<op::Matches>>()` do
//! not compile. The query of a JSON tree that is a field of a record is
//! the query of its field alone, as for an index.
//!
//! # A record
//!
//! [`record()`] starts a record: a value with named fields, such as a
//! struct. A record has a path of its own. Each field has a name and a
//! declaration:
//!
//! ```
//! use stack_encrypt::context::{given, TenantId};
//! use stack_encrypt::encrypt::{ciphertext, record, Declaration as _, RecordDeclaration as _};
//! use stack_encrypt::segment;
//!
//! // The context of `email` is `((users, email), (tenant_id, tenant))`.
//! let user = record()
//!     .path(segment!("users"))
//!     .partition(given::<TenantId<u64>>())
//!     .field("email", ciphertext().path(segment!("email")))
//!     .passthrough("id");
//! # let _ = user;
//! ```
//!
//! | Call | What it adds |
//! |---|---|
//! | [`record.path(path)`](Declaration::path) | The next path of the record |
//! | [`record.partition(tenant)`](Declaration::partition) | The partition of every field. A short form of the same partition on each field |
//! | [`record.bind(id)`](Declaration::bind) | The bind of every field. A short form of the same bind on each field |
//! | [`record.field(name, a)`](RecordDeclaration::field) | The field `name`. It is encrypted as `a` says |
//! | [`record.passthrough(name)`](RecordDeclaration::passthrough) | The field `name`. It stays in the clear |
//!
//! The calls go in that order. What is before the first field belongs to
//! the record.
//!
//! The value to encrypt is a map. One walk of it gives each entry to the
//! declaration of the field of that name. The encrypted value is a map
//! too: each field is under its name, as the outputs of its declaration.
//!
//! The context of a field has the components in this order:
//!
//! 1. the paths of the record;
//! 2. the components of the field's own declaration;
//! 3. the partition of the record, then its bind.
//!
//! A record encrypts a map only, and the compiler checks that: see
//! [The shape of a value](#the-shape-of-a-value).
//!
//! A record refuses a value before any key is requested when:
//!
//! - the value lacks a field of the record;
//! - the value has an entry that no field takes, or one entry twice;
//! - the value of a field has a shape that the field's declaration does
//!   not take, such as a sequence in a field with a [`ciphertext()`]. The
//!   error names the location of the value: the field, and each element on
//!   the way to the value;
//! - two fields of the record have one name.
//!
//! The record finds the first three while it reads the value. So the
//! record refuses the call before it seals anything.
//!
//! To decrypt, a record opens each field that the stored record has, as
//! the declaration of that field says. A database query can select some of
//! the columns of a row. So a stored record can lack a field. The record
//! does not refuse a stored record for that.
//!
//! The record requests no key for a field that is not there. The opened
//! value has an entry for each field that was opened, and none for a
//! missing field.
//!
//! The type that the caller names decides what a missing field means:
//!
//! - A frame has the entries that were opened.
//! - A struct with `#[derive(Decrypt)]` gets `None` for a missing field of
//!   an `Option` type. The type of the field decides, so an alias of
//!   `Option` gets `None` too.
//! - The struct refuses any other missing field with
//!   [`Error::OpenedType`](crate::Error::OpenedType), a shape mismatch. So
//!   a field that the query does not select is an `Option`, or is not in
//!   the struct. The refusal comes after the fields are opened, when the
//!   opened value is walked into the struct.
//!
//! A stored record with no field of the record opens no field, and
//! requests no key. The type gets an empty map. An entry that no field
//! takes is not read.
//!
//! A partition or a bind of the record can be a
//! [label](crate::context::label()). Each ciphertext field then stores a
//! copy of the label. A field that is a [`sequence()`] stores a copy in
//! each element.
//!
//! To decrypt, the record compares the copies before any key is
//! requested. Two values for one label are refused with
//! [`Error::ContextMismatch`](crate::Error::ContextMismatch). So a field
//! moved from the record of another tenant does not open, if the record
//! has another copy of the label. That copy is in another ciphertext
//! field, or in another element of a sequence field.
//!
//! The check does not find two cases. In each, no two copies differ:
//!
//! - a field moved into a record that has no other copy, such as a record
//!   with one ciphertext field;
//! - a whole record of another tenant.
//!
//! Say the tenant that the caller expects with
//! [`expect`](crate::decrypt::DecryptCall::expect) to refuse them. A label
//! with its value in the declaration refuses them already.
//!
//! # A sequence
//!
//! [`sequence()`] encrypts many values in one call, such as many rows of a
//! table. The value is a sequence: a value with elements, such as a `Vec`.
//! [`each`](Sequence::each) takes the declaration that encrypts every
//! element:
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, record, sequence};
//! use stack_encrypt::encrypt::{Declaration as _, RecordDeclaration as _};
//! use stack_encrypt::segment;
//!
//! // A sequence of scalars. The context of each tag is `(users, tags)`.
//! let tags = sequence().each(ciphertext().path(segment!("users")).path(segment!("tags")));
//!
//! // A sequence as a field of a record. Each tag has the same context
//! // as above: the path of the record, then the path of the field.
//! let user = record()
//!     .path(segment!("users"))
//!     .field("email", ciphertext().path(segment!("email")))
//!     .field("tags", sequence().each(ciphertext().path(segment!("tags"))));
//!
//! // A batch of records: each row is one encrypted record.
//! let users = sequence().each(user);
//! # let _ = (tags, users);
//! ```
//!
//! To encrypt the items of an iterator, wrap the iterator in a
//! [`Seq`](crate::Seq).
//!
//! A `sequence()` has no context of its own. So `.path(..)`,
//! `.partition(..)`, and `.bind(..)` do not compile on one. Each element is
//! encrypted under the context of the declaration given to `each(..)`.
//! When that declaration takes a [`given`](crate::context::given())
//! partition or bind, the caller gives the value once, with the call.
//! Every element then has that value.
//!
//! The encrypted value is a sequence. Each element of it is what the
//! declaration given to `each(..)` returns for that element. That
//! declaration opens one element without the others. One call makes one
//! key request for every element.
//!
//! The call seals each element alone, as a single value. So nothing ties
//! an element to its position, to the number of elements, or to this
//! sequence. The docs of [`sequence()`] say what follows from that.
//!
//! The compiler checks that the value is a sequence. The declaration given
//! to `each(..)` checks each element when the code runs. When the
//! `sequence()` is the whole declaration, the error for a refused element
//! names its row. When the `sequence()` is a field, the error names the
//! field and the element.
//!
//! A [query](Declaration::query) takes one value, and the compiler checks
//! the type of that value. So `each(..)` takes no query
//! ([`ElementDeclaration`]). Make one query for each value.
//!
//! # The components of a context
//!
//! A context has three kinds of component:
//!
//! | Component | What it is | The value | A ciphertext is under it | A term is derived under it |
//! |---|---|---|---|---|
//! | A path | What the value is | [`segment!`](crate::segment): `users`, then `email` | Yes | Yes |
//! | A partition | A value that splits data into groups | A [`TenantId`](crate::context::TenantId) | Yes | Yes |
//! | A bind | A value that ties one ciphertext to one value | A [`UniqueId`](crate::context::UniqueId) | Yes | No |
//!
//! The components go in one order: one or more paths, then at most one
//! partition, then at most one bind. Each later component is nested after the
//! earlier ones. A ciphertext needs a path.
//!
//! A path is in the context as text. A segment is any text that
//! [`segment!`](crate::segment) takes. A partition or a bind is in the
//! context as a pair of its name and its value: `(tenant_id, acme)`. So
//! `.path(a).partition(TenantId(t)).bind(UniqueId(u))` gives the context
//! `((a, (tenant_id, t)), (unique_id, u))`.
//!
//! The first component is always a path. So text is always a path. A pair is
//! always a partition or a bind. A value from the caller is never read as
//! a path. A tenant ID is never read as a unique ID.
//!
//! ```
//! use stack_encrypt::context::{TenantId, UniqueId};
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _};
//! use stack_encrypt::{nonempty, segment};
//!
//! // The context is `(((users, email), (tenant_id, acme)), (unique_id, 42))`.
//! let email = ciphertext()
//!     .path(segment!("users"))
//!     .path(segment!("email"))
//!     .partition(TenantId(nonempty!("acme")))
//!     .bind(UniqueId(42u64));
//! # let _ = email;
//! ```
//!
//! # What the types refuse
//!
//! The type of a declaration says which adapters it takes, and which calls
//! it can make. Each trait below is one of those rules. A declaration that
//! breaks a rule does not compile.
//!
//! | Declaration | `.path` | `.partition` | `.bind` | `.index` |
//! |---|---|---|---|---|
//! | [`ciphertext()`], with or without an index | Yes | No | No | Yes |
//! | [`passthrough()`] | No | No | No | No |
//! | A declaration with a path | Yes | Yes | Yes | No |
//! | A declaration with a partition | No | No | Yes | No |
//! | A declaration with a bind | No | No | No | No |
//! | An index alone, such as [`equality()`] or [`ore()`], or a [query](Declaration::query), with a path | Yes | Yes | No | No |
//! | [`json_tree()`] | Yes | No | No | No |
//! | [`sequence()`], and a sequence with [`each`](Sequence::each) | No | No | No | No |
//!
//! | Record | `.path` | `.partition` | `.bind` | `.field` |
//! |---|---|---|---|---|
//! | [`record()`] | Yes | No | No | No |
//! | A record with a path | Yes | Yes | Yes | Yes |
//! | A record with a partition | No | No | Yes | Yes |
//! | A record with a bind | No | No | No | Yes |
//! | A record with a field | No | No | No | Yes |
//!
//! | Field | In a record |
//! |---|---|
//! | A declaration with a path that is a label | When the path of the record is a label too |
//! | A declaration with a path that is not a label | When the path of the record is not a label |
//! | A declaration with a partition of its own | When the record has no partition |
//! | A declaration with a bind of its own | When the record has no partition and no bind |
//! | A declaration with a [`given`](crate::context::given()) partition or bind | No. The record takes the `given` one |
//! | [`passthrough()`] | Yes. It has no context |
//! | [`ciphertext()`] or [`json_tree()`] with no path of its own | No. Two such fields of one record would have one context |
//! | A sequence | Yes, when the declaration given to `each(..)` can be a field |
//!
//! | Value | `.partition` | `.bind` |
//! |---|---|---|
//! | A [`TenantId`](crate::context::TenantId) | Yes | No |
//! | A [`UniqueId`](crate::context::UniqueId) | No | Yes |
//! | A value with no name, such as `42u64` | No | No |
//!
//! | Trait | The declaration | Implemented by |
//! |---|---|---|
//! | [`PathDeclaration`] | Takes a path | [`ciphertext()`], [`json_tree()`], and a declaration with a path |
//! | [`PartitionDeclaration`] | Takes a partition | A declaration with a path and no later component |
//! | [`PathLabelling`] | Takes a path that is a label, or one that is not | [`ciphertext()`] and [`json_tree()`] take either. A declaration with a path takes the kind of its last segment |
//! | [`BindDeclaration`] | Takes a bind | A declaration with a path, or with a path and a partition |
//! | [`TakesAField`] | Takes a field. [`RecordDeclaration`] has the two methods | A record with a path, with a partition, with a bind, or with a field |
//! | [`FieldDeclaration`] | Can be a field of a record | The declarations of the table above |
//! | [`ElementDeclaration`] | Can be the declaration of each element of a sequence | Every declaration but a [query](Declaration::query) |
//! | [`TakesAnIndex`] | Takes an index | [`ciphertext()`], and a ciphertext with an index |
//! | [`IndexDeclaration`] | Is an index that [`index`](Declaration::index) takes | [`equality()`], each [`OrderIndex`] ([`ore()`], [`ope()`], and [`ore_block()`]), and [`matching()`] |
//! | [`Queries<Op>`](Queries) | Has an index that answers the operator `Op`, and so a [`query`](Declaration::query) of it | A ciphertext with that index, and a path, a partition or a bind over one |
//! | [`EncryptFold`] | Has the steps of encryption | [`ciphertext()`], [`passthrough()`], [`json_tree()`], a record with a field, a sequence of a declaration that has them, and every adapter here |
//! | [`DecryptFold`](crate::decrypt::DecryptFold) | Has the step of decryption | [`ciphertext()`], [`passthrough()`], [`json_tree()`], a record with a field, a sequence of a declaration that has it, and every adapter here |
//! | [`EncryptionDeclaration`] | Can encrypt: each ciphertext in it has a context | A declaration with a path, [`passthrough()`], a record with a field, and a sequence of a declaration that can |
//! | [`DecryptionDeclaration`](crate::decrypt::DecryptionDeclaration) | Can decrypt: each ciphertext in it has a context | A declaration with a path, [`passthrough()`], a record with a field, and a sequence of a declaration that can |
//! | [`Encrypts<V>`](Encrypts) | Encrypts a value of the type `V` | Each declaration, for the values of the shape that it takes |
//! | [`Decrypts<T>`](crate::decrypt::Decrypts) | Decrypts into the type `T` | Each declaration, for the types that are built from the shape that it holds |
//!
//! # The shape of a value
//!
//! A declaration takes a value of one shape. A value of another shape
//! given to [`encrypt`](EncryptionDeclaration::encrypt) does not compile.
//! A type that is built from another shape, given to
//! [`decrypt`](crate::decrypt::DecryptionDeclaration::decrypt), does not
//! compile.
//!
//! | Declaration | It encrypts | It decrypts into |
//! |---|---|---|
//! | [`ciphertext()`] | One scalar, or an `Option` of one | A type that is built from one scalar, or an `Option` of one |
//! | A [`record()`] with a field | A struct with named fields, or a map | A type that is built from a map, such as a struct with named fields |
//! | [`sequence().each(a)`](sequence()) | A sequence, such as a `Vec` | A type that is built from a sequence, such as a `Vec` |
//! | [`passthrough()`] | A value of any shape | Any type |
//! | [`passthrough().of::<T>()`](Passthrough::of) | A `T`: one scalar, or an `Option` of one | A `T`, or an `Option` of its scalar type |
//! | [`equality()`], alone or beside a ciphertext | One scalar, or an `Option` of one | A term alone decrypts into nothing. Beside a ciphertext, what the ciphertext decrypts into |
//! | [`ore::<T>()`](ore()), [`ope::<T>()`](ope()), or [`ore_block::<T>()`](ore_block()), alone or beside a ciphertext | A `T`, or a reference to one. An index of `String` takes a `&str` too | As for `equality()` |
//! | [`matching()`], alone or beside a ciphertext | Text: a `String`, a `&str`, or a `&String` | As for `equality()` |
//! | [`json_tree()`] | A `serde_json::Value`, a [`JsonPlaintext`](crate::index::json::JsonPlaintext), or a struct or a map inside [`AsJson`](crate::AsJson), or an `Option` of one. In a field of a record, a struct or a map needs no `AsJson` | A `serde_json::Value`, a `JsonPlaintext`, or a `String`, or an `Option` of one |
//! | [`json_tree().of::<T>()`](crate::index::json::JsonTree::of) | A `T`. A declaration of `Option<T>` takes a `T` too | As for `json_tree()`. A declaration of an `Option` decrypts only into an `Option` |
//! | A dynamic declaration, a `DynamicDeclaration` | A value of any shape | Any type |
//!
//! ```compile_fail,E0277
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher};
//!
//! fn seal<K>(scores: Vec<u64>, keyset: &KeysetCipher<'_, K>)
//! where
//!     K: 'static,
//! {
//!     // A sequence is not one scalar.
//!     let call = ciphertext().path(segment!("scores")).encrypt(scores, keyset);
//! }
//! ```
//!
//! The compiler checks the value that is given to the call. The compiler
//! does not check four things:
//!
//! - The value of each field of a record. A record joins its fields to the
//!   entries of the value by name, when the code runs. A ciphertext that
//!   is a field refuses a value that is not a scalar or a null, when the
//!   code runs.
//! - The value of each element of a sequence. The declaration given to
//!   `each(..)` checks each element when the code runs.
//! - A value given to a dynamic declaration. A ciphertext in the data
//!   refuses a value that is not a scalar or a null, when the code runs. A
//!   passthrough in the data takes every shape, or the scalar that it
//!   states. A sequence in the data refuses a value that is not a sequence.
//!   A record in the data refuses a value that is not a map.
//! - The type that a [`passthrough()`], or a dynamic declaration, decrypts
//!   into. The decrypt checks the value against that type when
//!   the code runs.
//!
//! A function that returns a declaration as `impl EncryptionDeclaration`
//! also says what it encrypts:
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration, Encrypts};
//! use stack_encrypt::segment;
//!
//! fn email() -> impl EncryptionDeclaration<GivenPartitions = (), GivenBinds = ()> + Encrypts<String>
//! {
//!     ciphertext().path(segment!("users")).path(segment!("email"))
//! }
//! # let _ = email();
//! ```
//!
//! # The outputs
//!
//! Every declaration returns a [`StackCipherText`](crate::StackCipherText):
//! a map of each node under its output key. A record that is described as
//! data has the same outputs under the same keys. So a value has one
//! encrypted form, whichever way it was declared.
//!
//! A ciphertext with an index returns the outputs of the ciphertext, then
//! the term. The term is under the key of the index: `eq` for
//! [`equality()`], `ore`, `ope`, or `ore_block` for an order index, and
//! `match` for [`matching()`]. That key is
//! [`IndexSpec::output_key`](crate::target::IndexSpec::output_key), the key that a record
//! described as data writes. An order index and the match index write no
//! term for a null.
//!
//! A JSON tree returns the whole stored tree under `json`, the key of
//! [`IndexSpec::Json`](crate::target::IndexSpec::Json). A node for each
//! label of its context follows it, as for a ciphertext. An absent value at
//! the root has no `json` node.
//!
//! A [`record()`] returns a map of its fields. Each field is under its
//! name, as the map of the outputs of its declaration.
//!
//! A [`sequence()`] returns a sequence. Each element of it is what the
//! declaration given to `each(..)` returns for that element.
//!
//! [`EncryptionDeclaration::encrypt`] is the last call of the chain. The call
//! takes the value, and returns an [`EncryptCall`]. Nothing is sent until
//! the call is awaited. [`EncryptCall::pending`] gives the call as a
//! [`Pending`](crate::Pending), to merge with other calls.
//!
//! # A component that the caller gives
//!
//! A partition or a bind can change with each call, as the tenant of a
//! request does. [`given`](crate::context::given()) declares such a component by
//! its type. The caller gives the component on the call:
//!
//! ```
//! use stack_encrypt::context::{given, TenantId, UniqueId};
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context is `((users, (tenant_id, tenant)), (unique_id, id))`.
//! fn seal<'a, K>(
//!     tenant: u64,
//!     id: u128,
//!     keyset: &'a KeysetCipher<'_, K>,
//! ) -> Pending<'a, StackCipherText, K>
//! where
//!     K: 'static,
//! {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .partition(given::<TenantId<u64>>())
//!         .bind(given::<UniqueId<u128>>())
//!         .encrypt("ada@example.com", keyset)
//!         .with_partition(TenantId(tenant))
//!         .with_bind(UniqueId(id))
//!         .pending()
//! }
//! ```
//!
//! | The call | Compiles |
//! |---|---|
//! | Awaited with every given value | Yes |
//! | Awaited with a given value missing | No |
//! | `with_partition` for a declaration with no given partition | No |
//! | A value of another type, or a value with no name | No |
//!
//! ```
//! use stack_encrypt::encrypt::{ciphertext, Declaration as _, EncryptionDeclaration as _};
//! use stack_encrypt::{segment, KeysetCipher, Pending, StackCipherText};
//!
//! // The context of the ciphertext is `(users, email)`.
//! fn seal<'a, K>(keyset: &'a KeysetCipher<'_, K>) -> Pending<'a, StackCipherText, K>
//! where
//!     K: 'static,
//! {
//!     ciphertext()
//!         .path(segment!("users"))
//!         .path(segment!("email"))
//!         .encrypt("ada@example.com", keyset)
//!         .pending()
//! }
//! ```

pub mod adapters;
mod call;
pub(crate) mod child_sink;
pub mod operations;
pub(crate) mod outputs;
pub mod record;
mod stated_plaintext;
mod stored_call;
pub mod traits;
mod typed;

pub use adapters::{
    Bind, BindDeclaration, IndexDeclaration, Indexed, Partition, PartitionDeclaration, Path,
    PathDeclaration, PathLabelling, TakesAnIndex,
};
#[doc(hidden)]
pub use adapters::{IndexPlaintext, Nullness, TakesValue};
pub use call::EncryptCall;
pub use operations::{
    ciphertext, downcase, equality, json_tree, matching, ope, ore, ore_block, passthrough,
    sequence, short_words, Ciphertext, DefaultBloomFilter, DefaultTokenizer, Each,
    ElementDeclaration, IndexQuery, JsonTreeQuery, MatchIndex, MatchIndexUnder, NoExpectedTokens,
    NoFilter, OrderIndex, OrderValue, Passthrough, Sequence, TokenFilter, WithBloomFilter,
    WithExpectedTokens, WithFilter, WithTokenizer,
};
pub use record::{
    record, FieldDeclaration, OnlyField, Record, RecordDeclaration, TakesAField, WithField,
    WithPassthrough,
};
pub(crate) use stated_plaintext::StatedPlaintext;
pub use stated_plaintext::Unstated;
#[doc(hidden)]
pub use stated_plaintext::{OpensInto, StatedKind, TakesNullness, ValueOf};
pub use stored_call::StoredEncryptCall;
pub use traits::{
    Declaration, EncryptFold, EncryptionDeclaration, Encrypts, IntoDeclaration, Queries, WalkError,
};
#[cfg(feature = "dynamic")]
pub(crate) use typed::{
    fold_decrypt_record_output, fold_encrypt_record_output, no_field_under, EnclosingOrRefusal,
    ForAField,
};
#[doc(hidden)]
pub use typed::{
    DeclaredOutput, DecryptOutputFold, EnclosingContext, EncryptOutputFold, FoldedEntries,
    IntoStoredPath, LabelContexts, OutputLabels, PathLabels, RecordContext,
    RecordDecryptOutputFold, RecordEncryptContext, RecordEncryptOutputFold, RecordExpected,
    RecordOutput, RecordPathLabels, StartsAs, TakesGiven, WithFieldValue,
};
pub use typed::{NotGiven, TypedEncryptCall};
