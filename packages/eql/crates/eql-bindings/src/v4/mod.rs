//! # `eql_v4` domain payload types
//!
//! EQL v4 is the v3 SQL installed under a second name (ADR-0002): `eql_v3`
//! holds terms written by cipherstash-client, `eql_v4` holds terms written by
//! Stack Encrypt. The structs here are generated from the same catalog as
//! [`crate::v3`], with `eql_v4_*` domain names and a `v` of `4`.
//!
//! **Only these structs derive Stack Encrypt's traits**: `EncryptTarget` and
//! `DecryptSource`. Only Stack Encrypt produces a v4 value, so this module
//! exists only with the `stack-encrypt` feature. Stack Encrypt's output
//! is not byte-for-byte compatible with cipherstash-client's, so no `eql_v3`
//! struct claims it. Which v4 types derive them is
//! `eql-codegen`'s `ENCRYPTION_DOMAINS`; the rest say why in
//! `crate::encryption::targets`.
//!
//! Beyond v3's types, every ordered family has a range query operand per
//! order term (`IntegerRangeOreQuery`, `IntegerRangeOpeQuery`, …, listed by
//! [`all_range_query`]): both bounds of one `BETWEEN`, each the single-bound
//! domain's `ob` or `op` value, in a `{v, i, lo, hi}` envelope, and the one
//! operand of `eql_v4.between(column, range)`. EQL v3 has no range domains.
//!
//! v4 has no SteVec bindings, payload enums, TypeScript export or
//! published JSON Schema yet; those follow in `@cipherstash/eql` 4.0. It
//! does have the hand-written [`json_tree`] family, the JSON tree document
//! Stack Encrypt's JSON index writes, which is a new domain beside the
//! SteVec surface and not a port of it.
//!
//! The order terms are Stack Encrypt's own: an `ob` field is a
//! [`stack_encrypt::index::OreBlockTerm`] and an `op` field a
//! [`stack_encrypt::index::OpeTerm`], each over the type's plaintext
//! (`DateOrdOre::ob` is an `OreBlockTerm<Date>`). Each is one lowercase hex
//! string on the wire, the ore-rs or clww-ore ciphertext, and reading one
//! checks its structure, so an EQL v3 term, or a term of the other scheme,
//! is refused when the payload is read. [`terms::OreBlockHex`] and
//! [`terms::OpeHex`] describe that JSON to TypeScript and JSON Schema. The
//! domain CHECKs refuse a value that is not such a string.
//!
//! The other term newtypes and the [`DomainType`] trait are shared with v3:
//! a v4 `Ciphertext` or `Hmac256` is v3's type, so a change to its
//! validation in `v3::terms` changes v4 too. v3's order terms
//! (`OreBlock256`, `OpeCllw`) are not among them. Two v4 terms have no use
//! in v3: [`terms::SearchBloomFilter`], the stored filter of a search
//! domain, and [`terms::QueryBloomFilter`], the filter of a match query.
//! What separates the two generations on the wire is the envelope's
//! [`SchemaVersion`], which refuses the other generation's `v`.

/// Generated: the `op::Answers` impls through which a field reference of a
/// derived record queries a producible type, each type's
/// `op::LabelledTarget` impl and its query twin's assembly
/// ([`crate::encryption::query`]). Needs only the `stack-encrypt` feature.
pub mod answers;
pub mod bigint;
pub mod boolean;
pub mod date;
pub mod double;
pub mod integer;
pub mod inventory;
/// Generated bindings for the `json` family's bare scalar storage domain
/// (`public.eql_v4_json`, the `Json` struct).
pub mod json;
// The hand-written `json_tree` family: the JSON tree document Stack
// Encrypt's JSON index writes, its entry, and its two query operands. A
// plain comment: an outer doc comment here would resolve the module's own
// links from this scope.
pub mod json_tree;
pub mod numeric;
// The Rust plaintexts of the `date`, `timestamp` and `numeric` families. A
// plain comment: an outer doc comment here would resolve the module's own
// links from this scope.
pub mod plaintext;
pub mod real;
pub mod smallint;
// Generated: the JSON of the order terms, re-exported from `terms`.
/// Generated: the table of EQL types a Stack Encrypt data plan may name as
/// a field target (`TARGETS`) and the by-name dispatch that runs a
/// producible type's own plan. The descriptor type, the errors and the
/// public entry points are hand-written in [`crate::encryption::targets`].
/// `targets` feature only.
#[cfg(feature = "targets")]
pub mod targets;
mod term_formats;
pub mod text;
pub mod timestamp;

pub use crate::v3::domain_type::{DomainType, SQL_SCHEMA};
pub use inventory::{all, all_query, all_range_query};

/// The wire-field types of the v4 payloads:
///
/// - v3's types that are not order terms, shared with v3;
/// - [`SearchBloomFilter`](terms::SearchBloomFilter) and
///   [`QueryBloomFilter`](terms::QueryBloomFilter);
/// - the JSON of the order terms, [`OreBlockHex`](terms::OreBlockHex),
///   and [`OpeHex`](terms::OpeHex), whose fields contain Stack Encrypt's
///   terms.
pub mod terms {
    pub use super::term_formats::{OpeHex, OreBlockHex};
    pub use crate::v3::terms::{BloomFilter, Ciphertext, Hmac256};

    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};
    use ts_rs::TS;

    /// The `bf` term of a stored search value (`TextSearch`,
    /// `TextSearchOre`): a [`BloomFilter`] that may be empty.
    ///
    /// Text that cuts no match token (empty, separator-only, or shorter than
    /// three characters with no two-letter word, such as one letter) has no
    /// match tokens. A search column stores it with
    /// the empty filter, Stack Encrypt's answer for a stored value, so `=`
    /// and `<` still find it through its `hm` and `op`, and no `@@` query
    /// does: EQL's `matches` finds a stored filter only when it contains the
    /// query's, and an EQL v4 search query's filter is never empty (the
    /// match projection refuses such text, and the SQL refuses `"bf": []`).
    ///
    /// [`BloomFilter`], `TextMatch`'s stored filter, still refuses such
    /// text, since `TextMatch` has no other term to find it by.
    /// [`QueryBloomFilter`], the filter of every query, refuses it too. The
    /// JSON and JSON Schema are [`BloomFilter`]'s. Only what Stack Encrypt
    /// derives into it differs.
    #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
    #[serde(transparent)]
    pub struct SearchBloomFilter(pub BloomFilter);

    /// [`BloomFilter`]'s schema, under its name: the wire format is one.
    impl JsonSchema for SearchBloomFilter {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            BloomFilter::schema_name()
        }

        fn schema_id() -> std::borrow::Cow<'static, str> {
            BloomFilter::schema_id()
        }

        fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
            BloomFilter::json_schema(generator)
        }
    }

    impl From<SearchBloomFilter> for BloomFilter {
        fn from(filter: SearchBloomFilter) -> Self {
            filter.0
        }
    }

    /// The `bf` term of a match query: a [`BloomFilter`] of the tokens the
    /// query keeps. `QueryBloomFilter` is the `bf` of `TextMatchQuery`,
    /// `TextSearchMatchQuery`, `TextSearchOreMatchQuery`, `TextSearchQuery`,
    /// and `TextSearchOreQuery`.
    ///
    /// A stored value's filter contains every token of its text: its
    /// 3-grams, and each two-letter word as a whole word. A query keeps its
    /// two-letter words only when the whole query is one two-letter word.
    /// A query of three characters or more keeps its 3-grams alone.
    ///
    /// - The query "ng" is the word token `ng`. The query finds the rows
    ///   that contain the word "Ng", such as "Ng" and "Mike Ng", and not
    ///   "Nguyen".
    /// - The query "Mike Ng" is its 3-grams alone. The query finds "Mike Ng"
    ///   and "Mike Nguyen", as does "ke Ng".
    /// - The query "san fr" finds "San Francisco".
    ///
    /// A query sends no token that a stored value of its own text lacks. So
    /// the rule changes no stored filter.
    ///
    /// Text with no token is refused, as for [`BloomFilter`]: a query's
    /// filter is never empty. Such text is empty, separators only, or one
    /// letter. The JSON and JSON Schema are [`BloomFilter`]'s. Only what
    /// Stack Encrypt derives into it differs.
    #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
    #[serde(transparent)]
    pub struct QueryBloomFilter(pub BloomFilter);

    /// [`BloomFilter`]'s schema, under its name: the wire format is one.
    impl JsonSchema for QueryBloomFilter {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            BloomFilter::schema_name()
        }

        fn schema_id() -> std::borrow::Cow<'static, str> {
            BloomFilter::schema_id()
        }

        fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
            BloomFilter::json_schema(generator)
        }
    }

    impl From<QueryBloomFilter> for BloomFilter {
        fn from(filter: QueryBloomFilter) -> Self {
            filter.0
        }
    }
}

/// The PostgreSQL typname prefix every `public` v4 domain carries.
pub const PUBLIC_TYPNAME_PREFIX: &str = "eql_v4_";

/// Base URL for the canonical `$id` of a v4 domain's JSON Schema.
pub const SCHEMA_ID_BASE: &str = "https://schemas.cipherstash.com/eql/v4/";

/// EQL v4 wire-format version: the `v` every v4 payload carries, and what the
/// `eql_v4_*` domain CHECKs assert.
pub const EQL_SCHEMA_VERSION: u16 = 4;

/// The envelope version field (`v`) of a v4 payload — always exactly
/// [`EQL_SCHEMA_VERSION`] on the wire.
///
/// Deserialization rejects any other value, so a v3 payload fails at the type
/// boundary instead of at INSERT. The same type as v3's, at version `4`: see
/// [`crate::SchemaVersion`].
pub type SchemaVersion = crate::SchemaVersion<EQL_SCHEMA_VERSION>;
