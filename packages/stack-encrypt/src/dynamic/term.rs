//! One index term for a runtime value.
//!
//! A value arrives here as anything that describes itself to vitaminc
//! ([`Encrypt`]): a transport frame a guest walks in place, a
//! [`OwnedFrame`] the engine holds, a Rust value. It is walked to the one
//! scalar it must be, and the term derives there, from the scalar vitaminc
//! hands the sink, so this module restates none of vitaminc's vocabulary.
//! The derivation is the typed path's. That makes a term a cross-language
//! contract: an equality term for a frame that contains `34` is the term
//! that `34u32` derives as an [`EqualityTerm`](crate::index::EqualityTerm).
//!
//! - **Equality** normalizes the scalar with `recipher-normalize` and runs
//!   the PRF over the result, as the typed path does through that crate's
//!   `Terms` sink. Every integer width of one number is one term, text is
//!   compared in Unicode 16 NFC, and a date, timestamp, decimal or uuid has
//!   a domain of its own. A boolean has none.
//! - **Match** takes text only, cut in Unicode 16 NFC.
//! - **ORE, OPE and block ORE** take an integer of 16 bits or wider, a
//!   float, text, a date, a timestamp or a decimal, each handed to
//!   clww-ore (ORE, OPE) or ore-rs (block ORE) as the Rust type the typed
//!   path would have named: an `i16` as an `i16`, a `u128` as a `u128`, a
//!   date as a [`value::Date`](crate::value::Date). A boolean, a `u8` and an
//!   `i8` have no order term: over a domain that small (two values, or 256)
//!   it would tell anyone holding the column which rows are `true`, or rank
//!   every row among 256.
//!
//! # These are the query-probe path
//!
//! Same caveat as [`crate::index`]: a term derived here is bound to the
//! context you pass and to nothing else. Use it to *query*. A term that is
//! going to be **stored** should come from the record path, where it shares
//! one context with the ciphertext beside it.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::marker::PhantomData;

use recipher_aead::frame::OwnedFrame;
use recipher_aead::plaintext::{
    Error as SinkError, FixedType, Float, Int, Logical, MapSink, Physical, SeqSink, Sink,
    SourceError,
};
use recipher_aead::{EncryptRef, FromScalar};
use recipher_normalize::{domain_of, normalize, NormalizeError};
use stack_kms::{DataKeySource, IndexKeySource};

use serde::{Deserialize, Serialize, Serializer};

use super::{Error, Reason};
use crate::context::CallerContext;
use crate::index::json::{JsonOptions, JsonPath};
use crate::index::{
    ope, order_error, order_pending, ore, ore_block, ore_block_error, target_of, DefaultMatch,
    MatchOption, MatchOptions, Side, TermError, Tokenizer,
};
use crate::target::{chosen, Encryption, Index, IndexSpec, Source, WipeSource};
use crate::value::{Date, Decimal, Timestamp};
use crate::Orderable;
use crate::Pending;
use crate::{Encrypt, IntoPrfContext, KeysetCipher, NonEmpty};
use vitaminc_ore::OrderTarget;

/// The runtime half of [`IndexSpec`]: the domain table, and the index's wire
/// form in a record plan.
///
/// # Wire form
///
/// An index is its key, a string: `"eq"`, `"match"`, `"ore"`, `"ope"` or
/// `"ore_block"`.
/// `"match"` is a match index under the default options
/// ([`MatchOptions::default`]), so every plan written before options had a
/// wire form reads as it always did.
///
/// A match index under other options is a one-entry object, the key
/// `"match"` mapped to its options:
///
/// ```text
/// { "match": { "tokenizer": "standard" | { "ngram": <length> },
///              "downcase": <bool>, "short_words": <bool>,
///              "k": <int>, "m": <int> } }
/// ```
///
/// Every option is optional and defaults to [`MatchOptions::default`]'s
/// value; an unknown option, an option given twice, or options that fail
/// the match scheme's bounds (`k` in `3..=16`, `m` a power of two in
/// `[32, 65536]`, a non-zero n-gram length, `short_words` only beside an
/// n-gram length of at least 3) are refused.
///
/// A JSON index is `"json"`, or an object mapping `"json"` to its options:
///
/// ```text
/// { "json": { "sealed_root": <bool>, "ordered": [<path>, …] } }
/// ```
///
/// `sealed_root` defaults to `true` and `ordered` to none
/// ([`JsonOptions::default`]); each path in `ordered` is text
/// [`JsonPath::parse`](crate::index::json::JsonPath::parse) takes, such as
/// `"$.age"` or `"$.orders[*].total"`, and one it refuses, or one that
/// names an array position (`"$.scores[2]"`), refuses the index. A data plan
/// reads and writes the JSON index and refuses to run it
/// ([`Reason::JsonIndexPending`]): the engine's typed path produces a JSON
/// document, and the binding's half is not written yet. The other four
/// indexes have no options and no object form.
///
/// Serialized (it is `Serialize`), an index writes the string whenever the
/// options are the defaults and the object otherwise, with every option but
/// `short_words`, which it writes only when it is on. So a plan with
/// default options writes each index as its bare key.
impl IndexSpec {
    /// The index a bare key names, under default options, or `None` for a
    /// string that is not an index key.
    pub fn parse(key: &str) -> Option<Self> {
        Some(match key {
            "eq" => IndexSpec::Equality,
            "match" => IndexSpec::Match(MatchOptions::default()),
            "ore" => IndexSpec::Ore,
            "ope" => IndexSpec::Ope,
            "ore_block" => IndexSpec::OreBlock,
            "json" => IndexSpec::Json(JsonOptions::default()),
            _ => return None,
        })
    }

    /// Read an index from its wire form's frame (see the
    /// [type docs](Self#wire-form)).
    ///
    /// # Errors
    ///
    /// [`Error::Plan`] for a match option that is mistyped, out of bounds,
    /// or refused beside another option. The reason names the option:
    /// [`Reason::MatchTokenizer`], [`Reason::MatchDowncase`],
    /// [`Reason::MatchShortWords`], [`Reason::MatchK`] or
    /// [`Reason::MatchM`].
    ///
    /// [`Error::Plan`] ([`Reason::UnknownOutput`]) in three cases:
    ///
    /// - The value is neither an index key nor a match options object.
    /// - An options object has a key that is not an option.
    /// - The bytes are not one frame. An option given twice is refused by
    ///   the frame.
    ///
    /// The error names no field: the plan parser names it.
    pub fn from_frame(frame: vitaminc_protected::ProtectedRef<'_, [u8]>) -> Result<Self, Error> {
        let wire =
            recipher_frame::serde::from_slice::<IndexWire>(frame.risky_ref()).map_err(|e| {
                Error::bad_plan(match_option_reason(e.path()).unwrap_or(Reason::UnknownOutput))
            })?;
        IndexSpec::try_from(wire).map_err(Error::bad_plan)
    }

    /// Whether the scheme defines this index's term for `value`: whether it
    /// is one scalar the index takes. Equality takes every scalar vitaminc
    /// gives an equality domain (an integer, a float, text, bytes, a date,
    /// timestamp, decimal or uuid, and a null), not a boolean. Match
    /// takes text. ORE, OPE and block ORE take an integer of 16 bits or
    /// wider, a float, text, a date, a timestamp or a decimal; not bytes, a
    /// boolean, an 8-bit integer or a uuid. A match index's options do not
    /// change what it takes.
    ///
    /// This is the one table: [`term`] refuses exactly what it refuses, and
    /// checking it first is how a binding refuses a bad request at its
    /// boundary, before a keyset is resolved or anything is derived. It says
    /// nothing about whether the value's text normalizes; that is found when
    /// the term is derived.
    ///
    /// ```
    /// use stack_encrypt::target::IndexSpec;
    ///
    /// assert!(IndexSpec::Equality.defines(34u32));
    /// assert!(IndexSpec::Equality.defines(1.5f64));
    /// assert!(!IndexSpec::Equality.defines(true));
    /// assert!(!IndexSpec::Ore.defines(true));
    /// assert!(!IndexSpec::Ope.defines(vec![1u32, 2]));
    /// ```
    pub fn defines<P: Encrypt>(&self, value: P) -> bool {
        value
            .visit(OneScalar::new(
                |ty: Option<Logical>, value: Physical<'_>| {
                    if self.takes(ty, &value) {
                        Ok(())
                    } else {
                        Err(None)
                    }
                },
            ))
            .is_ok()
    }

    /// The table [`defines`](Self::defines) reads, over one scalar.
    pub(super) fn takes(&self, ty: Option<Logical>, value: &Physical<'_>) -> bool {
        match self {
            // vitaminc's table: a kind with an equality domain, a null's
            // among them (`vitaminc-normalize` 0.8).
            IndexSpec::Equality => domain_of(ty, value).is_some(),
            IndexSpec::Match(_) => ty.is_none() && matches!(value, Physical::Text(_)),
            IndexSpec::Ore | IndexSpec::Ope | IndexSpec::OreBlock => ordered(ty, value),
            // A document, not a scalar: the dynamic path has no term for it
            // yet, and the typed path takes a `serde_json::Value`.
            IndexSpec::Json(_) => false,
        }
    }
}

/// Whether the order indexes (CLLW ORE and OPE, and block ORE) order this
/// scalar: an integer of 16 bits or wider, a float, text, or a date,
/// timestamp or decimal in range.
///
/// Not a boolean, and not an 8-bit integer: an order term over so small a
/// domain reveals too much, which rows hold `true`, or each row's rank
/// among 256 values, which a few known rows resolve to the values. Not
/// bytes and not a UUID, which no ordering operator compares: an order term
/// of either answers no query and reveals the order of the rows. Not a
/// null, `undefined`, or a logical type this build does not know.
///
/// This is the one place the order indexes refuse bytes and a UUID.
fn ordered(ty: Option<Logical>, value: &Physical<'_>) -> bool {
    match ty {
        None => match value {
            Physical::Int(Int::I8(_) | Int::U8(_)) | Physical::Null | Physical::Bool(_) => false,
            Physical::Int(_) | Physical::Float(_) | Physical::Text(_) => true,
            Physical::Bytes(_) => false,
        },
        Some(Logical::Date) => Date::from_scalar(ty, *value).is_some(),
        Some(Logical::Timestamp(_)) => Timestamp::from_scalar(ty, *value).is_some(),
        Some(Logical::Decimal { .. }) => Decimal::from_scalar(ty, *value).is_some(),
        // A UUID, `undefined`, and every logical type this build does not
        // order.
        Some(_) => false,
    }
}

/// An index in its wire form: its key, or for a match index under options
/// other than the defaults, a one-entry object mapping `"match"` to them,
/// `short_words` only when it is on (see [`IndexSpec`'s docs](IndexSpec#wire-form)).
impl Serialize for IndexSpec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "lowercase")]
        enum Out<'a> {
            Eq,
            #[serde(rename = "match")]
            DefaultMatch,
            Match(MatchOut),
            Ore,
            Ope,
            #[serde(rename = "ore_block")]
            OreBlock,
            #[serde(rename = "json")]
            DefaultJson,
            Json(JsonOut<'a>),
        }
        #[derive(Serialize)]
        struct JsonOut<'a> {
            sealed_root: bool,
            ordered: &'a BTreeSet<JsonPath>,
        }
        #[derive(Serialize)]
        struct MatchOut {
            tokenizer: TokenizerOut,
            downcase: bool,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            short_words: bool,
            k: u64,
            m: u64,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "lowercase")]
        enum TokenizerOut {
            Standard,
            Ngram(u64),
        }
        match self {
            IndexSpec::Equality => Out::Eq,
            IndexSpec::Match(options) if *options == MatchOptions::default() => Out::DefaultMatch,
            IndexSpec::Match(options) => Out::Match(MatchOut {
                tokenizer: match options.tokenizer {
                    Tokenizer::Standard => TokenizerOut::Standard,
                    Tokenizer::Ngram { length } => TokenizerOut::Ngram(length as u64),
                },
                downcase: options.downcase,
                short_words: options.short_words,
                k: options.k as u64,
                m: u64::from(options.m),
            }),
            IndexSpec::Ore => Out::Ore,
            IndexSpec::Ope => Out::Ope,
            IndexSpec::OreBlock => Out::OreBlock,
            IndexSpec::Json(options) if *options == JsonOptions::default() => Out::DefaultJson,
            IndexSpec::Json(options) => Out::Json(JsonOut {
                sealed_root: options.sealed_root,
                ordered: &options.ordered,
            }),
        }
        .serialize(s)
    }
}

/// An index in its wire form, as serde reads it from a frame (see
/// [`IndexSpec`'s docs](IndexSpec#wire-form)): a key, or for a match or
/// JSON index a one-entry object mapping its key to its options. A bare
/// `"match"`, and `{"match": null}`, are the default match options, and
/// likewise `"json"`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum IndexWire {
    Eq,
    Match(Option<MatchWire>),
    Ore,
    Ope,
    #[serde(rename = "ore_block")]
    OreBlock,
    Json(Option<JsonWire>),
}

/// A match index's options are checked here, after the frame is read, so
/// that a refusal names the option it is about.
impl TryFrom<IndexWire> for IndexSpec {
    type Error = Reason;

    fn try_from(index: IndexWire) -> Result<Self, Reason> {
        Ok(match index {
            IndexWire::Eq => IndexSpec::Equality,
            IndexWire::Match(None) => IndexSpec::Match(MatchOptions::default()),
            IndexWire::Match(Some(options)) => IndexSpec::Match(options.options()?),
            IndexWire::Ore => IndexSpec::Ore,
            IndexWire::Ope => IndexSpec::Ope,
            IndexWire::OreBlock => IndexSpec::OreBlock,
            IndexWire::Json(options) => IndexSpec::Json(options.map(|o| o.0).unwrap_or_default()),
        })
    }
}

/// The reason for a frame error inside a match index's options. The path's
/// key after `"match"` names the option. `None` when the path names no
/// option. An unknown option is not on the path, since serde refuses it at
/// the options object, so it has no reason here.
pub(super) fn match_option_reason(path: &[recipher_frame::serde::PathSegment]) -> Option<Reason> {
    use recipher_frame::serde::PathSegment::Key;
    let at = path
        .iter()
        .position(|segment| matches!(segment, Key(key) if key == "match"))?;
    match path.get(at + 1)? {
        Key(key) => match key.as_str() {
            "tokenizer" => Some(Reason::MatchTokenizer),
            "downcase" => Some(Reason::MatchDowncase),
            "short_words" => Some(Reason::MatchShortWords),
            "k" => Some(Reason::MatchK),
            "m" => Some(Reason::MatchM),
            _ => None,
        },
        _ => None,
    }
}

/// A JSON index's options object: each option optional, defaulting to
/// [`JsonOptions::default`]'s, and each ordered path parsed.
#[derive(Deserialize)]
#[serde(try_from = "JsonOptionsWire")]
pub(super) struct JsonWire(pub(super) JsonOptions);

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct JsonOptionsWire {
    sealed_root: bool,
    ordered: BTreeSet<JsonPath>,
}

impl Default for JsonOptionsWire {
    fn default() -> Self {
        Self {
            sealed_root: JsonOptions::default().sealed_root,
            ordered: BTreeSet::new(),
        }
    }
}

/// Each ordered path was parsed as it was read ([`JsonPath`]'s
/// `Deserialize`); what is left to refuse is a path naming a position,
/// which no ordering reaches.
impl TryFrom<JsonOptionsWire> for JsonWire {
    type Error = crate::index::TermError;
    fn try_from(wire: JsonOptionsWire) -> Result<Self, Self::Error> {
        let options = JsonOptions {
            sealed_root: wire.sealed_root,
            ordered: wire.ordered,
        };
        options.check()?;
        Ok(JsonWire(options))
    }
}

/// A match index's options object as the frame holds it: each option
/// optional, defaulting to [`MatchOptions::default`]'s. The integers are
/// read as `u64` and narrowed by [`options`](Self::options). So a value
/// too wide for the option is refused with the option's reason.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct MatchWire {
    tokenizer: TokenizerWire,
    downcase: bool,
    short_words: bool,
    k: u64,
    m: u64,
}

impl Default for MatchWire {
    fn default() -> Self {
        let MatchOptions {
            tokenizer,
            downcase,
            short_words,
            k,
            m,
        } = MatchOptions::default();
        Self {
            tokenizer: match tokenizer {
                Tokenizer::Standard => TokenizerWire::Standard,
                Tokenizer::Ngram { length } => TokenizerWire::Ngram(length as u64),
            },
            downcase,
            short_words,
            k: k as u64,
            m: u64::from(m),
        }
    }
}

/// `"standard"`, or `{"ngram": <length>}`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum TokenizerWire {
    Standard,
    Ngram(u64),
}

impl MatchWire {
    /// The options, checked against the match scheme's bounds, or the
    /// reason that names the option the scheme refuses.
    pub(super) fn options(self) -> Result<MatchOptions, Reason> {
        let options = MatchOptions {
            tokenizer: match self.tokenizer {
                TokenizerWire::Standard => Tokenizer::Standard,
                TokenizerWire::Ngram(length) => Tokenizer::Ngram {
                    length: usize::try_from(length).map_err(|_| Reason::MatchTokenizer)?,
                },
            },
            downcase: self.downcase,
            short_words: self.short_words,
            k: usize::try_from(self.k).map_err(|_| Reason::MatchK)?,
            m: u32::try_from(self.m).map_err(|_| Reason::MatchM)?,
        };
        match options.check() {
            Ok(_) => Ok(options),
            Err((MatchOption::Tokenizer, _)) => Err(Reason::MatchTokenizer),
            Err((MatchOption::ShortWords, _)) => Err(Reason::MatchShortWords),
            Err((MatchOption::K, _)) => Err(Reason::MatchK),
            Err((MatchOption::M, _)) => Err(Reason::MatchM),
        }
    }
}

/// Derive one index term's frozen byte encoding, as a query sends it. A
/// match term keeps the tokens a query keeps. With
/// [`short_words`](MatchOptions::short_words) on, the value's short words
/// are tokens only when its whole text is shorter than one n-gram. So the
/// term of "Mike Ng" is its trigrams alone. The record path stores the word
/// token beside them.
///
/// # Examples
///
/// A probe for a value a binding decoded derives the bytes the typed path
/// derives for the same value under the same context:
///
/// ```
/// use stack_encrypt::dynamic::{context, term};
/// use stack_encrypt::index::EqualityTerm;
/// use stack_encrypt::target::IndexSpec;
/// use stack_encrypt::{AsProtectedRef, EncryptInto, StackCipher};
///
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
/// // With no `.kms(..)`, the cipher uses ZeroKMS. It reads credentials from
/// // the environment, or from the profile that `npx stash auth login` writes.
/// let cipher = StackCipher::builder()
/// #     .kms(stack_encrypt::kms::FakeDataKeySource::new())
///     .init()
///     .await?;
/// let keyset = cipher.default_keyset();
///
/// // `["users", "age"]`, as a binding writes it.
/// let ctx = context(recipher_frame::serde::to_vec(&("users", "age"))?.as_protected_ref())?;
/// let probe = term(&keyset, &34u32, &IndexSpec::Equality, ctx.clone()).await?;
/// let typed: EqualityTerm = 34u32.encrypt_into_with_context(&keyset, ctx).await?;
/// assert_eq!(probe, typed.into_bytes().to_vec());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// The record path runs the same derivation as an [`Index`] of a
/// [`OwnedFrame`] field. It is local to the keyset cipher, so the await
/// settles a pending that has nothing to request.
///
/// # Errors
///
/// [`Error::Term`] if the value is not one scalar the index takes
/// ([`IndexSpec::defines`] is the table, and checking it first is how a
/// binding turns this into a boundary rejection). [`Error::Cipher`] if the
/// derivation itself fails: text with a code point unassigned in Unicode 16
/// ([`TermError::Normalize`]), or the one query value the engine refuses,
/// match text that cuts no token under the index's options
/// ([`TermError::EmptyTermText`]), whose filter would match every row. That
/// refusal is the query path's alone; the record path stores such a value
/// as the empty filter, which no query matches.
pub async fn term<'c, K, P, D>(
    cipher: &KeysetCipher<'_, K>,
    value: P,
    kind: &IndexSpec,
    context: NonEmpty<D>,
) -> Result<Vec<u8>, Error>
where
    K: DataKeySource + IndexKeySource + Sync + 'static,
    P: Encrypt + EncryptRef,
    D: IntoPrfContext<'c>,
{
    // A value the index does not take is refused as that kind, first. The
    // checks read the value in place.
    if !kind.defines(value.lend()) {
        return Err(Error::Term {
            field: None,
            kind: kind.clone(),
        });
    }
    // Then the query refusals, as `query_term` makes them: a probe is a
    // query, so match text that cuts no token is refused here rather than
    // derived as the empty filter a stored value keeps. The value is read
    // as it is, not re-framed, so every scalar `defines` takes is one a
    // probe takes.
    prepare_probe(kind, value.lend())?;
    derive(cipher, value, kind, context, Side::Query)?
        .await
        .map(TermBytes::into_bytes)
        .map_err(Error::Cipher)
}

/// The query refusals of a probe of `value` through `kind`: the `index`
/// module's rules, as `query_term` applies them to a field's input.
///
/// # Errors
///
/// [`Error::Cipher`] with the term error, as `query_term`.
fn prepare_probe<P: Encrypt>(kind: &IndexSpec, value: P) -> Result<(), Error> {
    let refused = |error: TermError| Error::Cipher(error.into());
    let text_rule = |value: P, rule: &dyn Fn(&str) -> Result<(), TermError>| {
        value
            .visit(OneScalar::new(
                |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                    (None, Physical::Text(text)) => Ok(rule(text)),
                    _ => Err(None),
                },
            ))
            // Not one text scalar: nothing to refuse here.
            .unwrap_or(Ok(()))
            .map_err(refused)
    };
    match kind {
        IndexSpec::Equality => crate::index::query::equality(value).map_err(refused),
        IndexSpec::Match(options) => text_rule(value, &|text| {
            crate::index::query::match_tokens(text, options).map(drop)
        }),
        IndexSpec::Ore | IndexSpec::Ope => {
            text_rule(value, &|text| crate::index::query::order_text(text, false))
        }
        IndexSpec::OreBlock => {
            text_rule(value, &|text| crate::index::query::order_text(text, true))
        }
        IndexSpec::Json(_) => Ok(()),
    }
}

/// An index term in its frozen byte encoding, as a binding stores and
/// compares it: the raw 32 PRF bytes of an equality term, a match term's
/// positions, the raw CLLW bytes of an ORE or OPE term (see
/// [`index`](crate::index)'s byte encodings).
///
/// The term type of [`IndexSpec`]'s [`Index`] impl: a term derived through
/// the dynamic path has no Rust term type to be, since the index was named
/// as data, so it is its bytes. Those bytes are exactly the typed term's
/// (`EqualityTerm::into_bytes`, `OreTerm::to_bytes`, …), which is what
/// makes a Rust-written term and a binding's probe compare.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TermBytes(Vec<u8>);

impl TermBytes {
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, owned.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for TermBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Walk `value` to its one scalar and derive `kind`'s term there, for
/// `side` ([`Side`]). A stored value's term and a query's term differ only
/// for a match index with short words on. Nothing is
/// requested: a term is derived by the keyset cipher's own PRF, so the
/// pending is ready when it is built.
///
/// # Errors
///
/// [`Error::Term`] if the value is not one scalar `kind` takes, and
/// [`Error::Cipher`] for text the index cannot normalize. The query
/// refusals are not here: a caller that derives a query term has checked
/// the input first, as [`query_term`](super::query_term) and
/// [`verify`](super::verify) do, and the record path stores match text with
/// no token as the empty filter.
pub(super) fn derive<'a, 'c, K: 'static, P, D>(
    cipher: &'a KeysetCipher<'_, K>,
    value: P,
    kind: &IndexSpec,
    context: NonEmpty<D>,
    side: Side,
) -> Result<Pending<'a, TermBytes, K>, Error>
where
    P: Encrypt,
    D: IntoPrfContext<'c>,
{
    value
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| {
                scalar_term(cipher, kind, ty, value, context, side)
            },
        ))
        .map_err(|refused| {
            refused.0.unwrap_or(Error::Term {
                field: None,
                kind: kind.clone(),
            })
        })
}

/// The term of one scalar: [`IndexSpec::takes`] decides whether there is
/// one, and each arm is the operation a Rust caller would have named for
/// the scalar's type, so the bytes are the typed path's.
///
/// `None` is a scalar the index does not take; the caller names the index.
fn scalar_term<'a, 'c, K: 'static, D>(
    cipher: &'a KeysetCipher<'_, K>,
    kind: &IndexSpec,
    ty: Option<Logical>,
    value: Physical<'_>,
    context: NonEmpty<D>,
    side: Side,
) -> Result<Pending<'a, TermBytes, K>, Option<Error>>
where
    D: IntoPrfContext<'c>,
{
    if !kind.takes(ty, &value) {
        return Err(None);
    }
    let unnormalized = |error: NormalizeError| Some(Error::Cipher(TermError::from(error).into()));
    match kind {
        IndexSpec::Equality => {
            let normalized = normalize(ty, value).map_err(unnormalized)?;
            Ok(cipher
                .equality_term_normalized(normalized, context)
                .map(|term| TermBytes(term.into_bytes().to_vec())))
        }
        IndexSpec::Match(options) => {
            let Physical::Text(text) = value else {
                return Err(None);
            };
            Ok(cipher
                .match_terms_under::<DefaultMatch>(text, context, options.clone(), side)
                .map(|terms| TermBytes(terms.to_bytes())))
        }
        IndexSpec::Ore => order_of(cipher, OrderIndex::Ore, ty, value, context).ok_or(None),
        IndexSpec::Ope => order_of(cipher, OrderIndex::Ope, ty, value, context).ok_or(None),
        IndexSpec::OreBlock => {
            order_of(cipher, OrderIndex::OreBlock, ty, value, context).ok_or(None)
        }
        // `takes` refused it above: no scalar is a document.
        IndexSpec::Json(_) => Err(None),
    }
}

/// The order index a scalar's term is derived under.
#[derive(Clone, Copy)]
enum OrderIndex {
    Ore,
    Ope,
    OreBlock,
}

/// An order index's term per scalar, each handed to the encryptor as the
/// Rust type the typed path would have named; `None` for a scalar it does
/// not order ([`ordered`]).
///
/// Text is read where the walk holds it, and not copied: each term makes
/// the scalar's order encoding first, under `Protected`, so nothing is
/// freed with the plaintext still in it, in a guest's linear memory, where
/// the host can read it.
///
/// Each scalar is encoded at the target of the Rust type named here
/// ([`Orderable`]), as on the typed path: text by its case and accent
/// fold, so `café` precomposed or with a combining accent, and `Café`, tie.
/// A date, timestamp or decimal is read into its [`value`](crate::value)
/// type, so it is ordered as one, never as the bare integer it is held as.
fn order_of<'a, 'c, K: 'static, D>(
    cipher: &'a KeysetCipher<'_, K>,
    index: OrderIndex,
    ty: Option<Logical>,
    value: Physical<'_>,
    context: NonEmpty<D>,
) -> Option<Pending<'a, TermBytes, K>>
where
    D: IntoPrfContext<'c>,
{
    match ty {
        None => {}
        Some(Logical::Date) => {
            return Some(order(cipher, index, Date::from_scalar(ty, value)?, context))
        }
        Some(Logical::Timestamp(_)) => {
            return Some(order(
                cipher,
                index,
                Timestamp::from_scalar(ty, value)?,
                context,
            ))
        }
        Some(Logical::Decimal { .. }) => {
            return Some(order(
                cipher,
                index,
                Decimal::from_scalar(ty, value)?,
                context,
            ))
        }
        Some(_) => return None,
    }
    Some(match value {
        Physical::Int(Int::I16(v)) => order(cipher, index, v, context),
        Physical::Int(Int::I32(v)) => order(cipher, index, v, context),
        Physical::Int(Int::I64(v)) => order(cipher, index, v, context),
        Physical::Int(Int::I128(v)) => order(cipher, index, v, context),
        Physical::Int(Int::U16(v)) => order(cipher, index, v, context),
        Physical::Int(Int::U32(v)) => order(cipher, index, v, context),
        Physical::Int(Int::U64(v)) => order(cipher, index, v, context),
        Physical::Int(Int::U128(v)) => order(cipher, index, v, context),
        Physical::Float(Float::F32(v)) => order(cipher, index, v, context),
        Physical::Float(Float::F64(v)) => order(cipher, index, v, context),
        Physical::Text(t) => order(cipher, index, t, context),
        _ => return None,
    })
}

/// The term of `value` under `index`, encoded at the target of its own
/// type ([`Orderable`]).
fn order<'a, 'c, K: 'static, T, D>(
    cipher: &'a KeysetCipher<'_, K>,
    index: OrderIndex,
    value: T,
    context: NonEmpty<D>,
) -> Pending<'a, TermBytes, K>
where
    T: Orderable,
    D: IntoPrfContext<'c>,
{
    order_at(cipher, index, target_of::<T>(), value, context)
}

/// The term of `value` under `index`, encoded as `target`. The term's
/// bytes are its frozen encoding: the raw CLLW ciphertext, or the
/// serialised block ORE one.
fn order_at<'a, 'c, K: 'static, V, D>(
    cipher: &'a KeysetCipher<'_, K>,
    index: OrderIndex,
    target: OrderTarget,
    value: V,
    context: NonEmpty<D>,
) -> Pending<'a, TermBytes, K>
where
    V: Encrypt,
    D: IntoPrfContext<'c>,
{
    let context = context.into_prf_context().into_owned();
    match index {
        OrderIndex::Ore => order_pending(
            cipher,
            target,
            value,
            context,
            order_error,
            |prf, encoding, context| {
                ore(prf, encoding, context).map(|term| TermBytes(term.as_ref().to_vec()))
            },
        ),
        OrderIndex::Ope => order_pending(
            cipher,
            target,
            value,
            context,
            order_error,
            |prf, encoding, context| {
                ope(prf, encoding, context).map(|term| TermBytes(term.as_ref().to_vec()))
            },
        ),
        OrderIndex::OreBlock => order_pending(
            cipher,
            target,
            value,
            context,
            ore_block_error,
            |prf, encoding, context| {
                ore_block(prf, encoding, context).map(|term| TermBytes(term.into_bytes()))
            },
        ),
    }
}

/// A sink that takes one scalar and hands it to `F`, and refuses anything
/// else: a sequence, a map or a passthrough has no term.
///
/// It refuses with [`Refused`], whose `None` is "not a scalar this index
/// takes" (the caller names the index) and whose `Some` is the error `F`
/// returned or the walk failed with.
pub(super) struct OneScalar<F>(F);

impl<F> OneScalar<F> {
    pub(super) fn new(f: F) -> Self {
        Self(f)
    }
}

/// Why a [`OneScalar`] walk stopped. A source that fails, rather than
/// describing a value, is `None`, as a value with no term is.
pub(super) struct Refused(pub(super) Option<Error>);

impl SinkError for Refused {
    fn source(_: SourceError) -> Self {
        Self(None)
    }
}

impl<T, F> Sink for OneScalar<F>
where
    F: FnOnce(Option<Logical>, Physical<'_>) -> Result<T, Option<Error>>,
{
    type Ok = T;
    type Error = Refused;
    type Seq = NoContainer<T>;
    type Map = NoContainer<T>;

    fn scalar(self, ty: Option<Logical>, value: Physical<'_>) -> Result<T, Refused> {
        (self.0)(ty, value).map_err(Refused)
    }

    /// A typed null is a null to a term: its type hides its length when
    /// sealed, which a term does not seal.
    fn typed_null(self, _: FixedType) -> Result<T, Refused> {
        self.scalar(None, Physical::Null)
    }

    fn seq(self, _: Option<usize>) -> Result<NoContainer<T>, Refused> {
        Err(Refused(None))
    }

    fn map(self, _: Option<usize>) -> Result<NoContainer<T>, Refused> {
        Err(Refused(None))
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<T, Refused> {
        Err(Refused(None))
    }
}

/// The container sinks a [`OneScalar`] never makes: it refuses a sequence
/// or a map before one exists, so this type has no values and its methods
/// cannot be called.
pub(super) enum NoContainer<T> {
    #[allow(dead_code)]
    Never(Infallible, PhantomData<T>),
}

impl<T> NoContainer<T> {
    fn unreachable(&self) -> ! {
        match *self {
            NoContainer::Never(never, _) => match never {},
        }
    }
}

impl<T> Sink for NoContainer<T> {
    type Ok = T;
    type Error = Refused;
    type Seq = Self;
    type Map = Self;

    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<T, Refused> {
        self.unreachable()
    }

    fn typed_null(self, _: FixedType) -> Result<T, Refused> {
        self.unreachable()
    }

    fn seq(self, _: Option<usize>) -> Result<Self, Refused> {
        self.unreachable()
    }

    fn map(self, _: Option<usize>) -> Result<Self, Refused> {
        self.unreachable()
    }

    fn passthrough<P: ?Sized + EncryptRef>(self, _: &P) -> Result<T, Refused> {
        self.unreachable()
    }
}

impl<T> SeqSink for NoContainer<T> {
    type Ok = T;
    type Error = Refused;
    type Element<'s>
        = Self
    where
        Self: 's;

    fn element(&mut self) -> Result<Self, Refused> {
        self.unreachable()
    }

    fn end(self) -> Result<T, Refused> {
        self.unreachable()
    }
}

impl<T> MapSink for NoContainer<T> {
    type Ok = T;
    type Error = Refused;
    type Entry<'s>
        = Self
    where
        Self: 's;

    fn entry(&mut self, _: &str) -> Result<Self, Refused> {
        self.unreachable()
    }

    fn end(self) -> Result<T, Refused> {
        self.unreachable()
    }
}

/// An [`IndexSpec`] is an [`Index`] of an [`OwnedFrame`]: the index named as
/// data, over a plaintext whose type is known only when it arrives. Its
/// `operation` is [`term`]'s derivation wrapped as a description, which
/// walks the frame in place to its one scalar, so a field lowered from data
/// runs through the same `indexed()` and `zip` every other field does, and
/// its term is a [`TermBytes`]. Rust code that runs the combinators over a
/// `OwnedFrame` names its indexes this way too
/// (`indexed((IndexSpec::Equality, IndexSpec::Ore))`), and is then the same
/// declaration as a data plan's.
///
/// A value the index does not take (a container, a boolean under ORE)
/// fails the description when it runs, with the dynamic [`Error::Term`]
/// inside [`crate::Error::Input`]; a plan lowered from data refuses it
/// before that, at its boundary ([`admits`](super::admits)).
impl Index<OwnedFrame> for IndexSpec {
    type Term = TermBytes;
    fn spec(&self) -> IndexSpec {
        self.clone()
    }
    fn operation<'s, K: 'static, M: WipeSource<'s, OwnedFrame>>(
        &self,
    ) -> Encryption<'s, OwnedFrame, TermBytes, K, CallerContext, M> {
        spec_operation(self.clone(), Side::Stored)
    }
    fn query_operation<'s, K: 'static, M: WipeSource<'s, OwnedFrame>>(
        &self,
    ) -> Encryption<'s, OwnedFrame, TermBytes, K, CallerContext, M> {
        spec_operation(self.clone(), Side::Query)
    }
}

/// The description that derives `spec`'s term of an [`OwnedFrame`] for
/// `side`: [`derive`](fn@derive), under the query context.
fn spec_operation<'s, K: 'static, M: WipeSource<'s, OwnedFrame>>(
    spec: IndexSpec,
    side: Side,
) -> Encryption<'s, OwnedFrame, TermBytes, K, CallerContext, M> {
    chosen(
        move |source: Source<'_, OwnedFrame>, cipher, cx: CallerContext| {
            // A term derives under the query context: the scopes, with no
            // binding.
            let (query, stored) = (cx.query(), cx.stored());
            let context = match cx.validated() {
                Ok(context) => CallerContext::query_nonempty(context),
                Err(error) => return Pending::failed(cipher, error),
            };
            match derive(cipher, source.view(), &spec, context, side) {
                Ok(pending) => pending.under_context(query, stored),
                Err(error) => Pending::failed(cipher, error.into_crate()),
            }
        },
    )
}

#[cfg(test)]
mod tests;

/// The typed side's lowering meets the wire form: an `Index`'s `spec()` is
/// what a saved plan writes, so its options must survive the trip.
#[cfg(test)]
mod wire_form {
    use super::*;
    use crate::dynamic::test_frame::Tree;
    use vitaminc_protected::AsProtectedRef as _;

    fn index_of(value: &Tree) -> Result<IndexSpec, Error> {
        IndexSpec::from_frame(
            crate::dynamic::test_frame::frame_of(value)
                .as_protected_ref()
                .as_deref(),
        )
    }
    use crate::index::{MatchConfig, Tokenizer};
    use crate::target::{Equality, Index, Match, Ope, Ore};

    /// Whole words, case kept: not the default configuration.
    struct Words;
    impl MatchConfig for Words {
        fn options() -> MatchOptions {
            MatchOptions {
                tokenizer: Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 4,
                m: 512,
            }
        }
    }

    #[test]
    fn every_typed_index_round_trips_through_the_wire_form() {
        let specs = [
            Index::<String>::spec(&Equality),
            Index::<String>::spec(&Match),
            Index::<String>::spec(&Match::<Words>::new()),
            Index::<String>::spec(&Ore),
            Index::<String>::spec(&Ope),
        ];
        for spec in specs {
            assert_eq!(
                index_of(&crate::dynamic::test_frame::value_of(&spec)).expect("reads back"),
                spec,
                "{spec:?} survives the data form"
            );
        }
    }

    #[test]
    fn a_default_match_index_is_the_bare_match_key() {
        let spec = Index::<String>::spec(&Match);
        assert!(matches!(
            crate::dynamic::test_frame::value_of(&spec),
            Tree::String(key) if key == "match"
        ));
    }

    #[test]
    fn a_match_index_with_other_options_keeps_them_never_rewritten() {
        let spec = Index::<String>::spec(&Match::<Words>::new());
        assert_eq!(spec, IndexSpec::Match(Words::options()));
        assert!(
            matches!(crate::dynamic::test_frame::value_of(&spec), Tree::Object(_)),
            "non-default options are written, not dropped"
        );
    }
}
