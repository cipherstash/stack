//! One index term for a runtime value.
//!
//! A value arrives here as anything that describes itself to vitaminc
//! ([`Encrypt`]): a transport frame a guest walks in place, a
//! [`OwnedFrame`] the engine holds, a Rust value. It is walked to the one
//! scalar it must be, and the term derives there, from the scalar vitaminc
//! hands the sink, so this module restates none of vitaminc's vocabulary.
//! The derivation is the typed path's. That makes a term a cross-language
//! contract: an equality term for a frame that contains `34` is the term
//! that `34u32` derives as an [`EqualityTerm`](crate::sem::EqualityTerm).
//!
//! - **Equality** normalizes the scalar with `vitaminc-normalize` and runs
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
//! Same caveat as [`crate::sem`]: a term derived here is bound to the
//! context you pass and to nothing else. Use it to *query*. A term that is
//! going to be **stored** should come from the record path, where it shares
//! one context with the ciphertext beside it.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::marker::PhantomData;

use stack_kms::{DataKeySource, IndexKeySource};
use vitaminc_aead::frame::OwnedFrame;
use vitaminc_aead::plaintext::{
    Error as SinkError, FixedType, Float, Int, Logical, MapSink, Physical, SeqSink, Sink,
    SourceError,
};
use vitaminc_aead::{EncryptRef, FromScalar};
use vitaminc_normalize::{domain_of, normalize, NormalizeError};

use serde::{Deserialize, Serialize, Serializer};

use super::{Error, Reason};
use crate::json::{JsonOptions, JsonPath};
use crate::sem::{
    ope, order_error, order_pending, ore, ore_block, ore_block_error, target_of, DefaultMatch,
    MatchOption, MatchOptions, Side, TermError, Tokenizer,
};
use crate::target::{
    chosen, CallerContext, Encryption, Index, IndexSpec, Pending, Source, WipeSource,
};
use crate::value::{Date, Decimal, Timestamp};
use crate::Orderable;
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
/// [`JsonPath::parse`](crate::json::JsonPath::parse) takes, such as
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
    type Error = crate::sem::TermError;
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
/// use stack_encrypt::sem::EqualityTerm;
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

/// The query refusals of a probe of `value` through `kind`: the `sem`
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
        IndexSpec::Equality => crate::sem::query::equality(value).map_err(refused),
        IndexSpec::Match(options) => text_rule(value, &|text| {
            crate::sem::query::match_tokens(text, options).map(drop)
        }),
        IndexSpec::Ore | IndexSpec::Ope => {
            text_rule(value, &|text| crate::sem::query::order_text(text, false))
        }
        IndexSpec::OreBlock => text_rule(value, &|text| crate::sem::query::order_text(text, true)),
        IndexSpec::Json(_) => Ok(()),
    }
}

/// An index term in its frozen byte encoding, as a binding stores and
/// compares it: the raw 32 PRF bytes of an equality term, a match term's
/// positions, the raw CLLW bytes of an ORE or OPE term (see
/// [`sem`](crate::sem)'s byte encodings).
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
mod tests {
    use super::*;
    use crate::dynamic::test_frame::Tree;
    use crate::dynamic::{context, Output};
    use crate::sem::{EqualityTerm, MatchTerms, OpeTerm, OreTerm, TermError};
    use crate::{nonempty, EncryptInto, StackCipher};
    use stack_kms::FakeDataKeySource;
    use vitaminc_aead::plaintext::Raw;
    use vitaminc_protected::AsProtectedRef as _;
    use vitaminc_protected::Controlled;

    async fn cipher() -> StackCipher<FakeDataKeySource> {
        StackCipher::builder()
            .kms(FakeDataKeySource::new())
            .init()
            .await
            .expect("build cipher")
    }

    /// A JSON index's ordered paths are `JsonPath`s on both sides of the
    /// wire: written as their text, read back parsed, and a text that is
    /// not a path, or a path naming a position, refuses the index.
    #[test]
    fn json_ordered_paths_round_trip_typed() {
        let options = JsonOptions::default()
            .ordering(["$.orders[*].total", r#"$["a.b"]"#])
            .unwrap();
        let spec = IndexSpec::Json(options);
        let wire = serde_json::to_value(&spec).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"json": {"sealed_root": true, "ordered": [r#"$["a.b"]"#, "$.orders[*].total"]}})
        );
        let back = IndexSpec::try_from(serde_json::from_value::<IndexWire>(wire).unwrap()).unwrap();
        assert_eq!(back, spec);
        for refused in [
            serde_json::json!({"json": {"ordered": ["orders"]}}),
            serde_json::json!({"json": {"ordered": ["$.scores[2]"]}}),
        ] {
            assert!(serde_json::from_value::<IndexWire>(refused).is_err());
        }
    }

    /// A pair the scheme refuses fails the run of `IndexSpec`'s public
    /// `Index<OwnedFrame>` with the dynamic `Error::Term` inside the crate
    /// error, and requests nothing: the record path refuses such a pair at
    /// its boundary, a Rust caller running the index directly meets it here.
    #[tokio::test]
    async fn a_refused_pair_fails_the_index_when_it_runs() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let ctx = || CallerContext::from(nonempty!("users/age"));
        for (what, value, kind) in [
            (
                "a boolean under equality",
                Tree::Bool(true),
                IndexSpec::Equality,
            ),
            ("an integer under match", Tree::UInt32(34), default_match()),
            ("a boolean under ore", Tree::Bool(true), IndexSpec::Ore),
            (
                "a container under ope",
                Tree::Array(vec![Tree::UInt32(1)]),
                IndexSpec::Ope,
            ),
        ] {
            let refused = keyset
                .run(
                    Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                        &kind,
                    ),
                    vf(value),
                    ctx(),
                )
                .await;
            match refused {
                Err(crate::Error::Input(inner)) => assert!(
                    matches!(
                        *inner,
                        Error::Term { kind: ref refused_kind, .. } if *refused_kind == kind
                    ),
                    "{what}: the lifted error names the index: {inner:?}"
                ),
                other => panic!("{what}: expected the lifted Error::Term, got {other:?}"),
            }
        }
    }

    /// A term the scheme refuses while a record is written keeps its kind:
    /// text that does not normalize (a code point unassigned in Unicode 16)
    /// under equality or match is the cipher's `TermError::Normalize`, which
    /// a guest reports as a term failure, not boxed as an internal error.
    #[tokio::test]
    async fn a_refused_term_in_a_record_keeps_its_kind() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        for kind in [IndexSpec::Equality, default_match()] {
            let refused = keyset
                .run(
                    Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                        &kind,
                    ),
                    vf(s("a\u{0378}bc")),
                    CallerContext::from(nonempty!("users/bio")),
                )
                .await;
            assert!(
                matches!(
                    refused,
                    Err(crate::Error::Term(crate::sem::TermError::Normalize(_)))
                ),
                "{kind:?}: {refused:?}"
            );
        }
    }

    /// The query path refuses match text with no tokens; the record path,
    /// which runs the same derivation as an index of an `OwnedFrame`, stores
    /// it as the empty filter. Same value, same options, two answers,
    /// because a query with no tokens would match every row and a stored
    /// value with none is matched by no query.
    #[tokio::test]
    async fn match_text_with_no_tokens_is_refused_as_a_query_and_stored_empty() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let ctx = ctx("users/bio");
        for text in ["", "  ", "hi"] {
            let refused = term(&keyset, &s(text), &default_match(), ctx.clone()).await;
            assert!(
                matches!(
                    refused,
                    Err(Error::Cipher(crate::Error::Term(TermError::EmptyTermText)))
                ),
                "{text:?} as a query: {refused:?}"
            );

            let stored: TermBytes = keyset
                .run(
                    Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                        &default_match(),
                    ),
                    vf(s(text)),
                    CallerContext::from(nonempty!("users/bio")),
                )
                .await
                .unwrap_or_else(|error| panic!("{text:?} stores: {error}"));
            assert!(stored.as_bytes().is_empty(), "{text:?} is the empty filter");
        }
        // Text with a token is a query like any other.
        assert!(term(&keyset, &s("hello"), &default_match(), ctx)
            .await
            .is_ok());
    }

    /// Options the index cannot use are refused before the query's text is
    /// tokenised: an n-gram length of zero is `InvalidOptions`, not a panic
    /// in the tokenizer.
    #[tokio::test]
    async fn a_match_query_under_invalid_options_is_refused_not_tokenised() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let ctx = ctx("users/bio");
        let zero = IndexSpec::Match(MatchOptions {
            tokenizer: Tokenizer::Ngram { length: 0 },
            ..MatchOptions::default()
        });
        let refused = term(&keyset, &s("hello"), &zero, ctx).await;
        assert!(
            matches!(
                refused,
                Err(Error::Cipher(crate::Error::Term(
                    TermError::InvalidOptions(_)
                )))
            ),
            "{refused:?}"
        );
    }

    /// A `TermBytes` reads as the typed term's bytes, through every
    /// accessor: `as_bytes`, `as_ref` and `into_bytes` give the same
    /// 32 PRF bytes an `EqualityTerm` holds, for a term derived through
    /// `IndexSpec`'s `Index<OwnedFrame>`.
    #[tokio::test]
    async fn term_bytes_read_as_the_typed_terms_bytes() {
        let cipher = cipher().await;
        let keyset = cipher.default_keyset();
        let typed = 34u32
            .encrypt_into_with_context::<EqualityTerm, _>(&keyset, nonempty!("users/age"))
            .await
            .expect("typed")
            .into_bytes()
            .to_vec();
        assert_eq!(typed.len(), 32);

        let through_value: TermBytes = keyset
            .run(
                Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                    &IndexSpec::Equality,
                ),
                vf(Tree::UInt32(34)),
                CallerContext::from(nonempty!("users/age")),
            )
            .await
            .expect("the dynamic index derives");
        assert_eq!(through_value.as_bytes(), typed.as_slice());
        assert_eq!(through_value.as_ref(), typed.as_slice());
        assert_eq!(through_value.into_bytes(), typed);
    }

    /// A match index under the default options: what a plan's bare
    /// `"match"` names.
    fn default_match() -> IndexSpec {
        IndexSpec::Match(MatchOptions::default())
    }

    /// An index read from the frame of its wire form, as a plan carries it.
    fn index_of(value: &Tree) -> Result<IndexSpec, Error> {
        IndexSpec::from_frame(
            crate::dynamic::test_frame::frame_of(value)
                .as_protected_ref()
                .as_deref(),
        )
    }

    /// A one-part context, read from its frame as a binding sends it.
    fn ctx(label: &str) -> NonEmpty<crate::ContextPiece<'static>> {
        context(
            recipher_frame::serde::to_vec(&label)
                .expect("frames")
                .as_protected_ref(),
        )
        .expect("context")
    }

    fn s(value: &str) -> Tree {
        Tree::String(value.into())
    }

    fn logical(ty: Logical, value: i128) -> OwnedFrame {
        OwnedFrame::of(Raw(Some(ty), Physical::Int(Int::I128(value)))).expect("in range")
    }

    fn decimal(mantissa: i128, scale: u8) -> OwnedFrame {
        logical(Logical::Decimal { scale }, mantissa)
    }

    fn date(days: i128) -> OwnedFrame {
        logical(Logical::Date, days)
    }

    fn instant(nanos: i128) -> OwnedFrame {
        logical(
            Logical::Timestamp(vitaminc_aead::plaintext::TimeUnit::Nanos),
            nanos,
        )
    }

    fn vf(value: Tree) -> OwnedFrame {
        OwnedFrame::of(&value).expect("in the value model")
    }

    fn bytes(value: &[u8]) -> Tree {
        Tree::Bytes(value.to_vec())
    }

    /// One value of every scalar variant.
    fn every_scalar() -> Vec<(&'static str, Tree)> {
        vec![
            ("a bool", Tree::Bool(true)),
            ("an i8", Tree::Int8(-8)),
            ("a u8", Tree::UInt8(200)),
            ("an i32", Tree::Int32(-3)),
            ("an i64", Tree::Int64(-4)),
            ("a u32", Tree::UInt32(34)),
            ("a u64", Tree::UInt64(35)),
            ("an f32", Tree::Float32(1.5)),
            ("an f64", Tree::Float64(2.5)),
            ("text", s("alice")),
            ("bytes", bytes(b"ab")),
        ]
    }

    mod given_a_scalar_the_scheme_defines_the_term_for {
        use super::*;

        /// The contract the derivation exists for: the bytes are the typed
        /// path's, so a probe from any language finds a Rust-written term.
        #[tokio::test]
        async fn derives_the_bytes_the_typed_path_derives() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let ks = &keyset;
            let dynamic = |value: Tree, kind: IndexSpec| {
                let ctx = ctx.clone();
                async move { term(ks, &value, &kind, ctx).await }
            };
            let eq = |t: EqualityTerm| t.into_bytes().to_vec();

            // Equality, per variant with an equality domain.
            macro_rules! equal {
                ($value:expr, $leaf:expr, $label:literal) => {
                    let typed = $value
                        .encrypt_into_with_context::<EqualityTerm, _>(&keyset, nonempty!("users/x"))
                        .await;
                    assert_eq!(
                        dynamic($leaf, IndexSpec::Equality).await.expect("eq"),
                        eq(typed.expect("typed")),
                        concat!($label, " equality")
                    );
                };
            }
            // A null: the one term every null shares (#1298), typed or not.
            equal!(None::<u32>, Tree::Null, "null");
            equal!(None::<String>, Tree::Null, "null as text");
            equal!(-3i32, Tree::Int32(-3), "i32");
            equal!(-4i64, Tree::Int64(-4), "i64");
            equal!(34u32, Tree::UInt32(34), "u32");
            equal!(35u64, Tree::UInt64(35), "u64");
            equal!(1.5f32, Tree::Float32(1.5), "f32");
            equal!(2.5f64, Tree::Float64(2.5), "f64");
            equal!("alice".to_string(), s("alice"), "text");
            equal!(b"ab".to_vec(), bytes(b"ab"), "bytes");

            // Match, text only.
            let typed = String::from("alice smith")
                .encrypt_into_with_context::<MatchTerms, _>(&keyset, nonempty!("users/x"))
                .await
                .expect("typed");
            assert_eq!(
                dynamic(s("alice smith"), default_match())
                    .await
                    .expect("match"),
                typed.to_bytes(),
                "text match"
            );

            // The ordering schemes take every scalar but a boolean and an
            // 8-bit integer; the typed side is spelled once per variant
            // because each is its own type.
            macro_rules! ordered {
                ($value:expr, $leaf:expr, $label:literal) => {
                    let typed = $value
                        .encrypt_into_with_context::<OreTerm<_>, _>(&keyset, nonempty!("users/x"))
                        .await;
                    assert_eq!(
                        dynamic($leaf, IndexSpec::Ore).await.expect("ore"),
                        typed.expect("typed").inner().as_ref().to_vec(),
                        concat!($label, " ore")
                    );
                    let typed = $value
                        .encrypt_into_with_context::<OpeTerm<_>, _>(&keyset, nonempty!("users/x"))
                        .await;
                    assert_eq!(
                        dynamic($leaf, IndexSpec::Ope).await.expect("ope"),
                        typed.expect("typed").inner().as_ref().to_vec(),
                        concat!($label, " ope")
                    );
                };
            }
            ordered!(-3i32, Tree::Int32(-3), "i32");
            ordered!(-4i64, Tree::Int64(-4), "i64");
            ordered!(34u32, Tree::UInt32(34), "u32");
            ordered!(35u64, Tree::UInt64(35), "u64");
            ordered!(1.5f32, Tree::Float32(1.5), "f32");
            ordered!(2.5f64, Tree::Float64(2.5), "f64");
            ordered!("alice".to_string(), s("alice"), "text");
            // A date, a timestamp and a decimal, as their `value` types.
            ordered!(
                crate::value::Date::new(jiff::civil::date(2024, 2, 29)),
                Tree::Typed(Logical::Date, Box::new(Tree::Int32(19_782))),
                "date"
            );
            ordered!(
                crate::value::Timestamp::new(
                    jiff::Timestamp::new(1_700_000_000, 123_456_789).expect("in range")
                )
                .expect("in range"),
                Tree::Typed(
                    Logical::Timestamp(vitaminc_aead::plaintext::TimeUnit::Nanos),
                    Box::new(Tree::Int128(1_700_000_000_123_456_789))
                ),
                "timestamp"
            );
            ordered!(
                crate::value::Decimal::new(rust_decimal::Decimal::new(-123_450, 2)),
                Tree::Typed(
                    Logical::Decimal { scale: 2 },
                    Box::new(Tree::Int128(-123_450))
                ),
                "decimal"
            );

            // A float32 is ordered as the f64 it widens to: `f32`'s target
            // is `F64`, so a dynamic `f32` and the typed `f64` it widens to
            // are one term.
            let ore = term(ks, 1.5f32, &IndexSpec::Ore, ctx.clone()).await;
            let typed: Result<OreTerm<f64>, _> = 1.5f64
                .encrypt_into_with_context(&keyset, nonempty!("users/x"))
                .await;
            assert_eq!(
                ore.expect("ore"),
                typed.expect("typed").inner().as_ref().to_vec()
            );
            let ope = term(ks, 1.5f32, &IndexSpec::Ope, ctx.clone()).await;
            let typed: Result<OpeTerm<f64>, _> = 1.5f64
                .encrypt_into_with_context(&keyset, nonempty!("users/x"))
                .await;
            assert_eq!(
                ope.expect("ope"),
                typed.expect("typed").inner().as_ref().to_vec()
            );
        }

        /// Equality normalizes: every integer width of one number is one
        /// term, and text in two Unicode forms of one string is one term,
        /// whichever path derives it.
        #[tokio::test]
        async fn equality_is_one_term_per_number_and_per_nfc_string() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let eq = |value: Tree| {
                let ctx = ctx.clone();
                let keyset = &keyset;
                async move {
                    term(keyset, &value, &IndexSpec::Equality, ctx)
                        .await
                        .expect("eq")
                }
            };
            let thirty_four = eq(Tree::UInt32(34)).await;
            for width in [Tree::Int32(34), Tree::Int64(34), Tree::UInt64(34)] {
                assert_eq!(eq(width).await, thirty_four, "34 at every width");
            }
            assert_ne!(eq(Tree::Int64(-34)).await, thirty_four, "the sign counts");
            assert_ne!(
                eq(Tree::Float64(34.0)).await,
                thirty_four,
                "a float is not the integer it equals"
            );
            let composed = eq(s("cafe\u{301}")).await;
            assert_eq!(composed, eq(s("caf\u{e9}")).await, "one string in NFC");
            assert_eq!(
                composed,
                String::from("caf\u{e9}")
                    .encrypt_into_with_context::<EqualityTerm, _>(&keyset, nonempty!("users/x"))
                    .await
                    .expect("typed")
                    .into_bytes()
                    .to_vec(),
                "the typed path normalizes too"
            );
        }

        /// A transport frame is walked in place to the term the typed path
        /// derives for the Rust value of the frame's own width: an `i8` is
        /// the `i8` term, a `u128` the `u128` term, under every index that
        /// takes an integer.
        #[tokio::test]
        async fn a_frame_derives_the_terms_its_value_does() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let derive = |frame: Vec<u8>, kind: IndexSpec| {
                let ctx = ctx.clone();
                let keyset = &keyset;
                async move {
                    let frame = vitaminc_aead::Frame::parse(&frame).expect("a frame");
                    term(keyset, frame, &kind, ctx).await.expect("derives")
                }
            };
            macro_rules! typed {
                ($value:expr, $label:literal) => {
                    let frame = vitaminc_aead::to_frame($value)
                        .expect("frames")
                        .risky_ref()
                        .to_vec();
                    assert_eq!(
                        derive(frame.clone(), IndexSpec::Equality).await,
                        $value
                            .encrypt_into_with_context::<EqualityTerm, _>(
                                &keyset,
                                nonempty!("users/x")
                            )
                            .await
                            .expect("typed")
                            .into_bytes()
                            .to_vec(),
                        concat!($label, " eq")
                    );
                    assert_eq!(
                        derive(frame.clone(), IndexSpec::Ore).await,
                        $value
                            .encrypt_into_with_context::<OreTerm<_>, _>(
                                &keyset,
                                nonempty!("users/x")
                            )
                            .await
                            .expect("typed")
                            .inner()
                            .as_ref()
                            .to_vec(),
                        concat!($label, " ore")
                    );
                    assert_eq!(
                        derive(frame, IndexSpec::Ope).await,
                        $value
                            .encrypt_into_with_context::<OpeTerm<_>, _>(
                                &keyset,
                                nonempty!("users/x")
                            )
                            .await
                            .expect("typed")
                            .inner()
                            .as_ref()
                            .to_vec(),
                        concat!($label, " ope")
                    );
                };
            }
            typed!(-300i16, "i16");
            typed!(300u16, "u16");
            typed!(34u64, "u64");
            typed!(i128::MIN, "i128");
            typed!(u128::MAX, "u128");
            // The `UINT8` tag and its byte: no Rust source walks a `u8` as an
            // int, but a host's frame can carry one. It has the `u8`
            // equality term, which is every width's, and no order term.
            let frame = vec![vitaminc_aead::tags::UINT8, 200];
            assert_eq!(
                derive(frame, IndexSpec::Equality).await,
                derive(
                    vitaminc_aead::to_frame(200u64)
                        .expect("frames")
                        .risky_ref()
                        .to_vec(),
                    IndexSpec::Equality
                )
                .await,
                "one equality term per number, whatever its width"
            );
            for (label, frame) in [
                ("u8", vec![vitaminc_aead::tags::UINT8, 200]),
                ("i8", vec![vitaminc_aead::tags::INT8, 0xf8]),
            ] {
                for kind in [IndexSpec::Ore, IndexSpec::Ope] {
                    let frame = vitaminc_aead::Frame::parse(&frame).expect("a frame");
                    let result = term(&keyset, frame, &kind, ctx.clone()).await;
                    assert!(
                        matches!(&result, Err(Error::Term { kind: k, .. }) if *k == kind),
                        "an {label} has no {kind} term: {result:?}"
                    );
                }
            }
            // A date, a timestamp and a decimal have equality terms only,
            // the ones their frame's own value derives.
            for value in [date(19_782), instant(-1), decimal(-150, 2)] {
                assert_eq!(
                    derive(value.frame().as_bytes().to_vec(), IndexSpec::Equality).await,
                    term(&keyset, &value, &IndexSpec::Equality, ctx.clone())
                        .await
                        .expect("derives"),
                );
            }
        }

        /// vitaminc-normalize's baseline: a decimal's scale is normalised,
        /// so `1.5`, `1.50` and `1.500` are one term, and a timestamp's term
        /// is truncated to the microsecond, so two instants in one
        /// microsecond are one term and the next microsecond is another.
        /// The ciphertext keeps both exactly; only the term folds them. A
        /// date is not its day count, nor a decimal the integer it equals.
        #[tokio::test]
        async fn equality_follows_vitaminc_for_decimals_and_timestamps() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let eq = |value: OwnedFrame| {
                let ctx = ctx.clone();
                let keyset = &keyset;
                async move {
                    term(keyset, &value, &IndexSpec::Equality, ctx)
                        .await
                        .expect("eq")
                }
            };
            let one_and_a_half = eq(decimal(15, 1)).await;
            assert_eq!(eq(decimal(150, 2)).await, one_and_a_half, "1.50 is 1.5");
            assert_eq!(eq(decimal(1500, 3)).await, one_and_a_half, "1.500 is 1.5");
            assert_ne!(eq(decimal(-15, 1)).await, one_and_a_half, "the sign counts");
            assert_ne!(eq(decimal(15, 2)).await, one_and_a_half, "0.15 is not 1.5");
            assert_eq!(
                eq(decimal(0, 0)).await,
                eq(decimal(0, 4)).await,
                "0 is 0.0000"
            );
            let micro = 1_760_662_923_123_456_000;
            let at = eq(instant(micro)).await;
            assert_eq!(eq(instant(micro + 999)).await, at, "one microsecond");
            assert_ne!(eq(instant(micro + 1_000)).await, at, "the next microsecond");
            assert_ne!(eq(instant(micro - 1)).await, at, "the microsecond before");
            assert_ne!(eq(date(1)).await, eq(date(2)).await, "two days");
            let thirty_four = eq(OwnedFrame::of(34u32).expect("a value")).await;
            assert_ne!(
                eq(decimal(34, 0)).await,
                thirty_four,
                "a decimal is not its integer"
            );
            assert_ne!(
                eq(date(34)).await,
                thirty_four,
                "a date is not its day count"
            );
            for width in [
                OwnedFrame::of(34i8).expect("a value"),
                OwnedFrame::of(34i128).expect("a value"),
                OwnedFrame::of(34u128).expect("a value"),
            ] {
                assert_eq!(eq(width).await, thirty_four, "34 at every width");
            }
        }

        #[test]
        fn defines_is_true() {
            for (label, leaf) in every_scalar() {
                let not_bool = !matches!(leaf, Tree::Bool(_));
                let wide =
                    not_bool && !matches!(leaf, Tree::Int8(_) | Tree::UInt8(_) | Tree::Bytes(_));
                assert_eq!(
                    IndexSpec::Ore.defines(&leaf),
                    wide,
                    "{label} takes an ore term exactly when it is not a boolean, bytes or 8 bits wide"
                );
                assert_eq!(
                    IndexSpec::Ope.defines(&leaf),
                    wide,
                    "{label} takes an ope term exactly when it is not a boolean, bytes or 8 bits wide"
                );
                assert_eq!(
                    IndexSpec::Equality.defines(&leaf),
                    not_bool,
                    "{label} takes an equality term exactly when it has a domain"
                );
                assert_eq!(
                    default_match().defines(&leaf),
                    matches!(leaf, Tree::String(_)),
                    "{label} takes a match term exactly when it is text"
                );
            }
        }
    }

    mod given_a_pair_the_scheme_refuses {
        use super::*;

        /// `term` refuses exactly what `defines` refuses, with the error the
        /// table would have let a binding raise at its boundary.
        #[tokio::test]
        async fn term_is_error_term_naming_the_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let refused = [
                ("a bool", Tree::Bool(true), IndexSpec::Equality),
                ("a bool", Tree::Bool(true), default_match()),
                ("a u32", Tree::UInt32(34), default_match()),
                ("bytes", bytes(b"ab"), default_match()),
                ("a bool", Tree::Bool(true), IndexSpec::Ore),
                ("a bool", Tree::Bool(false), IndexSpec::Ope),
                ("an i8", Tree::Int8(-8), IndexSpec::Ore),
                ("a u8", Tree::UInt8(200), IndexSpec::Ope),
            ];
            for (label, leaf, kind) in refused {
                assert!(!kind.defines(&leaf), "{label} must not take a {kind} term");
                let result = term(&keyset, &leaf, &kind, ctx.clone()).await;
                assert!(
                    matches!(&result, Err(Error::Term { kind: k, .. }) if *k == kind),
                    "{label} asked for a {kind} term must be refused as that kind: {result:?}"
                );
            }
        }

        /// A decimal, a date and a timestamp have order terms, which order
        /// by value: a decimal whatever its scale, so `1.5` ties `1.50`; a
        /// timestamp by the microsecond, floored, so instants in one
        /// microsecond tie and one nanosecond before the epoch is a
        /// microsecond before it. OPE terms compare as bytes, so the order
        /// is read off them directly.
        #[tokio::test]
        async fn a_decimal_date_or_timestamp_orders_by_value() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            for leaf in [decimal(150, 2), date(19_782), instant(7)] {
                for kind in [IndexSpec::Ore, IndexSpec::Ope, IndexSpec::OreBlock] {
                    assert!(kind.defines(&leaf), "{kind}");
                }
            }
            let ope = |leaf: OwnedFrame| {
                let ctx = ctx.clone();
                let keyset = &keyset;
                async move {
                    term(keyset, &leaf, &IndexSpec::Ope, ctx)
                        .await
                        .expect("derives")
                }
            };
            assert_eq!(ope(decimal(15, 1)).await, ope(decimal(150, 2)).await);
            assert!(ope(decimal(-1, 0)).await < ope(decimal(15, 1)).await);
            assert!(ope(decimal(15, 1)).await < ope(decimal(2, 0)).await);
            assert!(ope(date(-1)).await < ope(date(0)).await);
            assert!(ope(date(0)).await < ope(date(19_782)).await);
            assert_eq!(ope(instant(1_000)).await, ope(instant(1_999)).await);
            assert!(ope(instant(1_999)).await < ope(instant(2_000)).await);
            assert!(ope(instant(-1)).await < ope(instant(0)).await);
            assert_eq!(ope(instant(-1)).await, ope(instant(-1_000)).await);
        }

        /// Text with a code point unassigned in Unicode 16 has a domain but
        /// no normal form, so equality and match refuse it when they derive.
        #[tokio::test]
        async fn text_that_does_not_normalize_is_refused_when_derived() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            for kind in [IndexSpec::Equality, default_match()] {
                let unassigned = s("a\u{378}b");
                assert!(kind.defines(&unassigned), "{kind} takes text");
                let result = term(&keyset, &unassigned, &kind, ctx.clone()).await;
                assert!(
                    matches!(
                        result,
                        Err(Error::Cipher(crate::Error::Term(TermError::Normalize(
                            NormalizeError::UnassignedCodePoint
                        ))))
                    ),
                    "{kind}: {result:?}"
                );
            }
        }
    }

    mod given_a_value_that_is_not_a_scalar {
        use super::*;

        #[tokio::test]
        async fn term_is_error_term_naming_the_kind() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let not_scalars = [
                ("undefined", Tree::Undefined),
                ("an array", Tree::Array(vec![Tree::UInt32(1)])),
                (
                    "an object",
                    Tree::Object(vec![("k".to_string(), Tree::UInt32(1))]),
                ),
                (
                    "a passthrough",
                    Tree::Passthrough(Box::new(Tree::UInt32(1))),
                ),
            ];
            for (label, value) in not_scalars {
                for kind in [
                    IndexSpec::Equality,
                    default_match(),
                    IndexSpec::Ore,
                    IndexSpec::Ope,
                ] {
                    assert!(!kind.defines(&value), "{label} has no {kind} term");
                    let result = term(&keyset, &value, &kind, ctx.clone()).await;
                    assert!(
                        matches!(&result, Err(Error::Term { kind: k, .. }) if *k == kind),
                        "{label} has no {kind} term: {result:?}"
                    );
                }
            }
        }
    }

    mod given_a_null {
        use super::*;

        /// A null has an equality term (`vitaminc-normalize` 0.8, #1298) and
        /// no other: nothing orders or tokenizes an absent value.
        #[tokio::test]
        async fn it_has_an_equality_term_and_no_other() {
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            assert!(IndexSpec::Equality.defines(&Tree::Null));
            assert!(
                term(&keyset, &Tree::Null, &IndexSpec::Equality, ctx.clone())
                    .await
                    .is_ok()
            );
            for kind in [
                default_match(),
                IndexSpec::Ore,
                IndexSpec::Ope,
                IndexSpec::OreBlock,
            ] {
                assert!(!kind.defines(&Tree::Null), "a null has no {kind} term");
                let result = term(&keyset, &Tree::Null, &kind, ctx.clone()).await;
                assert!(
                    matches!(&result, Err(Error::Term { kind: k, .. }) if *k == kind),
                    "{kind}: {result:?}"
                );
            }
        }
    }

    mod given_an_index_spec {
        use super::*;

        fn non_default_match() -> MatchOptions {
            MatchOptions {
                tokenizer: crate::sem::Tokenizer::Standard,
                downcase: false,
                short_words: false,
                k: 6,
                m: 1024,
            }
        }

        /// The four keys are wire format: a plan spells each index by
        /// exactly this string, and the stored record keys its term by it.
        #[test]
        fn its_keys_are_the_four_wire_strings() {
            let cases = [
                (IndexSpec::Equality, "eq"),
                (default_match(), "match"),
                (IndexSpec::Match(non_default_match()), "match"),
                (IndexSpec::Ore, "ore"),
                (IndexSpec::Ope, "ope"),
            ];
            for (spec, key) in cases {
                assert_eq!(spec.key(), key, "{spec:?} rides under {key}");
                assert_eq!(
                    spec.to_string(),
                    key,
                    "the display form is the key, for error messages"
                );
            }
        }

        /// Every index under default options writes as its bare key and
        /// reads back from it, so a plan written before options had a wire
        /// form means what it always meant.
        #[test]
        fn a_default_index_round_trips_through_its_bare_key() {
            for spec in [
                IndexSpec::Equality,
                default_match(),
                IndexSpec::Ore,
                IndexSpec::Ope,
                IndexSpec::OreBlock,
            ] {
                let wire = crate::dynamic::test_frame::value_of(&spec);
                assert!(
                    matches!(&wire, Tree::String(k) if k == spec.key()),
                    "{spec} writes as its bare key"
                );
                assert_eq!(
                    index_of(&wire).expect("reads back"),
                    spec,
                    "{spec} reads back from its key"
                );
                assert_eq!(IndexSpec::parse(spec.key()), Some(spec.clone()));
                assert_eq!(
                    Output::parse(spec.key()),
                    Some(Output::Term(spec.clone())),
                    "a plan spelling {spec} by its key names that index"
                );
            }
            assert_eq!(IndexSpec::parse("c"), None, "the ciphertext is no index");
            assert_eq!(IndexSpec::parse("Match"), None, "keys are case-sensitive");
        }

        /// Non-default match options have a wire form, and it is lossless:
        /// each option written, each read back.
        #[test]
        fn non_default_match_options_round_trip() {
            let cases = [
                non_default_match(),
                MatchOptions {
                    tokenizer: crate::sem::Tokenizer::Ngram { length: 4 },
                    ..MatchOptions::default()
                },
                MatchOptions {
                    downcase: false,
                    ..MatchOptions::default()
                },
                MatchOptions {
                    k: 4,
                    ..MatchOptions::default()
                },
                MatchOptions {
                    m: 512,
                    ..MatchOptions::default()
                },
                MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                },
                MatchOptions {
                    tokenizer: crate::sem::Tokenizer::Ngram { length: 4 },
                    short_words: true,
                    ..MatchOptions::default()
                },
            ];
            for options in cases {
                let spec = IndexSpec::Match(options.clone());
                let wire = crate::dynamic::test_frame::value_of(&spec);
                assert!(
                    matches!(&wire, Tree::Object(_)),
                    "{options:?} is not the default, so it writes as an object"
                );
                assert_eq!(
                    index_of(&wire).expect("reads back"),
                    spec,
                    "{options:?} round-trips"
                );
            }
        }

        /// `short_words` is written only when it is on, so a plan under
        /// other options is the bytes it was before the option existed, and
        /// read as `"short_words": true`, with every other option defaulted.
        #[test]
        fn short_words_is_written_only_when_on() {
            let obj = |entries: Vec<(&str, Tree)>| {
                Tree::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v))
                        .collect(),
                )
            };
            let keys = |spec: &IndexSpec| match crate::dynamic::test_frame::value_of(spec) {
                Tree::Object(mut entries) => match entries.pop() {
                    Some((_, Tree::Object(options))) => {
                        options.into_iter().map(|(k, _)| k).collect::<Vec<_>>()
                    }
                    other => panic!("a match options object, got {other:?}"),
                },
                other => panic!("an object, got {other:?}"),
            };
            assert_eq!(
                keys(&IndexSpec::Match(non_default_match())),
                ["tokenizer", "downcase", "k", "m"],
                "off, the option is not written"
            );
            assert_eq!(
                keys(&IndexSpec::Match(MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                })),
                ["tokenizer", "downcase", "short_words", "k", "m"],
                "on, it is written beside the others"
            );
            assert_eq!(
                index_of(&obj(vec![(
                    "match",
                    obj(vec![("short_words", Tree::Bool(true))])
                )]))
                .expect("reads"),
                IndexSpec::Match(MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                }),
                "the option alone is the defaults with short words"
            );
            assert_eq!(
                index_of(&obj(vec![(
                    "match",
                    obj(vec![("short_words", Tree::Bool(false))])
                )]))
                .expect("reads"),
                default_match(),
                "the option off is the default index"
            );
        }

        /// The object form spells each option by name and defaults the
        /// rest; the exact shape here is what a binding writes.
        #[test]
        fn the_object_form_defaults_omitted_options() {
            let obj = |entries: Vec<(&str, Tree)>| {
                Tree::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v))
                        .collect(),
                )
            };
            let wire = obj(vec![(
                "match",
                obj(vec![
                    ("tokenizer", obj(vec![("ngram", Tree::UInt32(4))])),
                    ("k", Tree::Int64(5)),
                    ("m", Tree::Int32(64)),
                ]),
            )]);
            assert_eq!(
                index_of(&wire).expect("reads"),
                IndexSpec::Match(MatchOptions {
                    tokenizer: crate::sem::Tokenizer::Ngram { length: 4 },
                    k: 5,
                    m: 64,
                    ..MatchOptions::default()
                })
            );
            let wire = obj(vec![(
                "match",
                obj(vec![
                    ("tokenizer", s("standard")),
                    ("downcase", Tree::Bool(false)),
                    ("m", Tree::UInt64(2048)),
                ]),
            )]);
            assert_eq!(
                index_of(&wire).expect("reads"),
                IndexSpec::Match(MatchOptions {
                    tokenizer: crate::sem::Tokenizer::Standard,
                    downcase: false,
                    m: 2048,
                    ..MatchOptions::default()
                })
            );
            // An empty options object is the defaults, and reads as the
            // bare key does.
            assert_eq!(
                index_of(&obj(vec![("match", obj(vec![]))])).expect("reads"),
                default_match()
            );
        }

        #[test]
        fn a_malformed_wire_form_is_error_plan() {
            let obj = |entries: Vec<(&str, Tree)>| {
                Tree::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (k.to_string(), v))
                        .collect(),
                )
            };
            let opts = |entries: Vec<(&str, Tree)>| obj(vec![("match", obj(entries))]);
            let unknown = Reason::UnknownOutput;
            let refused = [
                ("an unknown key", s("eqq"), unknown),
                ("the ciphertext key", s("c"), unknown),
                ("a number", Tree::UInt32(1), unknown),
                ("an object for eq", obj(vec![("eq", obj(vec![]))]), unknown),
                (
                    "match options that are not an object",
                    obj(vec![("match", s("x"))]),
                    unknown,
                ),
                (
                    "two entries",
                    obj(vec![("match", obj(vec![])), ("ore", obj(vec![]))]),
                    unknown,
                ),
                ("an empty object", obj(vec![]), unknown),
                // An option that is not one names no option.
                (
                    "an unknown option",
                    opts(vec![("q", Tree::UInt32(1))]),
                    unknown,
                ),
                // An option given twice is refused by the frame, and reads
                // as any other malformed index.
                (
                    "an option twice",
                    opts(vec![("k", Tree::UInt32(4)), ("k", Tree::UInt32(5))]),
                    unknown,
                ),
                (
                    "an unknown tokenizer",
                    opts(vec![("tokenizer", s("words"))]),
                    Reason::MatchTokenizer,
                ),
                (
                    "a tokenizer object that is not ngram",
                    opts(vec![("tokenizer", obj(vec![("words", Tree::UInt32(3))]))]),
                    Reason::MatchTokenizer,
                ),
                (
                    "a zero n-gram",
                    opts(vec![("tokenizer", obj(vec![("ngram", Tree::UInt32(0))]))]),
                    Reason::MatchTokenizer,
                ),
                (
                    "a negative n-gram",
                    opts(vec![("tokenizer", obj(vec![("ngram", Tree::Int32(-1))]))]),
                    Reason::MatchTokenizer,
                ),
                (
                    "a mistyped downcase",
                    opts(vec![("downcase", s("yes"))]),
                    Reason::MatchDowncase,
                ),
                (
                    "a null downcase",
                    opts(vec![("downcase", Tree::Null)]),
                    Reason::MatchDowncase,
                ),
                (
                    "a mistyped short_words",
                    opts(vec![("short_words", Tree::UInt32(1))]),
                    Reason::MatchShortWords,
                ),
                (
                    "short_words beside the standard tokenizer",
                    opts(vec![
                        ("tokenizer", s("standard")),
                        ("short_words", Tree::Bool(true)),
                    ]),
                    Reason::MatchShortWords,
                ),
                (
                    "short_words beside 2-grams",
                    opts(vec![
                        ("tokenizer", obj(vec![("ngram", Tree::UInt32(2))])),
                        ("short_words", Tree::Bool(true)),
                    ]),
                    Reason::MatchShortWords,
                ),
                (
                    "a negative k",
                    opts(vec![("k", Tree::Int32(-3))]),
                    Reason::MatchK,
                ),
                (
                    "a float k",
                    opts(vec![("k", Tree::Float64(3.0))]),
                    Reason::MatchK,
                ),
                (
                    "k below 3",
                    opts(vec![("k", Tree::UInt32(2))]),
                    Reason::MatchK,
                ),
                (
                    "k above 16",
                    opts(vec![("k", Tree::UInt32(17))]),
                    Reason::MatchK,
                ),
                (
                    "k far out of bounds",
                    opts(vec![("k", Tree::UInt64(1 << 40))]),
                    Reason::MatchK,
                ),
                (
                    "m not a power of two",
                    opts(vec![("m", Tree::UInt32(300))]),
                    Reason::MatchM,
                ),
                (
                    "m below 32",
                    opts(vec![("m", Tree::UInt32(16))]),
                    Reason::MatchM,
                ),
                (
                    "m too wide for u16",
                    opts(vec![("m", Tree::UInt64(1 << 17))]),
                    Reason::MatchM,
                ),
                (
                    "m too wide for u32",
                    opts(vec![("m", Tree::UInt64(1 << 40))]),
                    Reason::MatchM,
                ),
                ("a mistyped m", opts(vec![("m", s("256"))]), Reason::MatchM),
            ];
            for (label, wire, reason) in refused {
                let error = index_of(&wire).expect_err(label);
                assert!(
                    matches!(error, Error::Plan { field: None, .. }),
                    "{label}: {error:?}"
                );
                assert_eq!(error.reason(), Some(reason), "{label}: {error}");
            }
        }

        /// A match index's options reach the derivation: the default is the
        /// typed default's bytes, and other options derive other bytes —
        /// those of a typed config naming the same options.
        #[tokio::test]
        async fn match_options_drive_the_derivation() {
            struct Wide;
            impl crate::sem::MatchConfig for Wide {
                fn options() -> MatchOptions {
                    MatchOptions {
                        tokenizer: crate::sem::Tokenizer::Standard,
                        downcase: false,
                        short_words: false,
                        k: 6,
                        m: 1024,
                    }
                }
            }
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let ctx = ctx("users/x");
            let text = || s("Alice Smith");
            let wide = term(
                &keyset,
                &text(),
                &IndexSpec::Match(non_default_match()),
                ctx.clone(),
            )
            .await
            .expect("wide");
            let typed = String::from("Alice Smith")
                .encrypt_into_with_context::<MatchTerms<Wide>, _>(&keyset, nonempty!("users/x"))
                .await
                .expect("typed");
            assert_eq!(wide, typed.to_bytes(), "the options are the typed config's");
            let default = term(&keyset, &text(), &default_match(), ctx)
                .await
                .expect("default");
            assert_ne!(wide, default, "other options derive other terms");
        }

        /// The data path derives a short-word index's query term by the
        /// query rule. "Ng" has no token under the default options, and one
        /// token with short words on. "Ng" has no trigram, so its query is
        /// its word token: the filter of a stored "Ng". "Mike Ng" has
        /// trigrams, so its query is its trigrams alone. That is the filter
        /// the index stores without the option, not the one a stored "Mike
        /// Ng" has with it.
        #[tokio::test]
        async fn short_words_drive_the_derivation() {
            struct ShortWords;
            impl crate::sem::MatchConfig for ShortWords {
                fn options() -> MatchOptions {
                    MatchOptions {
                        short_words: true,
                        ..MatchOptions::default()
                    }
                }
            }
            let options = <ShortWords as crate::sem::MatchConfig>::options();
            let cipher = cipher().await;
            let keyset = cipher.default_keyset();
            let probe = |text: &'static str| {
                let keyset = &keyset;
                let index = IndexSpec::Match(options.clone());
                async move {
                    term(keyset, &s(text), &index, ctx("users/x"))
                        .await
                        .expect("a query")
                }
            };
            let stored = |text: &'static str| {
                let keyset = &keyset;
                async move {
                    String::from(text)
                        .encrypt_into_with_context::<MatchTerms<ShortWords>, _>(
                            keyset,
                            nonempty!("users/x"),
                        )
                        .await
                        .expect("stored")
                        .to_bytes()
                }
            };
            assert_eq!(
                probe("Ng").await,
                stored("Ng").await,
                "\"Ng\" is its word token, the filter it stores"
            );
            let trigrams = String::from("Mike Ng")
                .encrypt_into_with_context::<MatchTerms, _>(&keyset, nonempty!("users/x"))
                .await
                .expect("stored without the option")
                .to_bytes();
            assert_eq!(
                probe("Mike Ng").await,
                trigrams,
                "\"Mike Ng\" is its trigrams alone"
            );
            assert_ne!(
                probe("Mike Ng").await,
                stored("Mike Ng").await,
                "and not the stored filter, which holds the word token too"
            );
            // The index as a description: `operation` derives a stored
            // value's filter, and `query_operation` a field query's filter.
            // The field query's filter has the bytes `term` returns above.
            let index = IndexSpec::Match(options.clone());
            let run = |query: bool| {
                let keyset = &keyset;
                let operation = if query {
                    Index::<OwnedFrame>::query_operation::<FakeDataKeySource, crate::target::Owned>(
                        &index,
                    )
                } else {
                    Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                        &index,
                    )
                };
                async move {
                    keyset
                        .run(
                            operation,
                            vf(s("Mike Ng")),
                            CallerContext::from(nonempty!("users/x")),
                        )
                        .await
                        .expect("derives")
                        .into_bytes()
                }
            };
            assert_eq!(
                run(true).await,
                trigrams,
                "the index's query description cuts a query"
            );
            assert_eq!(
                run(false).await,
                stored("Mike Ng").await,
                "the index's own description cuts a stored value"
            );
            let refused = term(&keyset, &s("Ng"), &default_match(), ctx("users/x")).await;
            assert!(
                matches!(
                    refused,
                    Err(Error::Cipher(crate::Error::Term(TermError::EmptyTermText)))
                ),
                "without the option, \"Ng\" is no query: {refused:?}"
            );
        }
    }
}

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
    use crate::sem::{MatchConfig, Tokenizer};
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
