//! The query of a JSON tree: [`JsonTreeQuery`].

use std::marker::PhantomData;

use recipher_aead::plaintext::{Checked, Logical, Physical, ScalarOnly, Sink, TakesScalar};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::__private::PrivateTrait;
use crate::context::{IntoPath, OuterContext};
use crate::encrypt::operations::wrong_type;
use crate::encrypt::traits::StageError;
use crate::encrypt::{
    outputs, Declaration, DeclaredOutput, EnclosingContext, EncryptFold, EncryptOutputFold,
    Encrypts, IntoStoredPath, PartitionDeclaration, Path, PathDeclaration, PathLabelling, Queries,
    WalkError,
};
use crate::error::refusal;
use crate::field_reference::json::{held, JsonOrdered, JsonScalar};
use crate::index::json::inputs::{Containment, LeafAt, LeafRange, Parsed, ScalarAt, TermContext};
use crate::index::json::{JsonLeafQuery, JsonOptions, JsonPlaintext, JsonQuery, JsonTree};
use crate::index::RangeQuery;
use crate::kms::MaybeSend;
use crate::op::{self, Operator};
use crate::output::{list, EncryptedQuery, HList, Term};
use crate::target::IndexSpec;
use crate::{ContextPiece, Error, KeysetCipher, NonEmpty, Pending, StackCipherText};

/// The query of a JSON tree, for the operator `Op`.
///
/// Call [`query::<Op>()`](crate::encrypt::Declaration::query) on a
/// [`json_tree()`](crate::encrypt::json_tree()) declaration to make one.
/// Then encrypt the value to search for. The output is the query term to
/// send to the database. The query term finds the documents that the same
/// declaration stored.
///
/// ```
/// # async fn example() -> Result<(), stack_encrypt::Error> {
/// use serde_json::json;
/// use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
/// use stack_encrypt::index::json::JsonPath;
/// use stack_encrypt::{op, segment, StackCipher};
///
/// // `with_detected_credentials` reads the credentials from the environment,
/// // or from the profile that `npx stash auth login` writes.
/// # #[cfg(feature = "http")]
/// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
/// let cipher = StackCipher::with_detected_credentials().await?;
/// # drop(cipher); Ok(()) }
/// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
/// let keyset = cipher.default_keyset();
///
/// // The declaration that stores each profile. Its queries use it too.
/// let profile = json_tree()
///     .ordered([JsonPath::parse("$.age")?])
///     .path(segment!("users"))
///     .path(segment!("profile"));
///
/// // Find the profiles that contain this document.
/// let staff = profile
///     .query::<op::Contains>()
///     .encrypt(json!({"tags": ["staff"]}), &keyset)
///     .await?;
///
/// // Find the profiles with an age greater than 30.
/// let over_30 = profile
///     .query::<op::AtPath<op::Gt>>()
///     .encrypt(("$.age", 30), &keyset)
///     .await?;
/// # let _ = (staff, over_30);
/// # Ok(())
/// # }
/// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(example()).unwrap();
/// ```
///
/// # Operators
///
/// | Operator | Finds the stored documents | The value to encrypt | The term under `json` |
/// |---|---|---|---|
/// | [`op::Contains`] | That contain the given document | A document: a [`JsonPlaintext`] or a `serde_json::Value` | A [`JsonQuery`] |
/// | [`op::ContainedBy`] | That the given document contains | A document, as for `op::Contains` | A `JsonQuery` |
/// | `op::AtPath<op::Eq>` | With the scalar at the path | A path and a scalar ([`JsonScalar`]): `("$.name", "Ada")`. Or a path and `()` for a JSON `null`: `("$.left_at", ())` | A `JsonQuery` |
/// | `op::AtPath` of `op::Lt`, `op::Lte`, `op::Gt`, or `op::Gte` | Whose number or text at the path is less than, at most, greater than, or at least the value | A path and a number or text ([`JsonOrdered`]): `("$.age", 30)` | A [`JsonLeafQuery`] |
/// | `op::AtPath<op::Between>` | Whose number or text at the path is in the range of the two bounds | A path and two bounds of one type: `("$.age", (30, 40))` | A sequence of two `JsonLeafQuery` terms: the low bound, then the high bound |
///
/// No other operator compiles. Examples are `op::Eq`, `op::Matches`,
/// `op::AtPath<op::Matches>`, and `op::AtPath<op::Contains>`. The compiler
/// also refuses a value that the operator does not take, such as a boolean
/// for an ordering.
///
/// # Paths
///
/// A path is JSONPath text that starts at the root, `$`. Each step after
/// the root is one of these:
///
/// - `.name` or `["name"]`, for a member of an object;
/// - `[*]`, for every element of an array;
/// - `[2]`, for the element at a position.
///
/// Equality at a path refuses a position. To match any element of an
/// array, use `[*]`. The entries of a stored document are in a random
/// order. So no query finds the element at a position.
///
/// An ordering needs a path that the declaration orders, with
/// [`JsonTree::ordered`]. The path can have `[*]`, as `$.visits[*].at`
/// does. An ordering at a position is refused.
///
/// The query takes the text as a `&str`, a `String`, or a `&String`
/// ([`PathText`]).
///
/// The names in a path are plaintext. So the query puts the text in
/// storage that is wiped when it is dropped. A `String` moves in. A `&str`
/// or a `&String` is copied. Your own copy of the text is not wiped.
///
/// # A JSON `null`
///
/// To find the documents with a JSON `null` at a path, give `()` as the
/// value: `("$.left_at", ())`. serde_json writes `()` as `null`.
///
/// The query does not check a document for containment for a NaN or an
/// infinity. When serde_json builds a `Value`, it writes each of them as
/// `null`. So `json!({"score": f64::NAN})` finds the documents whose
/// `score` is `null`. Check a computed float before you put it in a
/// document.
///
/// # The typed output
///
/// `.typed()` on the call gives an [`EncryptedQuery`]: the labelled path,
/// and the term that the tree route writes under `json`. The output has no
/// label.
///
/// | Operator | The output |
/// |---|---|
/// | [`op::Contains`], [`op::ContainedBy`], `op::AtPath<op::Eq>` | `EncryptedQuery<HList![JsonQuery]>` |
/// | `op::AtPath<op::Lt>`, `Lte`, `Gt`, `Gte` | `EncryptedQuery<HList![JsonLeafQuery]>` |
/// | `op::AtPath<op::Between>` | `EncryptedQuery<HList![RangeQuery<JsonLeafQuery>]>` |
///
/// # What the query writes
///
/// The output is a map. The last node of the map is the term, under the
/// key `json`, as JSON text. The Encrypt Query Language (EQL) reads the
/// text of a `JsonQuery` as `eql_v4.query_json`. EQL reads the text of a
/// `JsonLeafQuery` as `eql_v4.query_json_leaf`.
///
/// A node for each label of the context comes before the term. That is the
/// `path` node for a labelled path. Then there is a node for each labelled
/// partition, under the name of the partition.
///
/// The term is derived under the paths and the partitions of the
/// declaration. The terms of a stored document are derived under the same
/// context. A query takes no bind. So a query finds a document that was
/// stored with a bind.
///
/// A `JsonQuery` lists its selectors in a random order. So two queries of
/// one value write different text. The database compares the selectors as
/// sets. So the two queries find the same documents.
///
/// # Refusals
///
/// The query checks its value when it is given, before any key is
/// requested. A refused value is wiped. The query refuses these values:
///
/// | The value | The error |
/// |---|---|
/// | A path that does not parse | [`Error::Term`], with [`TermError::JsonPath`] |
/// | A path with more than 127 steps | `Error::Term`, with [`TermError::JsonTooDeep`] |
/// | A document that nests more than 127 levels | `Error::Term`, with `TermError::JsonTooDeep` |
/// | Equality at a position, such as `$.tags[0]` | [`Error::Input`], with [`Reason::JsonPathPosition`] |
/// | An ordering at a path that the declaration does not order | `Error::Term`, with [`TermError::JsonPathNotOrdered`] |
/// | An ordering at a position, such as `$.visits[0].at` | `Error::Term`, with [`TermError::JsonOrderingAtPosition`] |
/// | A NaN or an infinity at a path | `Error::Term`, with [`TermError::JsonNumberNotFinite`] |
/// | Text with no order, at a path that the declaration orders | `Error::Term`, with [`TermError::Normalize`] |
///
/// An example of text with no order is text with a code point that Unicode
/// does not assign. Every operator refuses such text at an ordered path.
/// That includes the text in a document for containment.
///
/// A query takes one value. So a query is not a field of a record, or the
/// declaration of each element of a sequence.
///
/// [`JsonQuery`]: crate::index::json::JsonQuery
/// [`JsonLeafQuery`]: crate::index::json::JsonLeafQuery
/// [`JsonTree::ordered`]: crate::index::json::JsonTree::ordered
/// [`TermError::JsonPath`]: crate::index::TermError::JsonPath
/// [`TermError::JsonTooDeep`]: crate::index::TermError::JsonTooDeep
/// [`TermError::JsonPathNotOrdered`]: crate::index::TermError::JsonPathNotOrdered
/// [`TermError::JsonOrderingAtPosition`]: crate::index::TermError::JsonOrderingAtPosition
/// [`TermError::JsonNumberNotFinite`]: crate::index::TermError::JsonNumberNotFinite
/// [`TermError::Normalize`]: crate::index::TermError::Normalize
/// [`Reason::JsonPathPosition`]: crate::error::refusal::Reason::JsonPathPosition
#[derive(Clone)]
pub struct JsonTreeQuery<Op> {
    options: JsonOptions,
    operator: PhantomData<fn() -> Op>,
}

impl<Op> JsonTreeQuery<Op> {
    /// The query of `Op` of a document sealed under `options`.
    fn new(options: JsonOptions) -> Self {
        Self {
            options,
            operator: PhantomData,
        }
    }
}

impl<Op> PrivateTrait for JsonTreeQuery<Op> {}

/// A query takes no value from the caller but the values of its
/// partitions. The adapters around the query declare them.
impl<Op: JsonTreeOperator> Declaration for JsonTreeQuery<Op> {
    type GivenPartitions = ();
    type GivenBinds = ();
}

/// A query takes the paths of the declaration that it was made from.
impl<Op: JsonTreeOperator> PathDeclaration for JsonTreeQuery<Op> {}

/// The first segment of a path can be a label, or not.
impl<Op: JsonTreeOperator, Segment> PathLabelling<Segment> for JsonTreeQuery<Op> {}

/// A query takes the partition of the declaration that it was made from.
/// A query takes no bind: a term is never derived under a bind.
impl<Op: JsonTreeOperator, P: IntoPath> PartitionDeclaration for Path<JsonTreeQuery<Op>, P> {}

/// An operator of a query of a JSON document. The operator says what its
/// query stages and the term that it derives. The node under the key `json`
/// is written from the term.
///
/// | Operator | What the query stages | The term |
/// |---|---|---|
/// | [`op::Contains`], [`op::ContainedBy`] | The document | The `JsonQuery` of the document |
/// | `op::AtPath<op::Eq>` | The path and the scalar, checked | The `JsonQuery` of a document with the scalar at the path |
/// | `op::AtPath<op::Lt>`, `Lte`, `Gt`, `Gte` | The path and the value, checked | The ordering operand, a `JsonLeafQuery` |
/// | `op::AtPath<op::Between>` | The path and the two bounds, checked | A `RangeQuery` of the ordering operands of the two bounds |
///
/// The term is the typed output of the query. The node of the tree route
/// is written from the same term.
///
/// Only this crate implements this trait.
#[doc(hidden)]
pub trait JsonTreeOperator: Operator + PrivateTrait<JsonTreeOf> {
    /// What a query of this operator stages: its input, checked under the
    /// options of the document. The plaintext in it is wiped when it drops.
    type Checked: 'static;

    /// The term that a query of this operator derives.
    type Term: Term + MaybeSend;

    /// The term of `checked`, derived under `context`. The context is the
    /// paths and the partitions of the query.
    ///
    /// # Errors
    ///
    /// The refusal of a document nested deeper than the index reads. The
    /// stage of the query refused such a document already.
    fn term<'a, K: 'static>(
        checked: Self::Checked,
        cipher: &'a KeysetCipher<'_, K>,
        options: &JsonOptions,
        context: NonEmpty<ContextPiece<'static>>,
    ) -> Result<Pending<'a, Self::Term, K>, Error>;

    /// The node under the key `json`: the JSON text of `term`.
    ///
    /// # Errors
    ///
    /// An internal error when the term cannot be written. See
    /// `term_bytes`.
    fn node(term: &Self::Term) -> Result<StackCipherText, Error>;
}

/// The parameter of [`PrivateTrait`] for the traits of a query of a JSON
/// document, over the parameters `P` of the trait.
///
/// An operator type is public, and an impl of [`JsonTreeQueryValue`] is for
/// every value of some kind. With this parameter, the impl of
/// `PrivateTrait` beside each gives a type nothing that another trait
/// takes.
pub struct JsonTreeOf<P = ()>(PhantomData<fn() -> P>);

/// A value that a query of `Op` of a JSON document takes.
///
/// | Operator | The value |
/// |---|---|
/// | [`op::Contains`], [`op::ContainedBy`] | A document: a [`JsonPlaintext`], or a `serde_json::Value` |
/// | `op::AtPath<op::Eq>` | `(path, value)`: [`PathText`] and a [`JsonScalar`]. Or `(path, ())` for a JSON `null` |
/// | `op::AtPath<op::Lt>`, `Lte`, `Gt`, `Gte` | `(path, value)`: [`PathText`] and a [`JsonOrdered`] |
/// | `op::AtPath<op::Between>` | `(path, (low, high))`: [`PathText`] and two [`JsonOrdered`] of one type |
///
/// Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "a query of `{Op}` of a JSON document does not take a `{Self}`",
    label = "the value of the query",
    note = "`op::Contains` and `op::ContainedBy` take a document: a `JsonPlaintext` or a `serde_json::Value`",
    note = "`op::AtPath` takes the path as text and the value: `(\"$.name\", \"Ada\")` for `op::Eq`, and `(\"$.age\", 30)` for an ordering. `op::Between` takes two bounds: `(\"$.age\", (30, 40))`. A JSON `null` is `()`: `(\"$.left_at\", ())`"
)]
pub trait JsonTreeQueryValue<Op: JsonTreeOperator>:
    PrivateTrait<JsonTreeOf<(Op, Self)>> + Sized
{
    /// The input of the query, checked under `options`. A refused value
    /// is wiped.
    ///
    /// # Errors
    ///
    /// The refusal of the older query of a document field for the same
    /// value.
    fn checked(self, options: &JsonOptions) -> Result<Op::Checked, refusal::Error>;
}

/// The JSON text of a query term, under the key of the JSON index.
///
/// # Errors
///
/// An internal error when the term cannot be written. A query term has
/// only selectors and terms. It is always written.
fn term_bytes(term: &impl serde::Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(term).map_err(|_| refusal::Error::Internal.into())
}

/// The node of `term` under the key `json`: its JSON text.
///
/// # Errors
///
/// An internal error when the term cannot be written. See `term_bytes`.
fn term_node(term: &impl serde::Serialize) -> Result<StackCipherText, Error> {
    term_bytes(term).map(|bytes| outputs::term(IndexSpec::JSON_OUTPUT_KEY, bytes))
}

/// The query of each operator of a query of a JSON document.
macro_rules! queries {
    ($($op:ty),+) => {$(
        impl<T> Queries<$op> for JsonTree<T> {
            type Query = JsonTreeQuery<$op>;

            fn into_query(self) -> Self::Query {
                JsonTreeQuery::new(self.into_options())
            }
        }
    )+};
}

queries!(
    op::Contains,
    op::ContainedBy,
    op::AtPath<op::Eq>,
    op::AtPath<op::Lt>,
    op::AtPath<op::Lte>,
    op::AtPath<op::Gt>,
    op::AtPath<op::Gte>,
    op::AtPath<op::Between>
);

macro_rules! containment {
    ($($op:ty),+) => {$(
        impl PrivateTrait<JsonTreeOf> for $op {}

        /// The `JsonQuery` of the document.
        impl JsonTreeOperator for $op {
            type Checked = Containment;
            type Term = JsonQuery;

            fn term<'a, K: 'static>(
                checked: Containment,
                cipher: &'a KeysetCipher<'_, K>,
                options: &JsonOptions,
                context: NonEmpty<ContextPiece<'static>>,
            ) -> Result<Pending<'a, JsonQuery, K>, Error> {
                Ok(checked.json_query(cipher, &TermContext::new(context), options)?)
            }

            fn node(term: &JsonQuery) -> Result<StackCipherText, Error> {
                term_node(term)
            }
        }

        impl PrivateTrait<JsonTreeOf<($op, JsonPlaintext)>> for JsonPlaintext {}

        /// A containment query takes a document: what a field reference's
        /// `contains` takes. The document moves in.
        impl JsonTreeQueryValue<$op> for JsonPlaintext {
            fn checked(self, options: &JsonOptions) -> Result<Containment, refusal::Error> {
                Containment::new(Parsed::of(self.into_value())).checked(options)
            }
        }

        impl PrivateTrait<JsonTreeOf<($op, Value)>> for Value {}

        /// A `serde_json::Value` is a document too. The document moves in.
        /// It is wiped as a `JsonPlaintext` is.
        impl JsonTreeQueryValue<$op> for Value {
            fn checked(self, options: &JsonOptions) -> Result<Containment, refusal::Error> {
                Containment::new(Parsed::of(self)).checked(options)
            }
        }
    )+};
}

containment!(op::Contains, op::ContainedBy);

impl PrivateTrait<JsonTreeOf> for op::AtPath<op::Eq> {}

/// The `JsonQuery` of a document with the scalar at the path.
impl JsonTreeOperator for op::AtPath<op::Eq> {
    type Checked = ScalarAt;
    type Term = JsonQuery;

    fn term<'a, K: 'static>(
        checked: ScalarAt,
        cipher: &'a KeysetCipher<'_, K>,
        options: &JsonOptions,
        context: NonEmpty<ContextPiece<'static>>,
    ) -> Result<Pending<'a, JsonQuery, K>, Error> {
        Ok(checked.json_query(cipher, &TermContext::new(context), options))
    }

    fn node(term: &JsonQuery) -> Result<StackCipherText, Error> {
        term_node(term)
    }
}

impl<P: PathText, V: JsonScalar> PrivateTrait<JsonTreeOf<(op::AtPath<op::Eq>, (P, V))>> for (P, V) {}

/// Equality at a path takes the path and a scalar ([`JsonScalar`]): what
/// a field reference's `at_text_path(path).eq(value)` takes. The value is
/// checked before the path, as there.
impl<P: PathText, V: JsonScalar> JsonTreeQueryValue<op::AtPath<op::Eq>> for (P, V) {
    fn checked(self, options: &JsonOptions) -> Result<ScalarAt, refusal::Error> {
        let (path, value) = self;
        let path = path.into_text();
        held(value)
            .checked()
            .and_then(|value| ScalarAt::new(&path, value))
            .and_then(|input| input.checked(options))
    }
}

impl<P: PathText> PrivateTrait<JsonTreeOf<(op::AtPath<op::Eq>, (P, ()))>> for (P, ()) {}

/// Equality at a path takes the path and `()` to ask for a JSON `null`
/// there. serde_json writes `()` as `null`. A field reference's
/// `at_text_path(path).is_null()` asks for the same `null`.
impl<P: PathText> JsonTreeQueryValue<op::AtPath<op::Eq>> for (P, ()) {
    fn checked(self, options: &JsonOptions) -> Result<ScalarAt, refusal::Error> {
        let (path, ()) = self;
        ScalarAt::new(&path.into_text(), Parsed::of(Value::Null))
            .and_then(|input| input.checked(options))
    }
}

macro_rules! ordering {
    ($($op:ty),+) => {$(
        impl PrivateTrait<JsonTreeOf> for op::AtPath<$op> {}

        /// The ordering operand: the selector of the path and the ordering
        /// term of the value.
        impl JsonTreeOperator for op::AtPath<$op> {
            type Checked = LeafAt;
            type Term = JsonLeafQuery;

            fn term<'a, K: 'static>(
                checked: LeafAt,
                cipher: &'a KeysetCipher<'_, K>,
                options: &JsonOptions,
                context: NonEmpty<ContextPiece<'static>>,
            ) -> Result<Pending<'a, JsonLeafQuery, K>, Error> {
                Ok(checked.operand(cipher, &TermContext::new(context), options))
            }

            fn node(term: &JsonLeafQuery) -> Result<StackCipherText, Error> {
                term_node(term)
            }
        }

        impl<P: PathText, V: JsonOrdered> PrivateTrait<JsonTreeOf<(op::AtPath<$op>, (P, V))>>
            for (P, V)
        {
        }

        /// An ordering at a path takes the path and a number or text
        /// ([`JsonOrdered`]): what a field reference's
        /// `at_text_path(path).gt(value)` takes. The value is checked
        /// before the path, as there.
        impl<P: PathText, V: JsonOrdered> JsonTreeQueryValue<op::AtPath<$op>> for (P, V) {
            fn checked(self, options: &JsonOptions) -> Result<LeafAt, refusal::Error> {
                let (path, value) = self;
                let path = path.into_text();
                held(value)
                    .checked()
                    .and_then(|value| LeafAt::new(options, &path, value))
                    .and_then(|input| input.checked(options))
            }
        }
    )+};
}

ordering!(op::Lt, op::Lte, op::Gt, op::Gte);

impl PrivateTrait<JsonTreeOf> for op::AtPath<op::Between> {}

/// The ordering operands of the two bounds, as one range. The node is a
/// sequence of two terms: the low bound, then the high bound.
impl JsonTreeOperator for op::AtPath<op::Between> {
    type Checked = LeafRange;
    type Term = RangeQuery<JsonLeafQuery>;

    fn term<'a, K: 'static>(
        checked: LeafRange,
        cipher: &'a KeysetCipher<'_, K>,
        options: &JsonOptions,
        context: NonEmpty<ContextPiece<'static>>,
    ) -> Result<Pending<'a, RangeQuery<JsonLeafQuery>, K>, Error> {
        Ok(checked
            .operands(cipher, &TermContext::new(context), options)
            .map(|(low, high)| RangeQuery::new(low, high)))
    }

    fn node(term: &RangeQuery<JsonLeafQuery>) -> Result<StackCipherText, Error> {
        Ok(outputs::range(
            IndexSpec::JSON_OUTPUT_KEY,
            term_bytes(term.lo())?,
            term_bytes(term.hi())?,
        ))
    }
}

impl<P: PathText, V: JsonOrdered> PrivateTrait<JsonTreeOf<(op::AtPath<op::Between>, (P, (V, V)))>>
    for (P, (V, V))
{
}

/// A range at a path takes the path and a pair of bounds, `(low, high)`, of
/// one type: what a field reference's `at_text_path(path).between(low,
/// high)` takes. The bounds are checked before the path, as there. The
/// query does not compare the bounds, as the older query does not.
impl<P: PathText, V: JsonOrdered> JsonTreeQueryValue<op::AtPath<op::Between>> for (P, (V, V)) {
    fn checked(self, options: &JsonOptions) -> Result<LeafRange, refusal::Error> {
        let (path, (low, high)) = self;
        let path = path.into_text();
        let (low, high) = (held(low), held(high));
        low.checked()
            .and_then(|low| high.checked().map(|high| (low, high)))
            .and_then(|(low, high)| LeafRange::new(options, &path, low, high))
            .and_then(|input| input.checked(options))
    }
}

/// A query takes the value that its operator takes
/// ([`JsonTreeQueryValue`]), and checks it under the options of the
/// document. A refused value is wiped. No key is requested for it.
impl<Op, V> Encrypts<V> for JsonTreeQuery<Op>
where
    Op: JsonTreeOperator,
    V: JsonTreeQueryValue<Op>,
{
    fn stage(&self, value: V) -> Result<Op::Checked, StageError> {
        value
            .checked(&self.options)
            .map_err(StageError::of_declaration)
    }
}

/// The text of a JSON path, in the JSONPath syntax that a field
/// reference's
/// [`at_text_path`](crate::field_reference::FieldReference::at_text_path)
/// reads. A query of a JSON document takes it as a `&str`, a `String`, or a
/// `&String`.
///
/// A path names keys of a document, and keys are plaintext. So the query
/// keeps the text in storage that is wiped when it drops.
///
/// Only this crate implements this trait.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the text of a JSON path",
    label = "the path of the query",
    note = "a query at a path takes the path as JSONPath text, in the syntax of a field reference's `at_text_path`. It takes the text as a `&str`, a `String`, or a `&String`: `(\"$.age\", 30)`"
)]
pub trait PathText: PrivateTrait {
    /// The text, in storage that is wiped when it drops.
    fn into_text(self) -> Zeroizing<String>;
}

impl PathText for &str {
    fn into_text(self) -> Zeroizing<String> {
        Zeroizing::new(self.to_owned())
    }
}

impl PathText for String {
    fn into_text(self) -> Zeroizing<String> {
        Zeroizing::new(self)
    }
}

impl PathText for &String {
    fn into_text(self) -> Zeroizing<String> {
        Zeroizing::new(self.clone())
    }
}

/// The sink of a query of a JSON document.
///
/// A query stages its value with [`stage`](Encrypts::stage). A query is not
/// the declaration of a field of a record or of an element of a sequence.
/// So no walk goes into this sink, and the sink refuses every value with
/// the refusal of a value of the wrong type.
///
/// Hidden from the docs: code outside this crate cannot build one.
#[doc(hidden)]
pub struct QuerySink<T>(PhantomData<fn() -> T>);

impl<T> Sink for QuerySink<T> {
    type Ok = T;
    type Error = WalkError;
    type Checked = Checked<Self, ScalarOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| wrong_type())
    }
}

impl<T> TakesScalar for QuerySink<T> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<T, WalkError> {
        Err(wrong_type())
    }
}

impl<Op: JsonTreeOperator> EncryptFold for JsonTreeQuery<Op> {
    type StagedPlaintext = Op::Checked;
    type Sink<'s>
        = QuerySink<Op::Checked>
    where
        Self: 's;

    fn sink(&self) -> QuerySink<Op::Checked> {
        QuerySink(PhantomData)
    }

    /// Check the context, then derive the term under the paths and the
    /// partitions. Write the term under the key `json`. Each label of the
    /// context goes before the term, as the stored value writes it. Every
    /// refusal comes before any key is requested.
    fn fold_encrypt<'a, K>(
        self,
        staged: Op::Checked,
        cipher: &'a KeysetCipher<'_, K>,
        outer: OuterContext,
    ) -> Pending<'a, StackCipherText, K>
    where
        K: 'static,
    {
        outer
            .checked_term()
            .and_then(|term| NonEmpty::new(term).map_err(|empty| Error::Other(Box::new(empty))))
            // Each label of the context, as the stored value writes it: the
            // path, then each partition. A query has no bind.
            .and_then(|term| outer.label_frames().map(|labels| (labels, term)))
            .and_then(|(labels, term)| {
                Op::term(staged, cipher, &self.options, term).map(|term| (labels, term))
            })
            .map(|(labels, term)| {
                term.try_map(move |term| {
                    Op::node(&term).map(|node| outputs::after_labels(labels, node))
                })
            })
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

/// The output of a query of a JSON document: the labelled path, and the
/// term that the operator derives. A query has no label and no ciphertext.
///
/// | Operator | The output |
/// |---|---|
/// | [`op::Contains`], [`op::ContainedBy`], `op::AtPath<op::Eq>` | `EncryptedQuery<HList![JsonQuery]>` |
/// | `op::AtPath<op::Lt>`, `Lte`, `Gt`, `Gte` | `EncryptedQuery<HList![JsonLeafQuery]>` |
/// | `op::AtPath<op::Between>` | `EncryptedQuery<HList![RangeQuery<JsonLeafQuery>]>` |
#[diagnostic::do_not_recommend]
impl<Op, PATH, LABELS> DeclaredOutput<PATH, LABELS> for JsonTreeQuery<Op>
where
    Op: JsonTreeOperator,
{
    type Output = EncryptedQuery<HList![Op::Term]>;
}

/// The typed route derives the term as the tree route does: under the
/// paths and the partitions, after the same checks of the context. Each
/// label of the context goes into the context of the term, and none into
/// the output. Every refusal comes before any key is requested.
#[diagnostic::do_not_recommend]
impl<Op, PATH, LABELS> EncryptOutputFold<PATH, LABELS, ((), ())> for JsonTreeQuery<Op>
where
    Op: JsonTreeOperator,
    PATH: IntoStoredPath,
{
    fn fold_encrypt_output<'a, K>(
        self,
        staged: Op::Checked,
        cipher: &'a KeysetCipher<'_, K>,
        enclosing: EnclosingContext<PATH, LABELS, ((), ())>,
    ) -> Pending<'a, Self::Output, K>
    where
        K: 'static,
        Self::Output: MaybeSend + 'a,
    {
        let EnclosingContext { context, path, .. } = enclosing;
        let path = path.into_stored_path();
        context
            .checked_term()
            .and_then(|term| NonEmpty::new(term).map_err(|empty| Error::Other(Box::new(empty))))
            .and_then(|term| Op::term(staged, cipher, &self.options, term))
            .map(|term| term.map(move |term| EncryptedQuery::from_parts(path, list![term])))
            .unwrap_or_else(|error| Pending::failed(cipher, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::TermError;

    /// No walk goes into the sink of a query: the sink refuses a scalar.
    #[test]
    fn the_sink_refuses_a_scalar() {
        use recipher_aead::Encrypt as _;

        let refused = "Ada".visit(QuerySink::<Containment>(PhantomData).checked());

        assert!(
            refused.is_err(),
            "the sink of a query should refuse a value"
        );
    }

    /// The error of the stage of a query of `Op` that takes `value`, under
    /// options that order `$.age`.
    fn staged_error<Op, V>(value: V) -> Option<Error>
    where
        Op: JsonTreeOperator,
        V: JsonTreeQueryValue<Op>,
    {
        let options = JsonOptions::new()
            .ordering(["$.age"])
            .expect("`$.age` is a path that can be ordered");
        JsonTreeQuery::<Op>::new(options)
            .stage(value)
            .err()
            .map(Error::from)
    }

    /// Text that has no order is refused at an ordered path in the stage of
    /// the query, and not when the terms are derived. U+0378 is not
    /// assigned in Unicode 16, so the text has no order.
    #[test]
    fn refuses_text_that_has_no_order_at_an_ordered_path_in_its_stage() {
        let refused = [
            staged_error::<op::AtPath<op::Eq>, _>(("$.age", "\u{378}")),
            staged_error::<op::AtPath<op::Gte>, _>(("$.age", "\u{378}")),
            staged_error::<op::AtPath<op::Between>, _>(("$.age", ("a", "\u{378}"))),
            staged_error::<op::Contains, _>(serde_json::json!({"age": "\u{378}"})),
        ];

        assert!(
            refused
                .iter()
                .all(|error| matches!(error, Some(Error::Term(TermError::Normalize(_))))),
            "each query should refuse the text in its stage, got: {refused:?}"
        );
    }

    /// A document nested deeper than a document can be is refused in the
    /// stage of a containment query.
    #[test]
    fn refuses_a_document_that_nests_too_deep_in_its_stage() {
        let deep = (0..128).fold(serde_json::json!(1), |inner, _| serde_json::json!([inner]));

        let refused = staged_error::<op::Contains, _>(deep);

        assert!(
            matches!(refused, Some(Error::Term(TermError::JsonTooDeep))),
            "the document should be refused in the stage, got: {refused:?}"
        );
    }

    /// The control: a value that the index orders is staged.
    #[test]
    fn stages_a_value_that_it_can_order() {
        assert!(
            staged_error::<op::AtPath<op::Gte>, _>(("$.age", 30)).is_none(),
            "a number at an ordered path should be staged"
        );
    }
}
