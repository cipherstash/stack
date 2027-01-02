//! The declaration of a JSON tree: [`JsonTree`].

use core::marker::PhantomData;

use super::{JsonOptions, JsonPath};
use crate::encrypt::operations::StatedDocument;
use crate::encrypt::{Nullness, Unstated};

/// The declaration that seals a JSON document as the JSON tree.
/// [`json_tree()`](crate::encrypt::json_tree()) returns it.
///
/// It starts with the default options. The root is sealed. No path is
/// ordered. Each method below changes one option, and returns the
/// declaration. So the options are set in one chain:
///
/// ```
/// use stack_encrypt::encrypt::{json_tree, Declaration as _};
/// use stack_encrypt::index::json::JsonPath;
/// use stack_encrypt::segment;
///
/// let profile = json_tree()
///     .ordered([JsonPath::parse("$.age")?])
///     .path(segment!("users"))
///     .path(segment!("profile"));
/// # let _ = profile;
/// # Ok::<(), stack_encrypt::index::json::JsonPathError>(())
/// ```
///
/// The options are part of what is stored. A query of the document must
/// use the declaration that sealed it.
///
/// `T` is the document that the declaration states. `json_tree()` states
/// none, so its `T` is [`Unstated`]. `json_tree().of::<serde_json::Value>()`
/// states a `serde_json::Value`. See [`of`](JsonTree::of).
///
/// The older API has a type of its own for the JSON index,
/// [`target::Json`](struct@crate::target::Json). It is not this type.
#[derive(Debug)]
pub struct JsonTree<T = Unstated> {
    options: JsonOptions,
    /// Whether the value can be absent: `true` with no stated document,
    /// and for an `Option`.
    nullable: bool,
    plaintext: PhantomData<fn() -> T>,
}

/// A copy of the declaration, for any stated document. A document such as
/// `AsJson<M>` has no `Clone`. The declaration has no value of it.
impl<T> Clone for JsonTree<T> {
    fn clone(&self) -> Self {
        Self {
            options: self.options.clone(),
            nullable: self.nullable,
            plaintext: PhantomData,
        }
    }
}

impl JsonTree {
    /// The declaration with the default options.
    pub(crate) const fn new() -> Self {
        Self {
            options: JsonOptions::new(),
            nullable: true,
            plaintext: PhantomData,
        }
    }

    /// The same declaration, with the document `T`, as
    /// [`Ciphertext::of`](crate::encrypt::Ciphertext::of) states a
    /// plaintext. The options do not change.
    ///
    /// `T` is a `serde_json::Value`, a
    /// [`JsonPlaintext`](crate::index::json::JsonPlaintext), a struct inside
    /// [`AsJson`](crate::AsJson), a map inside `AsJson`, or an `Option` of
    /// one of them.
    /// `of::<serde_json::Value>()` seals a document, and never an absent
    /// value. `of::<Option<serde_json::Value>>()` seals a document or an
    /// absent value. A document is present or absent, so `of` refuses an
    /// `Option` of an `Option`.
    ///
    /// A stated document changes three things:
    ///
    /// - The compiler checks the value given to `encrypt`. A declaration of
    ///   `T` takes a `T`. A declaration of `Option<T>` takes a `T` or an
    ///   `Option<T>`.
    /// - The compiler checks the type that `decrypt` opens into. A
    ///   document that can be absent opens only into an `Option`.
    /// - The declaration has a typed output, an
    ///   [`EncryptedTerms`](crate::output::EncryptedTerms) with no ciphertext
    ///   of its own. Its one term is the stored tree, a
    ///   [`JsonDocument`](crate::index::json::JsonDocument). Under an
    ///   `Option`, the term is an `Option<JsonDocument>`. A declaration that
    ///   states no document has no typed output.
    ///
    /// The value of a field of a record, or of an element of a sequence,
    /// is checked when the code runs. An absent value for a `T` that is not
    /// an `Option` is refused with the reason
    /// [`Reason::FieldType`](crate::error::refusal::Reason::FieldType),
    /// before any key request. The kind of the document is not checked: a `T` of
    /// `serde_json::Value` takes a struct in a field.
    ///
    /// ```
    /// use serde_json::json;
    /// use stack_encrypt::decrypt::DecryptionDeclaration as _;
    /// use stack_encrypt::encrypt::{json_tree, Declaration as _, EncryptionDeclaration as _};
    /// use stack_encrypt::index::json::JsonDocument;
    /// use stack_encrypt::output::{EncryptedTerms, HList};
    /// use stack_encrypt::{segment, StackCipher};
    ///
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// // `with_detected_credentials` reads the credentials from the environment,
    /// // or from the profile that `npx stash auth login` writes.
    /// # #[cfg(feature = "http")]
    /// # async fn with_zerokms() -> Result<(), stack_encrypt::Error> {
    /// let cipher = StackCipher::with_detected_credentials().await?;
    /// # drop(cipher); Ok(()) }
    /// # let cipher = StackCipher::builder().kms(stack_encrypt::kms::FakeDataKeySource::new()).init().await?;
    /// let profile = || {
    ///     json_tree()
    ///         .of::<serde_json::Value>()
    ///         .path(segment!("users"))
    ///         .path(segment!("profile"))
    /// };
    ///
    /// let stored: EncryptedTerms<HList![JsonDocument]> = profile()
    ///     .encrypt(json!({"name": "Ada"}), &cipher.default_keyset())
    ///     .typed()
    ///     .await?;
    ///
    /// // The stored tree is the one term of the output: one entry for the
    /// // object, and one for its member.
    /// let document: &JsonDocument = stored.term();
    /// assert_eq!(document.entries().len(), 2, "the document should have an entry for each node");
    ///
    /// let opened: serde_json::Value = profile().decrypt_typed(stored, &cipher).await?;
    /// assert_eq!(opened, json!({"name": "Ada"}), "the output should open to the sealed document");
    /// # Ok::<(), stack_encrypt::Error>(())
    /// # }).unwrap();
    /// ```
    pub fn of<T>(self) -> JsonTree<T>
    where
        T: StatedDocument,
    {
        JsonTree {
            options: self.options,
            nullable: <T::Null as Nullness>::NULLABLE,
            plaintext: PhantomData,
        }
    }
}

impl<T> JsonTree<T> {
    /// This declaration with an order term on each leaf at `paths`. A
    /// leaf is a number or a string.
    ///
    /// A query of order at one of these paths then compares the leaf, such
    /// as `$.age < 30`. An order term shows the order of the leaf across
    /// every row that has one. It adds about 80 bytes for each leaf. So no
    /// path is ordered by default.
    ///
    /// A wildcard step covers each element of an array, as
    /// `$.orders[*].total` does.
    ///
    /// A path that names a position, such as `$.scores[2]`, is refused at
    /// encryption, with
    /// [`TermError::JsonOrderingAtPosition`](crate::index::TermError::JsonOrderingAtPosition).
    /// The entries of a tree are stored in a random order. So no query can
    /// find the element at a position.
    ///
    /// Each call adds to the paths of the calls before it.
    #[must_use]
    pub fn ordered(mut self, paths: impl IntoIterator<Item = JsonPath>) -> Self {
        self.options.ordered.extend(paths);
        self
    }

    /// This declaration with the root not sealed.
    ///
    /// By default, the entry of the root seals the whole document. No token
    /// finds the root. With the root not sealed, the token of the root
    /// finds the whole document. So a query that sends that token lets the
    /// server walk the whole document.
    #[must_use]
    pub fn unsealed_root(mut self) -> Self {
        self.options.sealed_root = false;
        self
    }

    /// The options of this declaration.
    pub(crate) fn options(&self) -> &JsonOptions {
        &self.options
    }

    /// The options of this declaration, for the query of its document.
    pub(crate) fn into_options(self) -> JsonOptions {
        self.options
    }

    /// Whether the declaration takes an absent value.
    pub(crate) fn nullable(&self) -> bool {
        self.nullable
    }
}
