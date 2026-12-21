//! The declaration of a JSON tree: [`JsonTree`].

use super::{JsonOptions, JsonPath};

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
/// The older API has a type of its own for the JSON index,
/// [`target::Json`](struct@crate::target::Json). It is not this type.
#[derive(Clone, Debug)]
pub struct JsonTree {
    options: JsonOptions,
}

impl JsonTree {
    /// The declaration with the default options.
    pub(crate) const fn new() -> Self {
        Self {
            options: JsonOptions::new(),
        }
    }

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

    /// This declaration with `options` in place of its own. The built-in
    /// targets use it for the options of the caller.
    #[must_use]
    pub(crate) fn with_options(mut self, options: JsonOptions) -> Self {
        self.options = options;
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
}
