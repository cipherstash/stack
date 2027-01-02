//! The typed output of a declaration with indexes.
//!
//! Each index adds its term to the output, as its own type, in the order
//! of the declaration. A visitor is given each term with its type, and
//! gets the real type with `Term::downcast`. The bytes of each term are
//! the bytes of the term that the tree route stores.
//!
//! Each declaration states its plaintext with `of`. The item of an order
//! index or of the match index follows it. Under a plaintext that can be
//! null, such as `Option<u32>`, the item is an `Option`, and a null gives
//! `None`. Under a plaintext that is never null, the item is the term.

mod common;

use common::{recording_cipher, RecordingSource};
use stack_encrypt::context::{label, TenantId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ope, ore, ore_block, Declaration as _,
    EncryptionDeclaration as _, MatchIndex,
};
use stack_encrypt::index::{EqualityTerm, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use stack_encrypt::output::{
    list, Ciphertext, Encrypted, HCons, HList, HNil, Label, OutputVisitor, OutputsReader, Path,
    Reader, Term, UnsupportedShape, Visitor,
};
use stack_encrypt::{segment, CipherText, Orderable, SealedValue, StackCipher, StackCipherText};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The output of a declaration of text with one equality index and no
/// label.
type EmailOutput = Encrypted<String, HList![EqualityTerm], HNil>;

/// The output of a declaration of text that can be null, with an equality
/// index, then an order index of text. A null has no order term, so the
/// order term is an `Option`.
type EmailThatCanBeNull =
    Encrypted<Option<String>, HList![EqualityTerm, Option<OreTerm<String>>], HNil>;

/// The output of a declaration of text with an equality index, then an
/// order index of text, and a labelled tenant. The text is never null, so
/// the order term is not an `Option`.
type EqualityThenOrder =
    Encrypted<String, HList![EqualityTerm, OreTerm<String>], HList![TenantId<u64>]>;

/// The bytes of the term of `stored` under `key`.
fn term_in_tree(stored: &StackCipherText, key: &str) -> Vec<u8> {
    let node = match stored {
        CipherText::Map(outputs) => outputs.iter().find(|(name, _)| name == key),
        other => panic!("expected a map of outputs, got: {other:?}"),
    };
    match node {
        Some((_, CipherText::Term(term))) => term.as_bytes().to_vec(),
        other => panic!("expected a term under `{key}`, got: {other:?}"),
    }
}

/// The key that the tree route writes a kind of term under. A term has no
/// key of its own, so these tests name the key of each kind.
trait TreeKey {
    const TREE_KEY: &'static str;
}

impl TreeKey for EqualityTerm {
    const TREE_KEY: &'static str = "eq";
}

impl TreeKey for MatchTerms<MatchIndex> {
    const TREE_KEY: &'static str = "match";
}

impl<T: Orderable> TreeKey for OreTerm<T> {
    const TREE_KEY: &'static str = "ore";
}

impl<T: Orderable> TreeKey for OpeTerm<T> {
    const TREE_KEY: &'static str = "ope";
}

impl<T: Orderable> TreeKey for OreBlockTerm<T> {
    const TREE_KEY: &'static str = "ore_block";
}

/// The bytes of the term of the kind `T` in `stored`, found by the tree
/// key of `T`. `None` when the tree has no term under that key.
fn term_of_kind<T: TreeKey>(stored: &StackCipherText) -> Option<Vec<u8>> {
    let CipherText::Map(outputs) = stored else {
        panic!("expected a map of outputs, got: {stored:?}");
    };
    outputs
        .iter()
        .find(|(name, _)| name == T::TREE_KEY)
        .map(|(_, node)| match node {
            CipherText::Term(term) => term.as_bytes().to_vec(),
            other => panic!("expected a term under `{}`, got: {other:?}", T::TREE_KEY),
        })
}

/// The sealed scalar under `c` of the stored outputs of the tree route.
fn scalar_in_tree(stored: StackCipherText) -> SealedValue {
    let CipherText::Map(outputs) = stored else {
        panic!("a ciphertext stores a map");
    };
    outputs
        .into_iter()
        .find_map(|(key, node)| match (key.as_str(), node) {
            ("c", CipherText::Single(scalar)) => Some(scalar),
            _ => None,
        })
        .expect("a ciphertext should store its scalar under `c`")
}

/// The only term of a typed output with one term.
fn only_term<P, T, Ls>(output: Encrypted<P, HList![T], Ls>) -> T {
    let (_, _, HCons(term, HNil), _) = output.into_parts();
    term
}

mod given_one_index {
    use super::*;

    /// Ada's email, with an equality index.
    async fn ada(cipher: &Cipher) -> EmailOutput {
        ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value")
    }

    #[tokio::test]
    async fn lists_the_term_of_the_index() {
        let (cipher, _) = recording_cipher().await;

        let encrypted: EmailOutput = ada(&cipher).await;

        let term: &EqualityTerm = encrypted.term();
        assert_eq!(
            term.as_bytes().len(),
            32,
            "an equality term should be 32 bytes"
        );
    }

    #[tokio::test]
    async fn opens_to_the_sealed_value() {
        let (cipher, _) = recording_cipher().await;
        let encrypted = ada(&cipher).await;

        let opened: String = ciphertext()
            .of::<String>()
            .index(equality())
            .path(segment!("email"))
            .decrypt_typed(encrypted, &cipher)
            .await
            .expect("the typed output with a term should open");

        assert_eq!(
            opened, "ada@example.com",
            "the output should open to the sealed value"
        );
    }
}

mod given_two_indexes {
    use super::*;

    /// The declaration of text with an equality index, then an order
    /// index of text.
    macro_rules! email {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .index(ore::<String>())
                .path(segment!("users"))
                .path(segment!("email"))
                .partition(label(TenantId(42u64)))
        };
    }

    #[tokio::test]
    async fn lists_the_terms_in_the_order_of_the_declaration() {
        let (cipher, _) = recording_cipher().await;

        // The type says the order: the equality term, then the order term.
        let encrypted: EqualityThenOrder = email!()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let (_, _, HCons(equality, HCons(order, HNil)), labels) = encrypted.into_parts();
        assert_eq!(
            equality.as_bytes().len(),
            32,
            "the first term should be the equality term"
        );
        assert!(
            !order.as_bytes().is_empty(),
            "the second term should be the order term"
        );
        assert_eq!(
            labels,
            list![TenantId(42u64)],
            "the output should have the tenant"
        );
    }

    #[tokio::test]
    async fn gives_each_term_by_its_type() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed: EqualityThenOrder = email!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");
        let tree = email!()
            .encrypt("ada@example.com", &keyset)
            .await
            .expect("the tree route should seal the value");

        let equality: &EqualityTerm = typed.term();
        let order: &OreTerm<String> = typed.term();
        assert_eq!(
            equality.to_bytes(),
            term_in_tree(&tree, EqualityTerm::TREE_KEY),
            "the equality term should have the bytes of the tree route"
        );
        assert_eq!(
            order.to_bytes(),
            term_in_tree(&tree, OreTerm::<String>::TREE_KEY),
            "the order term should have the bytes of the tree route"
        );
    }

    #[tokio::test]
    async fn seal_under_the_contexts_of_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let tree = email!()
            .encrypt("ada@example.com", &keyset)
            .pending()
            .context();
        let typed = email!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .pending()
            .context();

        assert_eq!(
            tree, typed,
            "the two routes should seal and derive under one context"
        );
    }

    #[tokio::test]
    async fn opens_a_tree_scalar_with_typed_terms() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed: EqualityThenOrder = email!()
            .encrypt("grace@example.com", &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");
        let tree = email!()
            .encrypt("ada@example.com", &keyset)
            .await
            .expect("the tree route should seal the value");

        let (_, path, terms, labels) = typed.into_parts();
        let scalar = Ciphertext::try_from_leaf(scalar_in_tree(tree))
            .expect("the tree scalar should be a ciphertext of a `String`");
        let stored = Encrypted::from_parts(scalar, path, terms, labels);
        let opened: String = email!()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the typed route should open the tree scalar");

        assert_eq!(
            opened, "ada@example.com",
            "the tree scalar should open to its value"
        );
    }
}

/// Each kind of term has the bytes that the tree route stores under its
/// key, for the same keyset, value, and context.
mod given_each_kind_of_term {
    use super::*;

    /// The typed item and the tree of one declaration of the plaintext
    /// `P`, for `value`. Each test reads the typed term's bytes with its
    /// conversion into a `Vec<u8>`. The test finds the tree's term by the
    /// tree key of the kind.
    macro_rules! both_routes {
        ($plaintext:ty, $index:expr, $value:expr, $item:ty) => {{
            let (cipher, _) = recording_cipher().await;
            let keyset = cipher.default_keyset();
            let declaration = || {
                ciphertext()
                    .of::<$plaintext>()
                    .index($index)
                    .path(segment!("users"))
            };
            let typed: Encrypted<$plaintext, HList![$item], HNil> = declaration()
                .encrypt($value, &keyset)
                .typed()
                .await
                .expect("the typed call should seal the value");
            let tree = declaration()
                .encrypt($value, &keyset)
                .await
                .expect("the tree route should seal the value");
            (only_term(typed), tree)
        }};
    }

    #[tokio::test]
    async fn an_equality_term() {
        let (typed, tree) = both_routes!(u64, equality(), 7u64, EqualityTerm);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<EqualityTerm>(&tree),
            "the equality term should be the tree's"
        );
    }

    /// Every null has one equality term. So the item of the equality index
    /// is the term, under a plaintext that can be null too.
    #[tokio::test]
    async fn an_equality_term_of_a_null() {
        let (typed, tree) = both_routes!(Option<String>, equality(), None::<String>, EqualityTerm);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<EqualityTerm>(&tree),
            "the equality term of a null should be the tree's"
        );
    }

    #[tokio::test]
    async fn match_terms() {
        let (typed, tree) =
            both_routes!(String, matching(), "ada lovelace", MatchTerms<MatchIndex>);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<MatchTerms<MatchIndex>>(&tree),
            "the match terms should be the tree's"
        );
    }

    #[tokio::test]
    async fn an_ore_term() {
        let (typed, tree) = both_routes!(u32, ore::<u32>(), 40u32, OreTerm<u32>);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<OreTerm<u32>>(&tree),
            "the ORE term should be the tree's"
        );
    }

    #[tokio::test]
    async fn an_ope_term() {
        let (typed, tree) = both_routes!(u32, ope::<u32>(), 40u32, OpeTerm<u32>);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<OpeTerm<u32>>(&tree),
            "the OPE term should be the tree's"
        );
    }

    /// An order index over `u32` takes one type of integer. So an integer
    /// literal with no suffix takes the type `u32`.
    #[tokio::test]
    async fn an_ore_term_of_an_integer_literal_with_no_suffix() {
        let (typed, tree) = both_routes!(u32, ore::<u32>(), 40, OreTerm<u32>);

        assert_eq!(
            Some(Vec::from(typed)),
            term_of_kind::<OreTerm<u32>>(&tree),
            "the ORE term of the literal should be the tree's"
        );
    }

    /// Under a plaintext that can be null, a value that is present gives
    /// `Some` of the term.
    #[tokio::test]
    async fn an_ore_term_under_a_plaintext_that_can_be_null() {
        let (typed, tree) =
            both_routes!(Option<u32>, ore::<u32>(), Some(40u32), Option<OreTerm<u32>>);

        assert!(
            typed.is_some(),
            "a value that is present should have an ORE term"
        );
        assert_eq!(
            typed.map(Vec::from),
            term_of_kind::<OreTerm<u32>>(&tree),
            "the ORE term should be the tree's"
        );
    }

    /// A block ORE term has a random nonce, so its bytes differ each time.
    /// Its left half is deterministic, and the two terms order equal.
    #[tokio::test]
    async fn a_block_ore_term() {
        let (typed, tree) = both_routes!(u32, ore_block::<u32>(), 40u32, OreBlockTerm<u32>);
        let typed = OreBlockTerm::<u32>::from_bytes(Vec::from(typed))
            .expect("the typed term should give the bytes of a block ORE term");
        let tree = term_of_kind::<OreBlockTerm<u32>>(&tree)
            .expect("the tree should store a block ORE term");
        let tree = OreBlockTerm::<u32>::from_bytes(tree).expect("a block ORE term");

        assert_eq!(
            left_half(typed.as_bytes()),
            left_half(tree.as_bytes()),
            "the block ORE term should have the left half of the tree's"
        );
        assert_eq!(
            typed.compare(&tree),
            Some(std::cmp::Ordering::Equal),
            "the block ORE term should order equal to the tree's"
        );
    }

    /// The deterministic left half of a block ORE term: the header, then
    /// one permuted symbol and one 16-byte tag per block.
    fn left_half(term: &[u8]) -> &[u8] {
        let blocks = usize::from(u16::from_be_bytes([term[2], term[3]]));
        let header = if term[1] == 0x02 { 4 } else { 7 };
        &term[..header + 17 * blocks]
    }
}

/// A declaration whose plaintext can be null takes a null as one value.
/// An order index and the match index derive no term for it, as the tree
/// route stores none.
mod given_a_null {
    use super::*;

    #[tokio::test]
    async fn has_no_order_term() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let declaration = || {
            ciphertext()
                .of::<Option<u32>>()
                .index(ore::<u32>())
                .path(segment!("age"))
        };
        let typed: Encrypted<Option<u32>, HList![Option<OreTerm<u32>>], HNil> = declaration()
            .encrypt(None::<u32>, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the null");
        let tree = declaration()
            .encrypt(None::<u32>, &keyset)
            .await
            .expect("the tree route should seal the null");

        assert!(
            typed.term::<Option<OreTerm<u32>>, _>().is_none(),
            "a null should have no order term"
        );
        assert_eq!(
            term_of_kind::<OreTerm<u32>>(&tree),
            None,
            "the tree of a null should store no order term"
        );
    }

    #[tokio::test]
    async fn has_no_match_terms() {
        let (cipher, _) = recording_cipher().await;

        let typed: Encrypted<Option<String>, HList![Option<MatchTerms<MatchIndex>>], HNil> =
            ciphertext()
                .of::<Option<String>>()
                .index(matching())
                .path(segment!("notes"))
                .encrypt(None::<String>, &cipher.default_keyset())
                .typed()
                .await
                .expect("the typed call should seal the null");

        assert!(
            typed.term::<Option<MatchTerms<MatchIndex>>, _>().is_none(),
            "a null should have no match terms"
        );
    }

    #[tokio::test]
    async fn opens_to_none() {
        let (cipher, _) = recording_cipher().await;
        let declaration = || {
            ciphertext()
                .of::<Option<String>>()
                .index(equality())
                .index(ore::<String>())
                .path(segment!("email"))
        };
        let typed: EmailThatCanBeNull = declaration()
            .encrypt(None::<String>, &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the null");

        let opened: Option<String> = declaration()
            .decrypt_typed(typed, &cipher)
            .await
            .expect("the typed output of a null should open");

        assert_eq!(opened, None, "the output should open to the null");
    }
}

/// A log of a typed output, with `{:?}` or `tracing`, shows no term bytes.
/// Each term shows its type and its length only.
mod given_debug_of_an_output_with_indexes {
    use super::*;

    /// The output of a declaration of text with an equality index, an
    /// order index, and the match index.
    type Indexed =
        Encrypted<String, HList![EqualityTerm, OreTerm<String>, MatchTerms<MatchIndex>], HNil>;

    /// Asserts that `shown` has neither the hex form nor the list form of
    /// `bytes`.
    fn assert_shows_none_of(shown: &str, bytes: &[u8]) {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(
            !shown.contains(&hex),
            "Debug should not show the bytes of a term in hex: {shown}"
        );
        assert!(
            !shown.contains(&format!("{bytes:?}")),
            "Debug should not show the bytes of a term as a list: {shown}"
        );
    }

    #[tokio::test]
    async fn shows_the_length_of_each_term_and_none_of_its_bytes() {
        let (cipher, _) = recording_cipher().await;
        let typed: Indexed = ciphertext()
            .of::<String>()
            .index(equality())
            .index(ore::<String>())
            .index(matching())
            .path(segment!("users"))
            .encrypt("ada lovelace", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");

        let shown = format!("{typed:?}");

        let equality: &EqualityTerm = typed.term();
        let order: &OreTerm<String> = typed.term();
        let matching: &MatchTerms<MatchIndex> = typed.term();
        for expected in [
            "EqualityTerm { len: 32 }".to_string(),
            format!("OreTerm {{ len: {} }}", order.as_bytes().len()),
            format!("MatchTerms {{ len: {} }}", matching.to_bytes().len()),
        ] {
            assert!(
                shown.contains(&expected),
                "Debug should show `{expected}`: {shown}"
            );
        }
        assert_shows_none_of(&shown, equality.as_bytes());
        assert_shows_none_of(&shown, order.as_bytes());
        assert_shows_none_of(&shown, &matching.to_bytes());
        assert!(
            !shown.contains(&format!("{:?}", matching.positions())),
            "Debug should not show the positions of the match terms: {shown}"
        );
    }
}

/// What a visitor stores for each kind of term.
#[derive(Debug, PartialEq)]
enum Stored {
    /// The 32 bytes of an equality term.
    Equality([u8; 32]),
    /// The positions of match terms.
    Match(Vec<u16>),
    /// The bytes of an ORE term of text.
    OreOfText(Vec<u8>),
    /// The Rust type of a term of a kind that the visitor does not name.
    /// The visitor has no bytes of such a term.
    Other(&'static str),
}

/// A visitor that stores each term that it names as its real type, and
/// the Rust type of any other term.
struct Terms;

impl Visitor<SealedValue> for Terms {
    type Value = Vec<Stored>;
    type Error = UnsupportedShape;

    fn encrypted<R>(self, outputs: R) -> Result<Vec<Stored>, UnsupportedShape>
    where
        R: OutputsReader<SealedValue>,
    {
        Ok(outputs.read_outputs(TermsOfOne(Vec::new()))?.0)
    }
}

struct TermsOfOne(Vec<Stored>);

impl OutputVisitor<SealedValue> for TermsOfOne {
    type Error = UnsupportedShape;

    fn ciphertext(self, _: SealedValue) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn label<LABEL: Label>(self, _: &LABEL) -> Result<Self, UnsupportedShape> {
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
        let stored = match term.downcast::<EqualityTerm>() {
            Ok(equality) => Stored::Equality(equality.into_bytes()),
            Err(term) => match term.downcast::<MatchTerms<MatchIndex>>() {
                Ok(matching) => Stored::Match(matching.into_positions()),
                // An order term has the type of its plaintext. The visitor
                // names the type that it stores.
                Err(term) => match term.downcast::<OreTerm<String>>() {
                    Ok(order) => Stored::OreOfText(order.to_bytes()),
                    Err(term) => Stored::Other(std::any::type_name_of_val(&term)),
                },
            },
        };
        self.0.push(stored);
        Ok(self)
    }
}

mod given_a_visitor {
    use super::*;

    #[tokio::test]
    async fn is_given_each_term_as_its_real_type() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = || {
            ciphertext()
                .of::<String>()
                .index(equality())
                .index(ore::<String>())
                .path(segment!("email"))
        };
        let typed = declaration()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");
        let tree = declaration()
            .encrypt("ada@example.com", &keyset)
            .await
            .expect("the tree route should seal the value");

        let stored = typed
            .read(Terms)
            .expect("the visitor should read the output");

        let equality: [u8; 32] = term_in_tree(&tree, "eq")
            .try_into()
            .expect("an equality term should be 32 bytes");
        assert_eq!(
            stored,
            vec![
                Stored::Equality(equality),
                Stored::OreOfText(term_in_tree(&tree, "ore")),
            ],
            "the visitor should store each term as its real type, in the order of the declaration"
        );
    }

    /// The term of an order index of each type is a kind of its own. A
    /// visitor that names `OreTerm<String>` does not get `OreTerm<u32>`.
    #[tokio::test]
    async fn is_given_an_order_term_of_another_type_as_another_kind() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = || {
            ciphertext()
                .of::<u32>()
                .index(ore::<u32>())
                .path(segment!("age"))
        };
        let typed = declaration()
            .encrypt(40u32, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");

        let stored = typed
            .read(Terms)
            .expect("the visitor should read the output");

        assert_eq!(
            stored,
            vec![Stored::Other(std::any::type_name::<OreTerm<u32>>())],
            "the visitor should not get an ORE term of a `u32` as an ORE term of text"
        );
    }

    #[tokio::test]
    async fn is_given_match_terms_as_their_real_type() {
        let (cipher, _) = recording_cipher().await;
        let typed: Encrypted<String, HList![MatchTerms<MatchIndex>], HNil> = ciphertext()
            .of::<String>()
            .index(matching())
            .path(segment!("notes"))
            .encrypt("ada lovelace", &cipher.default_keyset())
            .typed()
            .await
            .expect("the typed call should seal the value");
        let positions = typed
            .term::<MatchTerms<MatchIndex>, _>()
            .positions()
            .to_vec();

        let stored = typed
            .read(Terms)
            .expect("the visitor should read the output");

        assert_eq!(
            stored,
            vec![Stored::Match(positions)],
            "the visitor should store the positions"
        );
    }

    #[tokio::test]
    async fn writes_only_the_type_of_a_kind_that_it_does_not_name() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let declaration = || {
            ciphertext()
                .of::<u64>()
                .index(ope::<u64>())
                .path(segment!("age"))
        };
        let typed = declaration()
            .encrypt(40u64, &keyset)
            .typed()
            .await
            .expect("the typed call should seal the value");

        let stored = typed
            .read(Terms)
            .expect("the visitor should read the output");

        assert_eq!(
            stored,
            vec![Stored::Other(std::any::type_name::<OpeTerm<u64>>())],
            "the visitor should write the type of a kind that it does not name, and no bytes"
        );
    }
}
