//! The typed output of a dynamic declaration.
//!
//! A `DynamicDeclaration` returns a `DynamicOutput`: a tree of the same
//! typed output structs as a static declaration returns. One visitor reads
//! both. It builds the same stored value from each, apart from the sealed
//! bytes. `decrypt_typed` opens the dynamic output with the checks of the
//! typed route.
#![cfg(feature = "dynamic")]

mod common;

use std::sync::Mutex;

use common::{recording_cipher, RecordingSource, SentDescriptors};
use stack_encrypt::context::{given, label, TenantId, UniqueId};
use stack_encrypt::decrypt::DecryptionDeclaration as _;
use stack_encrypt::dynamic::{
    DynamicDeclaration, DynamicEncrypted, DynamicGivenValues, DynamicOutput, GivenError,
};
use stack_encrypt::encrypt::{
    ciphertext, equality, matching, ore, ore_block, passthrough, sequence, Declaration as _,
    EncryptionDeclaration as _, MatchIndex,
};
use stack_encrypt::error::refusal::Reason;
use stack_encrypt::index::{EqualityTerm, MatchTerms, OpeTerm, OreBlockTerm, OreTerm};
use stack_encrypt::output::IntoLeaf as _;
use stack_encrypt::output::{
    CiphertextOfKind, Encrypted, EntryVisitor, HList, Label, MapReader, OutputVisitor,
    OutputsReader, Path, PathSegment, Reader, SequenceReader, Term, Tree, UnderContext,
    UnsupportedShape, Visitor,
};
use stack_encrypt::value::{Date, Decimal, Timestamp};
use stack_encrypt::{segment, Error, NonEmpty, SealedValue, StackCipher};

/// A cipher over a key source that records each key request.
type Cipher = StackCipher<RecordingSource>;

/// The reason of a refusal of the input, or `None` for another error.
fn reason<T>(result: Result<T, Error>) -> Option<Reason> {
    match result {
        Err(Error::Input(refusal)) => refusal.reason(),
        _ => None,
    }
}

/// The data of a passthrough that states no plaintext.
fn in_the_clear() -> DynamicDeclaration {
    DynamicDeclaration::from_declaration(passthrough()).expect("a passthrough has data")
}

/// How many key requests were sent, to generate or to retrieve.
fn key_requests(sent: &Mutex<SentDescriptors>) -> usize {
    let sent = sent.lock().expect("the lock");
    sent.generate.len() + sent.retrieve.len()
}

/// What a visitor writes of each value: one line, with the key of each
/// field that the value is in.
///
/// The one visitor reads the output of a static declaration and the
/// dynamic output. Each line has every part of the value but its sealed
/// bytes. Two encryptions of one value have other sealed bytes.
#[derive(Clone, Copy)]
struct Written;

impl Written {
    /// Every part of each value but its sealed bytes.
    fn without_sealed_bytes() -> Self {
        Self
    }
}

impl Visitor<SealedValue> for Written {
    type Value = Vec<String>;
    type Error = UnsupportedShape;

    fn encrypted<READER: OutputsReader<SealedValue>>(
        self,
        outputs: READER,
    ) -> Result<Vec<String>, UnsupportedShape> {
        let line = outputs.read_outputs(Line {
            text: String::new(),
        })?;
        Ok(vec![line.text])
    }

    fn sequence<READER: SequenceReader<SealedValue>>(
        self,
        mut items: READER,
    ) -> Result<Vec<String>, UnsupportedShape> {
        let mut lines = Vec::new();
        let mut index = 0;
        while let Some(item) = items.next() {
            lines.extend(
                item.read(self)?
                    .into_iter()
                    .map(|line| format!("[{index}] {line}")),
            );
            index += 1;
        }
        Ok(lines)
    }

    fn map<READER: MapReader<SealedValue>>(
        self,
        entries: READER,
    ) -> Result<Vec<String>, UnsupportedShape> {
        Ok(entries
            .read_entries(Fields {
                visitor: self,
                lines: Vec::new(),
            })?
            .lines)
    }
}

/// The lines of the fields of a record.
struct Fields {
    visitor: Written,
    lines: Vec<String>,
}

impl EntryVisitor<SealedValue> for Fields {
    type Error = UnsupportedShape;

    fn entry<READER: Reader<SealedValue>>(
        mut self,
        key: &str,
        node: READER,
    ) -> Result<Self, UnsupportedShape> {
        let lines = node.read(self.visitor)?;
        self.lines
            .extend(lines.into_iter().map(|line| format!("{key}: {line}")));
        Ok(self)
    }
}

/// The line of one value.
struct Line {
    text: String,
}

impl OutputVisitor<SealedValue> for Line {
    type Error = UnsupportedShape;

    fn ciphertext(mut self, _: SealedValue) -> Result<Self, UnsupportedShape> {
        self.text.push_str("sealed");
        Ok(self)
    }

    fn path(mut self, path: Path) -> Result<Self, UnsupportedShape> {
        let segments: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
        self.text.push_str(&format!(" at {}", segments.join(".")));
        Ok(self)
    }

    /// The value of a label is written in a binary format, as hex. A
    /// binary format has a form for bytes, as the frame of a label has.
    fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
        let value = rmp_serde::to_vec(label.value()).map_err(|_| UnsupportedShape)?;
        self.text
            .push_str(&format!(" {}={}", LABEL::KEY, hex(&value)));
        Ok(self)
    }

    fn term<TERM: Term>(mut self, term: TERM) -> Result<Self, UnsupportedShape> {
        self.text.push_str(&format!(" {}", described(term)));
        Ok(self)
    }
}

/// Each order term over each type that an order index takes, by its real
/// type.
macro_rules! name_order_terms {
    ($term:ident, $kind:ident) => {
        name_order_terms!(
            $term, $kind,
            [i16, u16, i32, u32, i64, u64, i128, u128, f32, f64, String, Date, Timestamp, Decimal]
        )
    };
    ($term:ident, $kind:ident, [$($value:ident),*]) => {$(
        let $term = match $term.downcast::<$kind<$value>>() {
            Ok(term) => {
                return format!(
                    "{}<{}>={}",
                    stringify!($kind),
                    stringify!($value),
                    hex(term.as_bytes())
                )
            }
            Err(term) => term,
        };
    )*};
}

/// A term, with the name of its real type when the visitor names it. The
/// visitor gets the real type with `downcast`, from the output of a static
/// declaration and from the dynamic output.
fn described<TERM: Term>(term: TERM) -> String {
    let term = match term.downcast::<EqualityTerm>() {
        Ok(term) => return format!("EqualityTerm={}", hex(term.as_bytes())),
        Err(term) => term,
    };
    let term = match term.downcast::<MatchTerms<MatchIndex>>() {
        Ok(terms) => return format!("MatchTerms={:?}", terms.positions()),
        Err(term) => term,
    };
    name_order_terms!(term, OreTerm);
    name_order_terms!(term, OpeTerm);
    name_order_terms!(term, OreBlockTerm);
    format!("unnamed {}={}", TERM::KEY, hex(&term.into_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A tenant ID of text that is not empty, owned so that it reads back.
fn tenant_text(text: &str) -> NonEmpty<String> {
    NonEmpty::new(text.to_owned()).expect("the text is not empty")
}

/// The email of a user: a labelled path, a labelled tenant, and a labelled
/// unique ID of text. Each kind of label of the dynamic output.
macro_rules! email {
    () => {
        ciphertext()
            .of::<String>()
            .path(label(segment!("users")))
            .partition(label(TenantId(42u64)))
            .bind(label(UniqueId(tenant_text("row-7"))))
    };
}

/// The output of `email!()`.
type EmailOutput = Encrypted<String, HList![], HList![TenantId<u64>, UniqueId<NonEmpty<String>>]>;

/// `email!()` as a `DynamicDeclaration`.
fn email_data() -> DynamicDeclaration {
    DynamicDeclaration::from_declaration(email!()).expect("the declaration has a form as data")
}

mod given_one_value_with_labels {
    use super::*;

    #[tokio::test]
    async fn the_data_returns_what_the_declaration_in_rust_returns() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let typed: EmailOutput = email!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the static declaration should seal the value");
        let data: DynamicOutput = email_data()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the data should seal the value");

        let written = typed.read(Written::without_sealed_bytes());
        assert_eq!(
            written,
            // 42 is `2a`. The text "row-7" is `a5`, its length, then
            // its bytes.
            Ok(vec![
                "sealed at users tenant_id=2a unique_id=a5726f772d37".to_owned()
            ]),
            "the visitor should be given the path and each label"
        );
        assert_eq!(
            data.read(Written::without_sealed_bytes()),
            written,
            "one visitor should write the same value from the data and from the static declaration"
        );
    }

    #[tokio::test]
    async fn the_data_opens_its_own_output() {
        let (cipher, _) = recording_cipher().await;
        let data: DynamicOutput = email_data()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value");

        let opened: String = email_data()
            .decrypt_typed(data, &cipher)
            .await
            .expect("the data should open its own output");

        assert_eq!(opened, "ada@example.com", "the value should open");
    }

    #[tokio::test]
    async fn the_data_refuses_another_stored_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let other = DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(TenantId(7u64)))
                .bind(label(UniqueId(tenant_text("row-7")))),
        )
        .expect("the declaration has a form as data");
        let stored: DynamicOutput = other
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value");

        let refused: Result<String, _> = email_data().decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(refused, Err(stack_encrypt::Error::ContextMismatch { .. })),
            "the data should refuse the output of another tenant, got: {refused:?}"
        );
        assert_eq!(
            sent.lock().expect("the lock").retrieve.len(),
            0,
            "no key should be requested"
        );
    }
}

mod given_labels_that_the_caller_gives {
    use super::*;

    /// `email!()`, whose caller gives the tenant and the unique ID.
    macro_rules! email_of_the_caller {
        () => {
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(given::<TenantId<u64>>()))
                .bind(label(given::<UniqueId<NonEmpty<String>>>()))
        };
    }

    /// The data of `email_of_the_caller!()`.
    fn data() -> DynamicDeclaration {
        DynamicDeclaration::from_declaration(email_of_the_caller!())
            .expect("the declaration has a form as data")
    }

    /// The values of a call for the tenant 42 and the row `row-7`.
    fn values() -> DynamicGivenValues {
        serde_json::from_value(serde_json::json!({
            "partition": { "tenant_id": 42 },
            "bind": { "unique_id": "row-7" },
        }))
        .expect("the data has the values of a call")
    }

    #[tokio::test]
    async fn one_visitor_writes_the_same_value_from_the_data_and_from_rust() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let typed: EmailOutput = email_of_the_caller!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .with_partition(TenantId(42))
            .with_bind(UniqueId(tenant_text("row-7")))
            .await
            .expect("the static declaration should seal the value");
        let of_data: DynamicOutput = data()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .with_given(values())
            .await
            .expect("the data should seal the value");

        let written = of_data.read(Written::without_sealed_bytes());
        assert_eq!(
            written,
            Ok(vec![
                "sealed at users tenant_id=2a unique_id=a5726f772d37".to_owned()
            ]),
            "the output should have the labels that the caller gave"
        );
        assert_eq!(
            typed.read(Written::without_sealed_bytes()),
            written,
            "the data and the static declaration should give the same labels"
        );
        let generated = sent.lock().expect("the lock").generated();
        assert_eq!(generated.len(), 2, "each should request one key");
        assert_eq!(
            generated[0], generated[1],
            "the two should request their keys under one descriptor"
        );
    }

    #[tokio::test]
    async fn the_values_can_be_given_before_or_after_typed() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let call = || data().encrypt("ada@example.com", &keyset);

        let before = call().with_given(values()).typed().await;
        let after = call().typed().with_given(values()).await;

        assert_eq!(
            before
                .expect("the data should seal the value")
                .read(Written::without_sealed_bytes()),
            after
                .expect("the data should seal the value")
                .read(Written::without_sealed_bytes()),
            "the order of the two methods should not change the output"
        );
    }

    #[tokio::test]
    async fn the_data_opens_its_output_for_the_labels_that_the_call_expects() {
        let (cipher, sent) = recording_cipher().await;
        let seal = || async {
            data()
                .encrypt("ada@example.com", &cipher.default_keyset())
                .typed()
                .with_given(values())
                .await
                .expect("the data should seal the value")
        };

        let refused: Result<String, _> = data()
            .decrypt_typed(seal().await, &cipher)
            .expect(TenantId(7u64))
            .expect(UniqueId(tenant_text("row-7")))
            .await;
        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the output of another tenant should be refused, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("the lock").retrieve.is_empty(),
            "no key should be requested for a value that is refused"
        );

        let opened: Result<String, _> = data()
            .decrypt_typed(seal().await, &cipher)
            .expect(TenantId(42u64))
            .expect(UniqueId(tenant_text("row-7")))
            .await;
        assert_eq!(
            opened.ok().as_deref(),
            Some("ada@example.com"),
            "the labels of the output should open it"
        );
    }

    #[tokio::test]
    async fn the_data_refuses_a_typed_decrypt_call_that_does_not_expect_a_label() {
        // The same call of the static declaration does not compile.
        let (cipher, sent) = recording_cipher().await;
        let output = data()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .with_given(values())
            .await
            .expect("the data should seal the value");

        let refused: Result<String, _> = data()
            .decrypt_typed(output, &cipher)
            .expect(TenantId(42u64))
            .await;

        assert!(
            matches!(
                &refused,
                Err(Error::Other(inside))
                    if inside.downcast_ref() == Some(&GivenError::NoValue("unique_id"))
            ),
            "the unique ID should be refused as not given, got: {refused:?}"
        );
        assert!(
            sent.lock().expect("the lock").retrieve.is_empty(),
            "no key should be requested"
        );
    }
}

mod given_one_value_with_every_kind_of_term {
    use super::*;

    /// A text value with an equality, a match, and an order index.
    macro_rules! text {
        () => {
            ciphertext()
                .of::<String>()
                .index(equality())
                .index(matching())
                .index(ore::<String>())
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64)))
        };
    }

    #[tokio::test]
    async fn the_data_without_the_index_opens_the_output_and_drops_the_terms() {
        use stack_encrypt::dynamic::{DynamicTerm, OrderTerms};
        use stack_encrypt::output::{HCons, HNil};

        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let (_, _, HCons(equality, HCons(matching, HCons(order, HNil))), _) = text!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the text should seal")
            .into_parts();
        let data = DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64))),
        )
        .expect("the declaration has a form as data");
        let Tree::Value(value) = data
            .clone()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the data should seal the value")
        else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (ciphertext, path, _, labels) = value.into_parts();
        // The data has no index. A host can still give it an output with a
        // term of each kind.
        let terms = vec![
            DynamicTerm::Equality(equality),
            DynamicTerm::Match(matching),
            DynamicTerm::Ore(OrderTerms::String(order)),
        ];
        let stored = Tree::Value(DynamicEncrypted::from_parts(
            ciphertext, path, terms, labels,
        ));

        let opened: String = data
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the data should open an output with terms");

        assert_eq!(opened, "ada@example.com", "the value should open");
    }
}

mod given_a_sequence_of_data {
    use super::*;

    #[tokio::test]
    async fn one_visitor_writes_the_same_rows_and_the_data_opens_its_own() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let emails = || vec!["ada@example.com", "grace@example.com"];

        let rows: Vec<EmailOutput> = sequence()
            .each(email!())
            .encrypt(emails(), &keyset)
            .typed()
            .await
            .expect("the static sequence should seal");
        let data: Vec<DynamicOutput> = sequence()
            .each(email_data())
            .encrypt(emails(), &keyset)
            .typed()
            .await
            .expect("the sequence of data should seal");
        assert_eq!(
            data.clone().read(Written::without_sealed_bytes()),
            rows.read(Written::without_sealed_bytes()),
            "one visitor should write the same rows from each"
        );

        let opened: Vec<String> = sequence()
            .each(email_data())
            .decrypt_typed(data, &cipher)
            .await
            .expect("the data should open its own rows");

        assert_eq!(opened, emails(), "the data should open each row");
    }
}

mod given_a_value_in_the_clear {
    use super::*;

    #[tokio::test]
    async fn returns_its_frame_and_opens() {
        let (cipher, _) = recording_cipher().await;

        let stored: DynamicOutput = in_the_clear()
            .encrypt("public", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should store the value");
        assert!(
            matches!(stored, Tree::Passthrough(_)),
            "a value in the clear should be a frame"
        );
        let opened: String = in_the_clear()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the data should read the value back");

        assert_eq!(opened, "public", "the value should read back");
    }
}

mod given_every_kind_of_term_and_label {
    use super::*;

    #[tokio::test]
    async fn the_debug_of_a_term_of_the_data_form_is_the_debug_of_the_term_in_it() {
        use stack_encrypt::dynamic::{DynamicTerm, OrderTerms};
        use stack_encrypt::output::{HCons, HNil};

        let (cipher, _) = recording_cipher().await;
        let (_, _, HCons(equality, HCons(matching, HCons(order, HNil))), _) = ciphertext()
            .of::<String>()
            .index(equality())
            .index(matching())
            .index(ore_block::<String>())
            .path(segment!("values"))
            .encrypt("ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the value should seal")
            .into_parts();
        let terms = vec![
            DynamicTerm::Equality(equality.clone()),
            DynamicTerm::Match(matching.clone()),
            DynamicTerm::OreBlock(OrderTerms::String(order.clone())),
        ];

        assert_eq!(
            format!("{terms:?}"),
            format!("[Equality({equality:?}), Match({matching:?}), OreBlock(String({order:?}))]"),
            "each term of the dynamic output should show what the term in it shows, and nothing else"
        );
        assert!(
            format!("{order:?}").starts_with("OreBlockTerm { len: "),
            "a block ORE term should show its length, and not its bytes"
        );
    }

    /// Both kinds of label, each with a value of one type. One visitor
    /// builds the same value from a static declaration and from its
    /// `DynamicDeclaration`.
    macro_rules! each_label_value {
        ($cipher:expr, $($what:literal: $tenant:expr, $unique:expr);* $(;)?) => {$(
            let keyset = $cipher.default_keyset();
            let declaration = || {
                ciphertext()
                    .of::<String>()
                    .path(segment!("values"))
                    .partition(label(TenantId($tenant)))
                    .bind(label(UniqueId($unique)))
            };
            let data = DynamicDeclaration::from_declaration(declaration())
                .expect("the declaration has a form as data");
            let typed = declaration()
                .encrypt("ada", &keyset)
                .typed()
                .await
                .expect(concat!("the declaration with labels of ", $what, " should seal"));
            let from_data: DynamicOutput = data
                .encrypt("ada", &keyset)
                .typed()
                .await
                .expect(concat!("the data with labels of ", $what, " should seal"));

            assert_eq!(
                from_data.read(Written::without_sealed_bytes()),
                typed.read(Written::without_sealed_bytes()),
                concat!("the data should store the same labels of ", $what)
            );
        )*};
    }

    #[tokio::test]
    async fn one_visitor_builds_the_same_value_from_each_kind_of_label() {
        let (cipher, _) = recording_cipher().await;

        each_label_value!(
            cipher,
            "integers": 42u64, -7i32;
            "text": tenant_text("acme"), tenant_text("row-7");
            "bytes": NonEmpty::new(vec![1u8, 2]).expect("not empty"),
                NonEmpty::new(vec![3u8]).expect("not empty");
        );
    }
}

mod given_terms_that_a_host_puts_in_a_dynamic_output {
    use super::*;
    use stack_encrypt::dynamic::{DynamicTerm, OrderTerms};
    use stack_encrypt::encrypt::ope;
    use stack_encrypt::output::{HCons, HNil};

    /// The bytes of a term of each order scheme, each from an encryption of
    /// a `String`. `from_bytes` checks only the shape of a term. So the same
    /// bytes make a term over each type that an order index takes.
    struct OrderBytes {
        ore: Vec<u8>,
        ope: Vec<u8>,
        ore_block: Vec<u8>,
    }

    /// The terms of one text value: its equality term, its match terms, and
    /// the bytes of its order terms.
    async fn text_terms(cipher: &Cipher) -> (EqualityTerm, MatchTerms<MatchIndex>, OrderBytes) {
        let keyset = cipher.default_keyset();
        let (_, _, HCons(equality, HCons(matching, HCons(ore_term, HNil))), _) = ciphertext()
            .of::<String>()
            .index(equality())
            .index(matching())
            .index(ore::<String>())
            .path(segment!("values"))
            .encrypt("ada", &keyset)
            .typed()
            .await
            .expect("the value should seal with an equality, a match, and an ORE index")
            .into_parts();
        let (_, _, HCons(ope_term, HNil), _) = ciphertext()
            .of::<String>()
            .index(ope::<String>())
            .path(segment!("values"))
            .encrypt("ada", &keyset)
            .typed()
            .await
            .expect("the value should seal with an OPE index")
            .into_parts();
        let (_, _, HCons(block_term, HNil), _) = ciphertext()
            .of::<String>()
            .index(ore_block::<String>())
            .path(segment!("values"))
            .encrypt("ada", &keyset)
            .typed()
            .await
            .expect("the value should seal with a block ORE index")
            .into_parts();
        let bytes = OrderBytes {
            ore: Term::into_bytes(ore_term),
            ope: Term::into_bytes(ope_term),
            ore_block: Term::into_bytes(block_term),
        };
        (equality, matching, bytes)
    }

    /// What `Written` writes of a value with `terms` and no label. Its path
    /// `values` is not labelled, so the visitor is not given it.
    async fn written_with(
        cipher: &Cipher,
        terms: Vec<DynamicTerm>,
    ) -> Result<Vec<String>, UnsupportedShape> {
        let data = DynamicDeclaration::from_declaration(
            ciphertext().of::<String>().path(segment!("values")),
        )
        .expect("the declaration has a form as data");
        let Tree::Value(value) = data
            .encrypt("ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value")
        else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (sealed, path, _, labels) = value.into_parts();
        let stored: DynamicOutput =
            Tree::Value(DynamicEncrypted::from_parts(sealed, path, terms, labels));
        stored.read(Written::without_sealed_bytes())
    }

    /// The order terms of one scheme over each type that an order index
    /// takes, each made from `$bytes`, and the name that `described` gives
    /// each one.
    macro_rules! every_order_kind {
        ($scheme:ident, $term:ident, $bytes:expr) => {
            every_order_kind!(
                $scheme, $term, $bytes,
                [
                    Int16: i16, UInt16: u16, Int32: i32, UInt32: u32, Int64: i64,
                    UInt64: u64, Int128: i128, UInt128: u128, Float32: f32,
                    Float64: f64, String: String, Date: Date, Timestamp: Timestamp,
                    Decimal: Decimal
                ]
            )
        };
        ($scheme:ident, $term:ident, $bytes:expr, [$($kind:ident: $value:ident),*]) => {{
            let bytes: &[u8] = &$bytes;
            let terms = vec![$(
                DynamicTerm::$scheme(OrderTerms::$kind(
                    $term::<$value>::from_bytes(bytes.to_vec())
                        .expect("the bytes should make a term over each type"),
                )),
            )*];
            let names = vec![$(
                format!("{}<{}>={}", stringify!($term), stringify!($value), hex(bytes)),
            )*];
            (terms, names)
        }};
    }

    /// `described` tries each real type in turn and gets the term back from
    /// each type that is not its own. So a term that is named with its own
    /// bytes was given back by every downcast to another type before it.
    #[tokio::test]
    async fn the_visitor_is_given_each_kind_of_term_as_its_real_type_in_the_order_of_the_list() {
        let (cipher, _) = recording_cipher().await;
        let (equality, matching, bytes) = text_terms(&cipher).await;
        let order = OreTerm::<String>::from_bytes(bytes.ore.clone()).expect("an ORE term");
        let ope_term = OpeTerm::<String>::from_bytes(bytes.ope.clone()).expect("an OPE term");
        let block =
            OreBlockTerm::<String>::from_bytes(bytes.ore_block.clone()).expect("a block ORE term");
        let names = [
            format!("OreBlockTerm<String>={}", hex(&bytes.ore_block)),
            format!("MatchTerms={:?}", matching.positions()),
            format!("OpeTerm<String>={}", hex(&bytes.ope)),
            format!("EqualityTerm={}", hex(equality.as_bytes())),
            format!("OreTerm<String>={}", hex(&bytes.ore)),
        ];
        let terms = vec![
            DynamicTerm::OreBlock(OrderTerms::String(block)),
            DynamicTerm::Match(matching),
            DynamicTerm::Ope(OrderTerms::String(ope_term)),
            DynamicTerm::Equality(equality),
            DynamicTerm::Ore(OrderTerms::String(order)),
        ];

        let written = written_with(&cipher, terms).await;

        assert_eq!(
            written,
            Ok(vec![format!("sealed {}", names.join(" "))]),
            "the visitor should be given each term as its real type, in the order of the list"
        );
    }

    #[tokio::test]
    async fn the_visitor_is_given_each_ore_term_as_its_real_type() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, bytes) = text_terms(&cipher).await;
        let (terms, names) = every_order_kind!(Ore, OreTerm, bytes.ore);

        let written = written_with(&cipher, terms).await;

        assert_eq!(
            written,
            Ok(vec![format!("sealed {}", names.join(" "))]),
            "the visitor should be given an ORE term over each type as its real type, in order"
        );
    }

    #[tokio::test]
    async fn the_visitor_is_given_each_ope_term_as_its_real_type() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, bytes) = text_terms(&cipher).await;
        let (terms, names) = every_order_kind!(Ope, OpeTerm, bytes.ope);

        let written = written_with(&cipher, terms).await;

        assert_eq!(
            written,
            Ok(vec![format!("sealed {}", names.join(" "))]),
            "the visitor should be given an OPE term over each type as its real type, in order"
        );
    }

    #[tokio::test]
    async fn the_visitor_is_given_each_block_ore_term_as_its_real_type() {
        let (cipher, _) = recording_cipher().await;
        let (_, _, bytes) = text_terms(&cipher).await;
        let (terms, names) = every_order_kind!(OreBlock, OreBlockTerm, bytes.ore_block);

        let written = written_with(&cipher, terms).await;

        assert_eq!(
            written,
            Ok(vec![format!("sealed {}", names.join(" "))]),
            "the visitor should be given a block ORE term over each type as its real type, in order"
        );
    }
}

mod given_an_output_that_the_declaration_does_not_have {
    use super::*;

    #[tokio::test]
    async fn decrypt_typed_refuses_a_path_that_the_declaration_does_not_label() {
        let (cipher, sent) = recording_cipher().await;
        let unlabelled = || {
            ciphertext()
                .of::<String>()
                .index(equality())
                .path(segment!("users"))
                .path(segment!("email"))
        };
        let (scalar, _, terms, labels) = unlabelled()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the declaration should seal the value")
            .into_parts();
        // An EQL value always stores its path in `i`. So an output read
        // back from one has the path, whatever the declaration labels.
        let users_email = Path::from_texts(["users", "email"]).expect("each text is a segment");
        let with_a_path = Encrypted::from_parts(scalar, users_email, terms, labels);
        let before = key_requests(&sent);

        let by_decryption: Result<String, _> =
            unlabelled().decrypt_typed(with_a_path, &cipher).await;

        assert!(
            matches!(by_decryption, Err(Error::ContextMismatch { .. })),
            "decryption should refuse a path that the declaration does not label, got: {by_decryption:?}"
        );
        assert_eq!(key_requests(&sent), before, "no key should be requested");
    }
}

mod given_the_tree_route_of_the_same_data {
    use super::*;
    use stack_encrypt::{CipherText, StackCipherText};

    /// The stored outputs of the tree route, with the node under `c`
    /// replaced by `scalar`.
    fn with_the_scalar(tree: StackCipherText, scalar: SealedValue) -> StackCipherText {
        let CipherText::Map(entries) = tree else {
            panic!("a ciphertext stores a map");
        };
        let entries = entries
            .into_iter()
            .map(|(key, node)| match key.as_str() {
                "c" => (key, CipherText::Single(scalar.clone())),
                _ => (key, node),
            })
            .collect();
        CipherText::Map(entries)
    }

    #[tokio::test]
    async fn seals_under_the_context_of_the_tree_route() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let tree = email_data()
            .encrypt("ada@example.com", &keyset)
            .pending()
            .context();
        let typed = email_data()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .pending()
            .context();

        assert_eq!(tree, typed, "the two routes should seal under one context");
    }

    #[tokio::test]
    async fn requests_its_key_under_the_descriptor_of_the_tree_route() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();

        let _tree = email_data()
            .encrypt("ada@example.com", &keyset)
            .await
            .expect("the tree route should seal the value");
        let _typed: DynamicOutput = email_data()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the typed route should seal the value");
        let generated = sent.lock().expect("the lock").generated();

        assert_eq!(generated.len(), 2, "each route should request one key");
        assert_eq!(
            generated[0], generated[1],
            "the two routes should request their keys under one descriptor"
        );
    }

    #[tokio::test]
    async fn the_tree_route_opens_the_typed_scalar_of_the_data() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed: DynamicOutput = email_data()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the typed route should seal the value");
        let tree = email_data()
            .encrypt("grace@example.com", &keyset)
            .await
            .expect("the tree route should seal the value");

        let Tree::Value(typed) = typed else {
            panic!("the typed output of one value should be a `Tree::Value`");
        };
        let (ciphertext, _, _, _) = typed.into_parts();
        let opened: String = email_data()
            .decrypt(with_the_scalar(tree, ciphertext.into_leaf()), &cipher)
            .await
            .expect("the tree route should open the typed scalar");

        assert_eq!(
            opened, "ada@example.com",
            "the typed scalar should open to its value"
        );
    }
}

mod given_data_that_states_no_plaintext {
    use super::*;

    /// The data of `ciphertext()`, with no `plaintext`.
    fn unstated() -> DynamicDeclaration {
        DynamicDeclaration::from_declaration(ciphertext().path(segment!("users")))
            .expect("the declaration has a form as data")
    }

    #[tokio::test]
    async fn refuses_a_typed_output_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;

        let refused: Result<DynamicOutput, _> = unstated()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await;

        assert_eq!(
            reason(refused),
            Some(Reason::NoPlaintext),
            "data with no plaintext should have no typed output"
        );
        assert_eq!(key_requests(&sent), 0, "no key should be requested");
    }

    #[tokio::test]
    async fn refuses_to_open_a_typed_output() {
        let (cipher, sent) = recording_cipher().await;
        let stored: DynamicOutput = DynamicDeclaration::from_declaration(
            ciphertext().of::<String>().path(segment!("users")),
        )
        .expect("the declaration has a form as data")
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .await
        .expect("the data should seal the value");
        let requested = key_requests(&sent);

        let opened: Result<String, _> = unstated().decrypt_typed(stored, &cipher).await;

        assert_eq!(
            reason(opened),
            Some(Reason::NoPlaintext),
            "data with no plaintext should open no typed output"
        );
        assert_eq!(
            key_requests(&sent),
            requested,
            "no key should be requested to open"
        );
    }

    #[tokio::test]
    async fn the_tree_route_takes_a_value_of_any_kind() {
        let (cipher, _) = recording_cipher().await;

        let sealed = unstated()
            .encrypt(7u32, &cipher.default_keyset())
            .await
            .expect("the tree route should take a value of any kind");
        let opened: u32 = unstated()
            .decrypt(sealed, &cipher)
            .await
            .expect("the tree route should open the value");

        assert_eq!(opened, 7, "the value should open");
    }
}

mod given_a_value_of_another_plaintext {
    use super::*;

    /// The data of a declaration of `$plaintext` at the path `ages`.
    macro_rules! ages_data {
        ($plaintext:ty) => {
            DynamicDeclaration::from_declaration(
                ciphertext().of::<$plaintext>().path(segment!("ages")),
            )
            .expect("the declaration has a form as data")
        };
    }

    /// The output of `$value`, sealed by the data of a declaration of
    /// `$plaintext` at the path `ages`.
    macro_rules! stored_as {
        ($cipher:expr, $plaintext:ty, $value:expr) => {{
            let stored: DynamicOutput = ages_data!($plaintext)
                .encrypt($value, &$cipher.default_keyset())
                .typed()
                .await
                .expect("the data should seal the value");
            stored
        }};
    }

    #[tokio::test]
    async fn the_data_refuses_to_open_it_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let as_u32 = stored_as!(cipher, u32, 7u32);
        let as_option = stored_as!(cipher, Option<u32>, Some(7u32));
        let requested = key_requests(&sent);

        let as_i64: Result<i64, _> = ages_data!(i64).decrypt_typed(as_u32.clone(), &cipher).await;
        let as_nullable: Result<Option<u32>, _> =
            ages_data!(Option<u32>).decrypt_typed(as_u32, &cipher).await;
        let as_never_null: Result<u32, _> = ages_data!(u32).decrypt_typed(as_option, &cipher).await;

        for (refused, what) in [
            (reason(as_i64), "a u32 under an i64"),
            (reason(as_nullable), "a u32 under an Option<u32>"),
            (reason(as_never_null), "an Option<u32> under a u32"),
        ] {
            assert_eq!(refused, Some(Reason::FieldType), "{what} should be refused");
        }
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }

    #[tokio::test]
    async fn the_data_refuses_to_open_a_leaf_of_another_kind_of_the_same_length() {
        let (cipher, _) = recording_cipher().await;
        let Tree::Value(value) = stored_as!(cipher, i32, 7i32) else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (sealed, path, terms, labels) = value.into_parts();
        // The kind is stated by hand, so the check of its length passes:
        // an `i32` has the length of a `u32`.
        let claimed = CiphertextOfKind::try_from_leaf(
            sealed.into_leaf(),
            stack_encrypt::dynamic::ValueKind::UInt32,
        )
        .expect("a leaf of an i32 has the length of a u32");
        let stored = Tree::Value(DynamicEncrypted::from_parts(claimed, path, terms, labels));

        let opened: Result<u32, _> = ages_data!(u32).decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(opened, Err(Error::OpenedType { expected: "uint32" })),
            "the data should refuse the opened i32 for its u32, got: {opened:?}"
        );
    }

    #[tokio::test]
    async fn the_data_form_has_the_kind_of_the_value() {
        let (cipher, _) = recording_cipher().await;

        let Tree::Value(value) = stored_as!(cipher, Option<u32>, Some(7u32)) else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (ciphertext, _, _, _) = value.into_parts();

        assert_eq!(
            (ciphertext.kind(), ciphertext.is_nullable()),
            (stack_encrypt::dynamic::ValueKind::UInt32, true),
            "the ciphertext should have the kind of an Option<u32>"
        );
    }
}

mod given_labels_stored_around_a_value {
    use super::*;

    /// The output of the data of `email!()`, with its labels stored in a
    /// `Tree::UnderContext` over the value and not on it.
    async fn under_context(cipher: &Cipher) -> DynamicOutput {
        let Tree::Value(value) = email_data()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value")
        else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (ciphertext, path, terms, labels) = value.into_parts();
        Tree::UnderContext(UnderContext::new(
            Path::default(),
            labels,
            Box::new(Tree::Value(DynamicEncrypted::from_parts(
                ciphertext,
                path,
                terms,
                Vec::new(),
            ))),
        ))
    }

    #[tokio::test]
    async fn the_data_reads_them_and_opens() {
        let (cipher, _) = recording_cipher().await;
        let stored = under_context(&cipher).await;

        let opened: String = email_data()
            .decrypt_typed(stored, &cipher)
            .await
            .expect("the data should open a value with its labels over it");

        assert_eq!(opened, "ada@example.com", "the value should open");
    }

    #[tokio::test]
    async fn the_data_refuses_another_tenant_around_the_value_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let other = DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(TenantId(7u64)))
                .bind(label(UniqueId(tenant_text("row-7")))),
        )
        .expect("the declaration has a form as data");
        let stored = under_context(&cipher).await;
        let requested = key_requests(&sent);

        let refused: Result<String, _> = other.decrypt_typed(stored, &cipher).await;

        assert!(
            matches!(refused, Err(Error::ContextMismatch { .. })),
            "the data should refuse another tenant over the value, got: {refused:?}"
        );
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }
}

mod given_a_tree_of_another_shape {
    use super::*;

    /// The output of the data of `email!()`.
    async fn email_output(cipher: &Cipher) -> DynamicOutput {
        email_data()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value")
    }

    /// The output of a value in the clear.
    async fn clear_output(cipher: &Cipher) -> DynamicOutput {
        in_the_clear()
            .encrypt("public", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should store the value")
    }

    /// `inner` in a `Tree::UnderContext` with an empty path and no label.
    fn under_context(inner: DynamicOutput) -> DynamicOutput {
        Tree::UnderContext(UnderContext::new(
            Path::default(),
            Vec::new(),
            Box::new(inner),
        ))
    }

    #[tokio::test]
    async fn the_data_of_a_value_refuses_it_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let trees = [
            (Tree::Sequence(Vec::new()), "a sequence"),
            (Tree::Map(Vec::new()), "a map"),
            (clear_output(&cipher).await, "a value in the clear"),
            (
                under_context(Tree::Map(Vec::new())),
                "a map under a context",
            ),
        ];
        let requested = key_requests(&sent);

        for (tree, what) in trees {
            let opened: Result<String, _> = email_data().decrypt_typed(tree, &cipher).await;

            assert_eq!(
                reason(opened),
                Some(Reason::NoCiphertextNode),
                "the data of a value should not open {what}"
            );
        }
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }

    #[tokio::test]
    async fn the_data_of_a_value_in_the_clear_refuses_it() {
        let (cipher, sent) = recording_cipher().await;
        let trees = [
            (email_output(&cipher).await, "a sealed value"),
            (Tree::Sequence(Vec::new()), "a sequence"),
            (
                under_context(clear_output(&cipher).await),
                "a value in the clear under a context",
            ),
        ];
        let requested = key_requests(&sent);

        for (tree, what) in trees {
            let opened: Result<String, _> = in_the_clear().decrypt_typed(tree, &cipher).await;

            assert_eq!(
                reason(opened),
                Some(Reason::NotPassthrough),
                "the data of a value in the clear should not open {what}"
            );
        }
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }
}

mod given_a_partition_and_a_bind_that_are_not_labelled {
    use super::*;

    /// The email of a user under a tenant and a row that are in the context
    /// alone. Neither is a label, so neither is stored.
    macro_rules! unlabelled {
        () => {
            ciphertext()
                .of::<String>()
                .path(segment!("users"))
                .partition(TenantId(42u64))
                .bind(UniqueId(tenant_text("row-7")))
        };
    }

    #[tokio::test]
    async fn the_data_stores_neither_as_rust_does() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let data = DynamicDeclaration::from_declaration(unlabelled!())
            .expect("the declaration has a form as data");

        let typed = unlabelled!()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the static declaration should seal the value");
        let from_data: DynamicOutput = data
            .clone()
            .encrypt("ada@example.com", &keyset)
            .typed()
            .await
            .expect("the data should seal the value");

        let written = typed.read(Written::without_sealed_bytes());
        assert_eq!(
            written,
            Ok(vec!["sealed".to_owned()]),
            "the static declaration should store no path and no label"
        );
        assert_eq!(
            from_data.clone().read(Written::without_sealed_bytes()),
            written,
            "the data should store no path and no label either"
        );

        let opened: String = data
            .decrypt_typed(from_data, &cipher)
            .await
            .expect("the data should open its own output");
        assert_eq!(opened, "ada@example.com", "the value should open");
    }

    #[tokio::test]
    async fn the_data_refuses_another_tenant_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored: DynamicOutput = DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(segment!("users"))
                .partition(TenantId(7u64))
                .bind(UniqueId(tenant_text("row-7"))),
        )
        .expect("the declaration has a form as data")
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .await
        .expect("the data should seal the value");
        let requested = key_requests(&sent);

        let refused: Result<String, _> = DynamicDeclaration::from_declaration(unlabelled!())
            .expect("the declaration has a form as data")
            .decrypt_typed(stored, &cipher)
            .await;

        // The tenant is in the context alone, so the leaf does not open
        // under another one.
        assert!(
            refused.is_err(),
            "the data should not open a value of another tenant"
        );
        assert_eq!(
            key_requests(&sent),
            requested + 1,
            "the one key request should be the one that finds the context differs"
        );
    }
}

mod given_a_stored_path_where_none_is_labelled {
    use super::*;

    #[tokio::test]
    async fn the_data_refuses_it_on_the_value_and_under_a_context_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let data = DynamicDeclaration::from_declaration(
            ciphertext().of::<String>().path(segment!("users")),
        )
        .expect("the declaration has a form as data");
        let Tree::Value(value) = DynamicDeclaration::from_declaration(
            ciphertext().of::<String>().path(label(segment!("users"))),
        )
        .expect("the declaration has a form as data")
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .await
        .expect("the data should seal the value") else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (ciphertext, path, terms, labels) = value.into_parts();
        let on_the_value = Tree::Value(DynamicEncrypted::from_parts(
            ciphertext.clone(),
            path.clone(),
            terms.clone(),
            labels.clone(),
        ));
        let under_a_context = Tree::UnderContext(UnderContext::new(
            path,
            Vec::new(),
            Box::new(Tree::Value(DynamicEncrypted::from_parts(
                ciphertext,
                Path::default(),
                terms,
                labels,
            ))),
        ));
        let requested = key_requests(&sent);

        for (stored, what) in [
            (on_the_value, "on the value"),
            (under_a_context, "under a context"),
        ] {
            let refused: Result<String, _> = data.clone().decrypt_typed(stored, &cipher).await;
            assert!(
                matches!(refused, Err(Error::ContextMismatch { .. })),
                "the data should refuse a path {what}, got: {refused:?}"
            );
        }
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }
}

mod given_terms_and_labels_that_the_data_does_not_have {
    use super::*;

    /// The data of a text value at the labelled path `users`, with no label.
    fn no_label_data() -> DynamicDeclaration {
        DynamicDeclaration::from_declaration(
            ciphertext().of::<String>().path(label(segment!("users"))),
        )
        .expect("the declaration has a form as data")
    }

    /// The output of the data of `email!()`. Each label with a key in
    /// `over` is stored in a `Tree::UnderContext` over the value. Each
    /// other label is stored on the value.
    async fn placed(cipher: &Cipher, over: &[&str]) -> DynamicOutput {
        let Tree::Value(value) = email_data()
            .encrypt("ada@example.com", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value")
        else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (ciphertext, path, terms, labels) = value.into_parts();
        let (outside, inside): (Vec<_>, Vec<_>) = labels
            .into_iter()
            .partition(|label| over.contains(&label.key()));
        Tree::UnderContext(UnderContext::new(
            Path::default(),
            outside,
            Box::new(Tree::Value(DynamicEncrypted::from_parts(
                ciphertext, path, terms, inside,
            ))),
        ))
    }

    /// The output of the data of `email!()` without its unique ID.
    async fn tenant_only(cipher: &Cipher) -> DynamicOutput {
        DynamicDeclaration::from_declaration(
            ciphertext()
                .of::<String>()
                .path(label(segment!("users")))
                .partition(label(TenantId(42u64))),
        )
        .expect("the declaration has a form as data")
        .encrypt("ada@example.com", &cipher.default_keyset())
        .typed()
        .await
        .expect("the data should seal the value")
    }

    #[tokio::test]
    async fn refuses_a_missing_label_before_any_key_request() {
        let (cipher, sent) = recording_cipher().await;
        let stored = tenant_only(&cipher).await;
        let requested = key_requests(&sent);

        let missing: Result<String, _> = email_data().decrypt_typed(stored, &cipher).await;

        assert_eq!(
            reason(missing),
            Some(Reason::NoLabelNode),
            "the data should refuse a value without its unique ID"
        );
        assert_eq!(key_requests(&sent), requested, "no key should be requested");
    }

    #[tokio::test]
    async fn a_label_that_the_data_does_not_state_does_not_open() {
        let (cipher, _) = recording_cipher().await;
        let stored = tenant_only(&cipher).await;

        let extra: Result<String, _> = no_label_data().decrypt_typed(stored, &cipher).await;

        // The data with no label reads no tenant. The leaf was sealed
        // under the tenant, so it does not open.
        assert!(
            matches!(extra, Err(Error::Aead)),
            "data with no label should not open a value sealed under a tenant, got: {extra:?}"
        );
    }

    #[tokio::test]
    async fn opens_with_the_tenant_over_the_value_and_the_unique_id_on_it() {
        let (cipher, _) = recording_cipher().await;
        let tenant_over = placed(&cipher, &["tenant_id"]).await;

        let opened: String = email_data()
            .decrypt_typed(tenant_over, &cipher)
            .await
            .expect("the tenant over the value and the unique ID on it should open");

        assert_eq!(opened, "ada@example.com", "the value should open");
    }
}

mod given_a_visitor_that_writes_json {
    use super::*;

    /// A visitor that writes the value of each label of one value as JSON.
    struct JsonLabels;

    impl Visitor<SealedValue> for JsonLabels {
        type Value = Vec<String>;
        type Error = UnsupportedShape;

        fn encrypted<READER: OutputsReader<SealedValue>>(
            self,
            outputs: READER,
        ) -> Result<Vec<String>, UnsupportedShape> {
            outputs
                .read_outputs(LabelsAsJson(Vec::new()))
                .map(|LabelsAsJson(labels)| labels)
        }

        fn sequence<READER: SequenceReader<SealedValue>>(
            self,
            _: READER,
        ) -> Result<Vec<String>, UnsupportedShape> {
            Err(UnsupportedShape)
        }

        fn map<READER: MapReader<SealedValue>>(
            self,
            _: READER,
        ) -> Result<Vec<String>, UnsupportedShape> {
            Err(UnsupportedShape)
        }
    }

    /// The JSON of each label, with its key.
    struct LabelsAsJson(Vec<String>);

    impl OutputVisitor<SealedValue> for LabelsAsJson {
        type Error = UnsupportedShape;

        fn ciphertext(self, _: SealedValue) -> Result<Self, UnsupportedShape> {
            Ok(self)
        }

        fn path(self, _: Path) -> Result<Self, UnsupportedShape> {
            Ok(self)
        }

        fn label<LABEL: Label>(mut self, label: &LABEL) -> Result<Self, UnsupportedShape> {
            let json = serde_json::to_string(label.value()).map_err(|_| UnsupportedShape)?;
            self.0.push(format!("{}={json}", LABEL::KEY));
            Ok(self)
        }

        fn term<TERM: Term>(self, _: TERM) -> Result<Self, UnsupportedShape> {
            Ok(self)
        }
    }

    /// An age under a tenant of 32 bits and a row of bytes. A
    /// `DynamicDeclaration` writes neither value to JSON.
    macro_rules! age {
        () => {
            ciphertext()
                .of::<u32>()
                .path(segment!("ages"))
                .partition(label(TenantId(7u32)))
                .bind(label(UniqueId(
                    NonEmpty::new(vec![1u8, 2]).expect("the bytes are not empty"),
                )))
        };
    }

    #[tokio::test]
    async fn it_writes_the_same_json_from_rust_and_from_the_data_form() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let typed = age!()
            .encrypt(30u32, &keyset)
            .typed()
            .await
            .expect("the static declaration should seal the value");
        let from_data: DynamicOutput = DynamicDeclaration::from_declaration(age!())
            .expect("the declaration has a form as data")
            .encrypt(30u32, &keyset)
            .typed()
            .await
            .expect("the data should seal the value");

        let written = typed.read(JsonLabels);
        assert_eq!(
            written,
            Ok(vec!["tenant_id=7".to_owned(), "unique_id=[1,2]".to_owned()]),
            "the visitor should write each label of the static declaration as JSON"
        );
        assert_eq!(
            from_data.read(JsonLabels),
            written,
            "the visitor should write the same JSON from the output of the data"
        );
    }
}

/// A dynamic declaration with indexes, read from JSON as a language SDK
/// sends it.
mod given_data_with_indexes {
    use super::*;
    use serde_json::json;
    use stack_encrypt::dynamic::{DynamicTerm, OrderTerms};
    use stack_encrypt::encrypt::{downcase, ope, short_words};
    use stack_encrypt::index::{TermError, Tokenizer};
    use stack_encrypt::output::{HCons, HNil};

    fn read(data: serde_json::Value) -> Result<DynamicDeclaration, String> {
        serde_json::from_value(data).map_err(|refused| refused.to_string())
    }

    /// The data of a ciphertext of `kind` with the list `index`, under the
    /// path `name`, the tenant 42, and the unique ID 9.
    fn name_data(kind: serde_json::Value, index: serde_json::Value) -> DynamicDeclaration {
        read(json!({ "ciphertext": {
            "path": { "label": ["name"] },
            "partition": { "label": { "tenant_id": 42 } },
            "bind": { "unique_id": 9 },
            "plaintext": kind,
            "index": index,
        } }))
        .expect("the data should be read")
    }

    /// The typed output of the static declaration `$with_indexes` under the
    /// context of `name_data`.
    macro_rules! typed_in_rust {
        ($with_indexes:expr, $value:expr, $keyset:expr) => {
            $with_indexes
                .path(label(segment!("name")))
                .partition(label(TenantId(42u64)))
                .bind(UniqueId(9u64))
                .encrypt($value, $keyset)
                .typed()
                .await
                .expect("the static declaration should seal the value")
        };
    }

    /// The terms of the one value of `output`.
    fn terms(output: DynamicOutput) -> Vec<DynamicTerm> {
        match output {
            Tree::Value(value) => value.into_parts().2,
            other => panic!("the output of one value should be a `Tree::Value`, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn one_visitor_writes_the_same_value_from_the_data_and_from_rust() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let string = json!({ "kind": "string" });

        let data: DynamicOutput = name_data(
            string.clone(),
            json!(["equality", { "ore": "string" }, "matching"]),
        )
        .encrypt("Ada", &keyset)
        .typed()
        .await
        .expect("the data should seal the value");
        let reversed: DynamicOutput =
            name_data(string, json!(["matching", { "ope": "string" }, "equality"]))
                .encrypt("Ada", &keyset)
                .typed()
                .await
                .expect("the data should seal the value");
        let typed = typed_in_rust!(
            ciphertext()
                .of::<String>()
                .index(equality())
                .index(ore::<String>())
                .index(matching()),
            "Ada",
            &keyset
        );
        let typed_reversed = typed_in_rust!(
            ciphertext()
                .of::<String>()
                .index(matching())
                .index(ope::<String>())
                .index(equality()),
            "Ada",
            &keyset
        );

        let written = data
            .read(Written::without_sealed_bytes())
            .expect("the visitor should read the data");
        assert!(
            written[0].starts_with("sealed at name tenant_id=2a EqualityTerm=")
                && written[0].contains(" OreTerm<String>=")
                && written[0].contains(" MatchTerms=["),
            "the visitor should be given each term as its real type, got: {written:?}"
        );
        assert_eq!(
            Ok(written),
            typed.read(Written::without_sealed_bytes()),
            "each term should be the term of the static declaration, in the order of the data"
        );
        assert_eq!(
            reversed.read(Written::without_sealed_bytes()),
            typed_reversed.read(Written::without_sealed_bytes()),
            "another order of the data should give that order of the terms"
        );
        let descriptors = sent.lock().expect("the lock").generated();
        assert!(
            descriptors.len() == 4 && descriptors.iter().all(|sent| *sent == descriptors[0]),
            "an index should request no data key of its own, got: {descriptors:?}"
        );
    }

    /// For each kind, the order term of each scheme from the data and from
    /// the static declaration of the same index.
    macro_rules! each_order_kind {
        ($keyset:expr, $($variant:ident $name:literal $ty:ty: $value:expr, $other:expr;)*) => {$(
            let kind = json!({ "kind": $name });
            // CLLW terms are deterministic, so the visitor writes the same
            // bytes.
            let from_data = [
                name_data(kind.clone(), json!([{ "ore": $name }])),
                name_data(kind.clone(), json!([{ "ope": $name }])),
            ];
            let mut written = Vec::new();
            for data in from_data {
                let output: DynamicOutput = data
                    .encrypt($value, $keyset)
                    .typed()
                    .await
                    .expect("the data should seal the value");
                written.push(output.read(Written::without_sealed_bytes()));
            }
            let of_ore =
                typed_in_rust!(ciphertext().of::<$ty>().index(ore::<$ty>()), $value, $keyset);
            let of_ope =
                typed_in_rust!(ciphertext().of::<$ty>().index(ope::<$ty>()), $value, $keyset);
            assert_eq!(
                written,
                [
                    of_ore.read(Written::without_sealed_bytes()),
                    of_ope.read(Written::without_sealed_bytes()),
                ],
                "the ORE and OPE terms over {} should be the terms of the static declaration",
                $name
            );

            // Two block ORE terms of one value have other bytes, so the
            // scheme compares them.
            let output: DynamicOutput = name_data(kind, json!([{ "ore_block": $name }]))
                .encrypt($value, $keyset)
                .typed()
                .await
                .expect("the data should seal the value");
            let of_data = match terms(output).pop() {
                Some(DynamicTerm::OreBlock(OrderTerms::$variant(term))) => term,
                other => panic!("expected a block ORE term over {}, got: {other:?}", $name),
            };
            let (_, _, HCons(same, HNil), _) =
                typed_in_rust!(ciphertext().of::<$ty>().index(ore_block::<$ty>()), $value, $keyset)
                    .into_parts();
            let (_, _, HCons(other, HNil), _) =
                typed_in_rust!(ciphertext().of::<$ty>().index(ore_block::<$ty>()), $other, $keyset)
                    .into_parts();
            assert!(
                of_data == same && of_data != other,
                "the block ORE term over {} should equal the term of the same value alone",
                $name
            );
        )*};
    }

    #[tokio::test]
    async fn each_order_index_derives_the_term_of_the_static_index_over_its_kind() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let date = |day| Date::new(jiff::civil::date(2026, 12, day));
        let timestamp = |second| {
            Timestamp::new(jiff::Timestamp::new(second, 5).expect("in range")).expect("in range")
        };
        let decimal = |cents| Decimal::new(rust_decimal::Decimal::new(cents, 2));

        each_order_kind!(
            &keyset,
            Int16 "int16" i16: -7i16, 7i16;
            UInt16 "uint16" u16: 7u16, 8u16;
            Int32 "int32" i32: -7i32, 7i32;
            UInt32 "uint32" u32: 7u32, 8u32;
            Int64 "int64" i64: -7i64, 7i64;
            UInt64 "uint64" u64: 7u64, 8u64;
            Int128 "int128" i128: -7i128, 7i128;
            UInt128 "uint128" u128: 7u128, 8u128;
            Float32 "float32" f32: 1.5f32, 2.5f32;
            Float64 "float64" f64: 1.5f64, 2.5f64;
            String "string" String: "Ada", "Bob";
            Date "date" Date: date(27), date(28);
            Timestamp "timestamp" Timestamp: timestamp(1), timestamp(2);
            Decimal "decimal" Decimal: decimal(12_345), decimal(12_346);
        );
    }

    #[tokio::test]
    async fn a_match_index_has_the_options_of_the_data() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let data: DynamicOutput = name_data(
            json!({ "kind": "string" }),
            json!([{ "matching": {
                "tokenizer": { "ngram": 4 },
                "filters": ["downcase", "short_words"],
                "bloom_filter": { "k": 6, "m": 2048 },
            } }]),
        )
        .encrypt("Ada Ng", &keyset)
        .typed()
        .await
        .expect("the data should seal the value");
        let typed = typed_in_rust!(
            ciphertext().of::<String>().index(
                matching()
                    .with_tokenizer(Tokenizer::Ngram { length: 4 })
                    .with_filter(downcase())
                    .with_filter(short_words())
                    .with_bloom_filter(6, 2048)
            ),
            "Ada Ng",
            &keyset
        );
        let default = typed_in_rust!(
            ciphertext().of::<String>().index(matching()),
            "Ada Ng",
            &keyset
        );

        let written = data.read(Written::without_sealed_bytes());
        assert_eq!(
            written,
            typed.read(Written::without_sealed_bytes()),
            "the terms should be cut under the options of the data"
        );
        assert_ne!(
            written,
            default.read(Written::without_sealed_bytes()),
            "the terms should not be cut under the default options"
        );
    }

    #[tokio::test]
    async fn a_null_has_an_equality_term_alone_as_in_rust() {
        let (cipher, _) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        let data: DynamicOutput = name_data(
            json!({ "kind": "string", "nullable": true }),
            json!([{ "ore": "string" }, "equality", "matching"]),
        )
        .encrypt(None::<String>, &keyset)
        .typed()
        .await
        .expect("the data should seal the null");
        let typed = typed_in_rust!(
            ciphertext()
                .of::<Option<String>>()
                .index(ore::<String>())
                .index(equality())
                .index(matching()),
            None::<String>,
            &keyset
        );

        assert_eq!(
            data.clone().read(Written::without_sealed_bytes()),
            typed.read(Written::without_sealed_bytes()),
            "one visitor should write the same null from both"
        );
        assert!(
            matches!(terms(data)[..], [DynamicTerm::Equality(_)]),
            "a null should have no order term and no match terms"
        );
    }

    #[tokio::test]
    async fn the_data_opens_its_own_output_with_its_terms_and_without_them() {
        let (cipher, _) = recording_cipher().await;
        let data = || {
            name_data(
                json!({ "kind": "string" }),
                json!(["equality", { "ore_block": "string" }]),
            )
        };
        let output: DynamicOutput = data()
            .encrypt("Ada", &cipher.default_keyset())
            .typed()
            .await
            .expect("the data should seal the value");
        let Tree::Value(value) = output.clone() else {
            panic!("the output of one value should be a `Tree::Value`");
        };
        let (sealed, path, _, labels) = value.into_parts();
        let without_terms = Tree::Value(DynamicEncrypted::from_parts(
            sealed,
            path,
            Vec::new(),
            labels,
        ));

        for stored in [output, without_terms] {
            let opened: String = data()
                .decrypt_typed(stored, &cipher)
                .await
                .expect("the data should open the value");

            assert_eq!(
                opened, "Ada",
                "a term should not change how the value opens"
            );
        }
    }

    #[tokio::test]
    async fn refuses_options_that_the_index_cannot_use_as_rust_does() {
        let (cipher, sent) = recording_cipher().await;
        let keyset = cipher.default_keyset();
        fn cause<T>(result: Result<T, Error>) -> Option<TermError> {
            match result {
                Err(Error::Input(refusal)) => match *refusal {
                    stack_encrypt::error::refusal::Error::IndexRefused { cause, .. } => Some(cause),
                    _ => None,
                },
                _ => None,
            }
        }

        let of_data = name_data(
            json!({ "kind": "string" }),
            json!([{ "matching": { "bloom_filter": { "k": 3, "m": 100 } } }]),
        )
        .encrypt("Ada", &keyset)
        .typed()
        .await;
        let of_rust = ciphertext()
            .of::<String>()
            .index(matching().with_bloom_filter(3, 100))
            .path(segment!("name"))
            .encrypt("Ada", &keyset)
            .typed()
            .await;

        let (of_data, of_rust) = (cause(of_data), cause(of_rust));
        assert!(
            matches!(of_data, Some(TermError::InvalidOptions(_)))
                && format!("{of_data:?}") == format!("{of_rust:?}"),
            "both should refuse the options, got: {of_data:?} and {of_rust:?}"
        );
        assert_eq!(key_requests(&sent), 0, "no key should be requested");
    }

    /// Each of these does not compile on a static declaration.
    #[test]
    fn refuses_what_a_static_declaration_refuses_when_the_data_is_read() {
        let refused = |plaintext: serde_json::Value, index: serde_json::Value| {
            let mut data = json!({ "path": ["age"], "index": index });
            if !plaintext.is_null() {
                data["plaintext"] = plaintext;
            }
            read(json!({ "ciphertext": data })).err()
        };
        let none = || json!(null);

        assert_eq!(
            [
                refused(none(), json!(["equality", "equality"])),
                refused(none(), json!([{ "ore": "string" }, { "ope": "string" }])),
                refused(none(), json!(["equality", { "ore": "uint32" }])),
                refused(none(), json!(["matching", { "matching": {} }])),
                refused(none(), json!([{ "ore": "bool" }])),
                refused(json!({ "kind": "string" }), json!([{ "ore": "uint32" }])),
                refused(json!({ "kind": "uint32" }), json!(["matching"])),
            ],
            [
                "the indexes `equality` and `equality` both answer the operator `eq`",
                "the indexes `ore` and `ope` both answer the operator `lt`",
                "the indexes `equality` and `ore` both answer the operator `eq`",
                "the indexes `matching` and `matching` both answer the operator `matches`",
                "an order index is not declared over `bool`",
                "the index `ore` does not take the plaintext `string`",
                "the index `matching` does not take the plaintext `uint32`",
            ]
            .map(|message| Some(message.to_owned())),
            "each should be refused when the data is read, with its reason"
        );
    }
}
