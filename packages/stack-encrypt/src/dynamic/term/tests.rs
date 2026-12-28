use super::*;
use crate::dynamic::test_frame::Tree;
use crate::dynamic::{context, Output};
use crate::index::{EqualityTerm, MatchTerms, OpeTerm, OreTerm, TermError};
use crate::{nonempty, EncryptInto, StackCipher};
use recipher_aead::plaintext::Raw;
use stack_kms::FakeDataKeySource;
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
                Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(&kind),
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
                Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(&kind),
                vf(s("a\u{0378}bc")),
                CallerContext::from(nonempty!("users/bio")),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(crate::Error::Term(crate::index::TermError::Normalize(_)))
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

/// The `Debug` of a `TermBytes` shows its length, and none of its bytes:
/// a log of terms would show which values are equal.
#[tokio::test]
async fn term_bytes_debug_shows_the_length_only() {
    let cipher = cipher().await;
    let keyset = cipher.default_keyset();
    let term: TermBytes = keyset
        .run(
            Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(
                &IndexSpec::Equality,
            ),
            vf(Tree::UInt32(34)),
            CallerContext::from(nonempty!("users/age")),
        )
        .await
        .expect("the dynamic index should derive");

    let shown = format!("{term:?}");

    assert_eq!(
        shown, "TermBytes { len: 32 }",
        "Debug should show the type and the length"
    );
    let hex: String = term
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(
        !shown.contains(&hex),
        "Debug should not show the bytes in hex: {shown}"
    );
    assert!(
        !shown.contains(&format!("{:?}", term.as_bytes())),
        "Debug should not show the bytes as a list: {shown}"
    );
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
        Logical::Timestamp(recipher_aead::plaintext::TimeUnit::Nanos),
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
                Logical::Timestamp(recipher_aead::plaintext::TimeUnit::Nanos),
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
                let frame = recipher_aead::Frame::parse(&frame).expect("a frame");
                term(keyset, frame, &kind, ctx).await.expect("derives")
            }
        };
        macro_rules! typed {
            ($value:expr, $label:literal) => {
                let frame = recipher_aead::to_frame($value)
                    .expect("frames")
                    .risky_ref()
                    .to_vec();
                assert_eq!(
                    derive(frame.clone(), IndexSpec::Equality).await,
                    $value
                        .encrypt_into_with_context::<EqualityTerm, _>(&keyset, nonempty!("users/x"))
                        .await
                        .expect("typed")
                        .into_bytes()
                        .to_vec(),
                    concat!($label, " eq")
                );
                assert_eq!(
                    derive(frame.clone(), IndexSpec::Ore).await,
                    $value
                        .encrypt_into_with_context::<OreTerm<_>, _>(&keyset, nonempty!("users/x"))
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
                        .encrypt_into_with_context::<OpeTerm<_>, _>(&keyset, nonempty!("users/x"))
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
        let frame = vec![recipher_aead::tags::UINT8, 200];
        assert_eq!(
            derive(frame, IndexSpec::Equality).await,
            derive(
                recipher_aead::to_frame(200u64)
                    .expect("frames")
                    .risky_ref()
                    .to_vec(),
                IndexSpec::Equality
            )
            .await,
            "one equality term per number, whatever its width"
        );
        for (label, frame) in [
            ("u8", vec![recipher_aead::tags::UINT8, 200]),
            ("i8", vec![recipher_aead::tags::INT8, 0xf8]),
        ] {
            for kind in [IndexSpec::Ore, IndexSpec::Ope] {
                let frame = recipher_aead::Frame::parse(&frame).expect("a frame");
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

    /// recipher-normalize's baseline: a decimal's scale is normalised,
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
            let wide = not_bool && !matches!(leaf, Tree::Int8(_) | Tree::UInt8(_) | Tree::Bytes(_));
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
            tokenizer: crate::index::Tokenizer::Standard,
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
            assert_eq!(spec.output_key(), key, "{spec:?} rides under {key}");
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
                matches!(&wire, Tree::String(k) if k == spec.output_key()),
                "{spec} writes as its bare key"
            );
            assert_eq!(
                index_of(&wire).expect("reads back"),
                spec,
                "{spec} reads back from its key"
            );
            assert_eq!(IndexSpec::parse(spec.output_key()), Some(spec.clone()));
            assert_eq!(
                Output::parse(spec.output_key()),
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
                tokenizer: crate::index::Tokenizer::Ngram { length: 4 },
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
                tokenizer: crate::index::Tokenizer::Ngram { length: 4 },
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
                tokenizer: crate::index::Tokenizer::Ngram { length: 4 },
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
                tokenizer: crate::index::Tokenizer::Standard,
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
        impl crate::index::MatchConfig for Wide {
            fn options() -> MatchOptions {
                MatchOptions {
                    tokenizer: crate::index::Tokenizer::Standard,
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
        impl crate::index::MatchConfig for ShortWords {
            fn options() -> MatchOptions {
                MatchOptions {
                    short_words: true,
                    ..MatchOptions::default()
                }
            }
        }
        let options = <ShortWords as crate::index::MatchConfig>::options();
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
                Index::<OwnedFrame>::operation::<FakeDataKeySource, crate::target::Owned>(&index)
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
