//! The language-neutral record-scalars-v1 profile. See conformance/stack-encrypt.
#![cfg(feature = "dynamic")]

mod common;

use stack_encrypt::AsProtectedRef as _;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use common::conformance::{refusal, stored_outputs, value, Input};
use common::frames::{frame, object};
use common::{hex, try_unhex, unhex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use stack_encrypt::dynamic::{self, frame::OwnedFrame, record, Fidelity, NoTargets, Op, Operand};
use stack_encrypt::target::IndexSpec;
#[cfg(feature = "uuid")]
use stack_encrypt::value::Uuid;
use stack_encrypt::{
    CipherText, Ciphertext, Error, KeysetCipher, Label, SealedValue, StackCipherText,
};

const PROFILE: &str = "record-scalars-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    version: u32,
    profile: String,
    seed: String,
    context: Vec<String>,
    field: String,
    required_capabilities: Vec<String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    kind: String,
    input: Input,
    /// Other spellings of a UUID input's text, in another letter case,
    /// that a host's UUID parser must read as the same UUID.
    #[serde(default)]
    spellings: Vec<String>,
    expected_error: Option<ExpectedError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedError {
    code: String,
    reason: String,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Artifacts {
    version: u32,
    profile: String,
    producer: String,
    cases: BTreeMap<String, Artifact>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Artifact {
    frame: String,
    ciphertext: String,
    equality: String,
}

/// How `STACK_CONFORMANCE_UPDATE` asks to rewrite the expected file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Update {
    /// Unset: compare with the expected file and write nothing.
    No,
    /// `1`: write the file, keeping each frozen ciphertext that still opens
    /// for a case whose frame and equality term have not changed.
    KeepUnchanged,
    /// `all`: write every artifact fresh.
    All,
}

impl Update {
    fn from_env() -> Self {
        match std::env::var("STACK_CONFORMANCE_UPDATE").as_deref() {
            Err(_) => Self::No,
            Ok("1") => Self::KeepUnchanged,
            Ok("all") => Self::All,
            Ok(other) => panic!("STACK_CONFORMANCE_UPDATE={other}: use 1 or all"),
        }
    }
}

/// The UUID in a text the `uuid` crate reads, in any letter case: a case's
/// input text, which `value` has already held to the canonical spelling, or
/// one of its `spellings`, which differ from it only in letter case.
#[cfg(feature = "uuid")]
fn read_uuid_text(text: &str) -> uuid::Uuid {
    uuid::Uuid::try_parse(text).expect("a UUID")
}

/// Whether this build has the typed Rust value of a case's input. A UUID
/// needs the `uuid` feature; the record path takes one without it.
fn typed(input: &Input) -> bool {
    cfg!(feature = "uuid") || input.kind != "uuid"
}

/// The bytes of the ciphertext leaf `c` of a sealed one-field record.
fn record_leaf(tree: &StackCipherText, field: &str) -> Vec<u8> {
    let CipherText::Map(fields) = tree else {
        panic!("expected record")
    };
    let (_, CipherText::Map(outputs)) = fields.iter().find(|(name, _)| name == field).unwrap()
    else {
        panic!("expected outputs")
    };
    let (_, CipherText::Single(leaf)) = outputs.iter().find(|(name, _)| name == "c").unwrap()
    else {
        panic!("expected ciphertext")
    };
    leaf.to_bytes().to_vec()
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/stack-encrypt/v1")
}

fn plan(corpus: &Corpus, case: &Case) -> record::Plan {
    let mut context = corpus.context.clone();
    context.push(corpus.field.clone());
    let declaration = json!({corpus.field.clone(): {
        "context": context, "outputs": ["c", "eq"], "type": case.kind,
    }});
    record::plan(
        recipher_frame::serde::to_vec(&declaration)
            .unwrap()
            .as_protected_ref(),
    )
    .unwrap()
}

fn try_stored(field: &str, artifact: &Artifact) -> Result<StackCipherText, String> {
    let leaf =
        SealedValue::from_bytes(&try_unhex(&artifact.ciphertext)?).map_err(|e| format!("{e:?}"))?;
    Ok(CipherText::Map(vec![(
        field.into(),
        CipherText::Map(vec![
            ("c".into(), CipherText::Single(leaf)),
            (
                "eq".into(),
                CipherText::Passthrough(common::passthrough(try_unhex(&artifact.equality)?)),
            ),
        ]),
    )]))
}

fn stored(field: &str, artifact: &Artifact) -> StackCipherText {
    try_stored(field, artifact).unwrap()
}

// Exercise the owned scalar API independently of dynamic record lowering.
async fn scalar(
    keyset: &KeysetCipher<'_, common::DeterministicSource>,
    input: &Input,
    context: &Label,
) -> Ciphertext {
    macro_rules! seal {
        ($value:expr) => {
            keyset
                .encrypt_with_context($value, context.clone())
                .await
                .unwrap()
        };
    }
    match input.kind.as_str() {
        "int32" => seal!(input.text.parse::<i32>().unwrap()),
        "int64" => seal!(input.text.parse::<i64>().unwrap()),
        "uint64" => seal!(input.text.parse::<u64>().unwrap()),
        "bool" => seal!(input.text.parse::<bool>().unwrap()),
        "string" => seal!(input.text.clone()),
        #[cfg(feature = "uuid")]
        "uuid" => seal!(Uuid::new(read_uuid_text(&input.text))),
        other => panic!("unsupported scalar {other}"),
    }
}

async fn try_open_scalar(
    keyset: &KeysetCipher<'_, common::DeterministicSource>,
    bytes: &[u8],
    kind: &str,
    context: &Label,
) -> Result<OwnedFrame, String> {
    let ct = Ciphertext::from_bytes(bytes).map_err(|e| format!("{e:?}"))?;
    macro_rules! open {
        ($ty:ty) => {
            frame(
                keyset
                    .decrypt_with_context::<$ty>(ct, context.clone())
                    .await
                    .map_err(|e| format!("{e:?}"))?,
            )
        };
    }
    Ok(match kind {
        "int32" => open!(i32),
        "int64" => open!(i64),
        "uint64" => open!(u64),
        "bool" => open!(bool),
        "string" => open!(String),
        #[cfg(feature = "uuid")]
        "uuid" => open!(Uuid),
        other => panic!("unsupported scalar {other}"),
    })
}

async fn open_scalar(
    keyset: &KeysetCipher<'_, common::DeterministicSource>,
    bytes: &[u8],
    kind: &str,
    context: &Label,
) -> OwnedFrame {
    try_open_scalar(keyset, bytes, kind, context)
        .await
        .unwrap_or_else(|e| panic!("the scalar opens: {e}"))
}

/// What one accepted case's ciphertext must open to, and where.
struct Opening<'a> {
    keyset: &'a KeysetCipher<'a, common::DeterministicSource>,
    plan: &'a record::Plan,
    context: &'a Label,
    field: &'a str,
    kind: &'a str,
    /// Whether to open through the owned scalar API too (see [`typed`]).
    typed: bool,
    /// The input's frame, which the scalar opens to.
    input: &'a OwnedFrame,
    /// The one-field record of the input, which the record opens to.
    row: &'a OwnedFrame,
}

impl Opening<'_> {
    /// Whether `candidate`'s ciphertext opens to the input, through the
    /// owned scalar API and through the record path. An update asks this of
    /// a frozen ciphertext before keeping it.
    async fn check(&self, candidate: &Artifact) -> Result<(), String> {
        if self.typed {
            let bytes = try_unhex(&candidate.ciphertext)?;
            let opened = try_open_scalar(self.keyset, &bytes, self.kind, self.context).await?;
            if opened.frame().as_bytes() != self.input.frame().as_bytes() {
                return Err("the scalar opens to another value".into());
            }
        }
        let stored = try_stored(self.field, candidate)?;
        let opened = record::decrypt(self.keyset.clone(), stored, self.plan, None)
            .map_err(|e| format!("{e:?}"))?
            .await
            .map_err(|e| format!("{e:?}"))?;
        if opened.frame().as_bytes() != self.row.frame().as_bytes() {
            return Err("the record opens to another value".into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn shared_record_scalar_profile() {
    let corpus: Corpus = serde_json::from_slice(
        &std::fs::read(root().join("record-scalars-v1.cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(corpus.version, 1);
    assert_eq!(corpus.profile, PROFILE);
    assert_eq!(
        corpus.required_capabilities,
        ["records", "equality", "context-binding", "query-errors"]
    );
    assert!(!corpus.cases.is_empty());
    let ids: BTreeSet<_> = corpus.cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), corpus.cases.len(), "duplicate case IDs");
    assert!(!ids.contains(""));
    let positive_ids: BTreeSet<_> = corpus
        .cases
        .iter()
        .filter(|c| c.expected_error.is_none())
        .map(|c| c.id.as_str())
        .collect();
    assert!(!positive_ids.is_empty());

    for case in &corpus.cases {
        assert!(
            case.spellings.is_empty()
                || (case.input.kind == "uuid" && case.expected_error.is_none()),
            "{}: only an accepted case with a UUID input has other spellings",
            case.id
        );
        for spelling in &case.spellings {
            assert!(
                spelling != &case.input.text && spelling.eq_ignore_ascii_case(&case.input.text),
                "{}: {spelling} is not the input's text in another letter case",
                case.id
            );
        }
    }

    let mode = Update::from_env();
    let update = mode != Update::No;
    let imported = std::env::var_os("STACK_CONFORMANCE_INPUT");
    assert!(
        !(update && imported.is_some()),
        "cannot update from external artifacts"
    );
    // Without the `uuid` feature there is no typed UUID. A UUID case's fresh
    // ciphertext then comes from the record path, not from the owned scalar
    // API that made the expected file's ciphertexts.
    assert!(
        !update || cfg!(feature = "uuid"),
        "an update needs the uuid feature"
    );
    let baseline: Option<Artifacts> = if update {
        None
    } else {
        let file = imported
            .map(PathBuf::from)
            .unwrap_or_else(|| root().join("record-scalars-v1.expected.rust-native.json"));
        let artifacts: Artifacts = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(artifacts.version, 1);
        assert_eq!(artifacts.profile, PROFILE);
        assert!(!artifacts.producer.is_empty());
        assert_eq!(
            artifacts
                .cases
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            positive_ids
        );
        Some(artifacts)
    };
    // `STACK_CONFORMANCE_UPDATE=1` keeps the frozen ciphertext of a case
    // whose frame and equality term have not changed, if it still opens, so
    // the diff shows only the cases that changed. A previous file that is
    // missing or no longer parses keeps nothing.
    let previous: Option<Artifacts> = (mode == Update::KeepUnchanged)
        .then(|| std::fs::read(root().join("record-scalars-v1.expected.rust-native.json")).ok())
        .flatten()
        .and_then(|bytes| match serde_json::from_slice(&bytes) {
            Ok(artifacts) => Some(artifacts),
            Err(error) => {
                eprintln!("conformance: the previous expected file does not parse ({error}); writing every artifact fresh");
                None
            }
        });

    let cipher =
        common::deterministic_cipher(unhex(&corpus.seed).try_into().expect("32-byte seed")).await;
    let keyset = cipher.default_keyset();
    let context = Label::new(corpus.context.iter().chain(std::iter::once(&corpus.field))).unwrap();
    let (counting, generates, retrieves) = common::counting_cipher().await;
    // `output` holds the artifacts this run made, for
    // `STACK_CONFORMANCE_OUTPUT`; `written` holds what an update writes to
    // the expected file, kept ciphertexts included.
    let mut output = Artifacts {
        version: 1,
        profile: PROFILE.into(),
        producer: format!("rust-native/stack-encrypt-{}", env!("CARGO_PKG_VERSION")),
        cases: BTreeMap::new(),
    };
    let mut written = BTreeMap::new();

    for case in &corpus.cases {
        eprintln!("conformance: {}", case.id);
        let plan = plan(&corpus, case);
        if let Some(expected) = &case.expected_error {
            let scope = counting.default_keyset();
            let error = match dynamic::query_term(
                &scope,
                &plan,
                &corpus.field,
                Op::Eq,
                value(&case.input),
                &NoTargets,
            ) {
                Err(error) => error,
                Ok(_) => panic!("{}: expected preflight rejection", case.id),
            };
            refusal(&error, &expected.code, &expected.reason, &corpus.field);
            assert_eq!(generates.load(Ordering::SeqCst), 0);
            assert_eq!(retrieves.load(Ordering::SeqCst), 0);
            continue;
        }
        assert_eq!(case.kind, case.input.kind);
        let typed = typed(&case.input);
        let input = value(&case.input);
        let expected_row = object(vec![(corpus.field.clone(), value(&case.input))]);
        let fresh = record::encrypt(&keyset, &expected_row, &plan)
            .unwrap()
            .await
            .unwrap();
        let stored_term = stored_outputs(&fresh, &corpus.field).unwrap().0;
        let record_ciphertext = record_leaf(&fresh, &corpus.field);
        let opened = record::decrypt(keyset.clone(), fresh, &plan, None)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            opened.frame().as_bytes(),
            expected_row.frame().as_bytes(),
            "{}: record roundtrip",
            case.id
        );

        let term = dynamic::query_term(
            &keyset,
            &plan,
            &corpus.field,
            Op::Eq,
            value(&case.input),
            &NoTargets,
        )
        .unwrap()
        .await
        .unwrap();
        assert_eq!(term.operator(), Op::Eq);
        assert_eq!(term.index(), &IndexSpec::Equality);
        assert_eq!(term.fidelity(), Fidelity::Exact);
        assert_eq!(term.encoding(), "bytes");
        assert_eq!(term.domain(), None);
        let Operand::One(term) = term.operand() else {
            panic!("expected one equality term")
        };
        assert_eq!(&stored_term, term, "{}: stored equality", case.id);
        // A build without the typed value checks the record path only, and
        // its fresh ciphertext is the record's own leaf.
        let ciphertext = if typed {
            scalar(&keyset, &case.input, &context).await.to_bytes()
        } else {
            eprintln!(
                "conformance: {}: no owned scalar API without the uuid feature; checking the record path",
                case.id
            );
            record_ciphertext
        };
        let artifact = Artifact {
            frame: hex(input.frame().as_bytes()),
            ciphertext: hex(&ciphertext),
            equality: hex(term),
        };
        #[cfg(feature = "uuid")]
        for spelling in &case.spellings {
            let spelt = frame(Uuid::new(read_uuid_text(spelling)));
            assert_eq!(
                hex(spelt.frame().as_bytes()),
                artifact.frame,
                "{}: the spelling {spelling}",
                case.id
            );
        }
        let opening = Opening {
            keyset: &keyset,
            plan: &plan,
            context: &context,
            field: &corpus.field,
            kind: &case.kind,
            typed,
            input: &input,
            row: &expected_row,
        };
        // The previous artifact of this case, if its frame and equality term
        // are the ones this run derived.
        let previous_match = previous
            .as_ref()
            .and_then(|p| p.cases.get(&case.id))
            .filter(|old| old.frame == artifact.frame && old.equality == artifact.equality);
        let mut kept = None;
        if let Some(old) = previous_match {
            match opening.check(old).await {
                Ok(()) => kept = Some(old),
                Err(error) => eprintln!(
                    "conformance: {}: the frozen ciphertext no longer opens ({error}); writing a fresh one",
                    case.id
                ),
            }
        }
        let reference = baseline
            .as_ref()
            .map(|a| &a.cases[&case.id])
            .or(kept)
            .unwrap_or(&artifact);
        assert_eq!(artifact.frame, reference.frame, "{}: typed frame", case.id);
        assert_eq!(
            artifact.equality, reference.equality,
            "{}: equality bytes",
            case.id
        );
        for (origin, candidate) in [("fresh", &artifact), ("reference", reference)] {
            if typed {
                let opened =
                    open_scalar(&keyset, &unhex(&candidate.ciphertext), &case.kind, &context).await;
                assert_eq!(
                    opened.frame().as_bytes(),
                    input.frame().as_bytes(),
                    "{}: {origin} scalar cross-open",
                    case.id
                );
            }
            let opened = record::decrypt(
                keyset.clone(),
                stored(&corpus.field, candidate),
                &plan,
                None,
            )
            .unwrap()
            .await
            .unwrap();
            assert_eq!(
                opened.frame().as_bytes(),
                expected_row.frame().as_bytes(),
                "{}: {origin} record cross-open",
                case.id
            );
        }

        let mut wrong = corpus.context.clone();
        wrong.push("wrong".into());
        wrong.push(corpus.field.clone());
        let wrong = Label::new(wrong).unwrap();
        let result = keyset
            .decrypt_tree::<OwnedFrame, _>(
                CipherText::Single(SealedValue::from_bytes(&unhex(&reference.ciphertext)).unwrap()),
                wrong,
            )
            .await;
        assert!(
            matches!(result, Err(Error::Kms(stack_kms::Error::RetrieveKey(
            stack_kms::RetrieveKeyError::RequestFailed(ref error)
        ))) if matches!(error.kind, zerokms_protocol::ViturRequestErrorKind::Forbidden)),
            "{}: wrong context: {result:?}",
            case.id
        );
        written.insert(case.id.clone(), reference.clone());
        output.cases.insert(case.id.clone(), artifact);
    }
    if update {
        let expected = Artifacts {
            cases: written,
            ..output.clone()
        };
        std::fs::write(
            root().join("record-scalars-v1.expected.rust-native.json"),
            serde_json::to_string_pretty(&expected).unwrap() + "\n",
        )
        .unwrap();
    }
    if let Some(path) = std::env::var_os("STACK_CONFORMANCE_OUTPUT") {
        std::fs::write(path, serde_json::to_string_pretty(&output).unwrap() + "\n").unwrap();
    }
}
