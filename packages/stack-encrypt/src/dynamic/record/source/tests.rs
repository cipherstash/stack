use super::*;
use crate::dynamic::test_frame::Tree;
use crate::ErrorPayload;
use recipher_aead::frame::{Frame, ARRAY};
use recipher_aead::plaintext::{AnySink, Int, Raw, SourceError, TakesMap, TakesSeq, Width};

fn s(value: &str) -> Tree {
    Tree::String(value.into())
}

fn obj(entries: Vec<(&str, Tree)>) -> Tree {
    Tree::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

/// The fields of a record as the bytes of their frames, in source
/// order. For a value that is not a record, the kind of that value.
fn bytes(record: &RawRecord) -> Result<Vec<(String, Vec<u8>)>, NotARecord> {
    record.as_ref().map_err(|error| *error).map(|entries| {
        entries
            .iter()
            .map(|(key, value)| (key.clone(), value.frame().as_bytes().to_vec()))
            .collect()
    })
}

fn owned(value: &Tree) -> Vec<u8> {
    OwnedFrame::of(value)
        .expect("in the model")
        .frame()
        .as_bytes()
        .to_vec()
}

#[test]
fn a_map_is_one_record_of_its_fields_frames_in_order_with_a_repeat_kept() {
    // A frame holds no repeated key, so the source is the tree itself.
    let source = obj(vec![
        ("b", Tree::UInt32(7)),
        ("a", obj(vec![("k", s("v"))])),
        ("b", Tree::Passthrough(Box::new(s("p")))),
    ]);
    let Ok(OneOrMany::One(record)) = into_raw_fields(&source) else {
        panic!("one record");
    };
    assert_eq!(
        bytes(&record),
        Ok(vec![
            ("b".to_owned(), owned(&Tree::UInt32(7))),
            ("a".to_owned(), owned(&obj(vec![("k", s("v"))]))),
            ("b".to_owned(), owned(&Tree::Passthrough(Box::new(s("p"))))),
        ]),
        "each field's frame, in source order"
    );
}

/// A value that is not a map is not a record. The split reports the
/// kind of that value, at the top of the source and as an element of a
/// batch.
#[test]
fn a_sequence_is_a_batch_and_what_is_not_a_map_is_not_a_record() {
    let ty = FixedType::new(Some(Logical::Date), Width::I32).expect("fixed");
    let source = Tree::Array(vec![
        obj(vec![("a", Tree::Int32(1))]),
        s("x"),
        Tree::Array(vec![s("y"), obj(vec![("k", Tree::Null)])]),
        Tree::Passthrough(Box::new(obj(vec![]))),
        obj(vec![]),
        Tree::Null,
        Tree::Undefined,
        Tree::UInt32(7),
    ]);
    let Ok(OneOrMany::Many(records)) = into_raw_fields(&source) else {
        panic!("a batch");
    };
    let records: Vec<_> = records.iter().map(bytes).collect();
    assert_eq!(
        records,
        [
            Ok(vec![("a".to_owned(), owned(&Tree::Int32(1)))]),
            Err(NotARecord(Found::Kind(ValueKind::String))),
            Err(NotARecord(Found::Kind(ValueKind::Array))),
            Err(NotARecord(Found::Passthrough)),
            Ok(vec![]),
            Err(NotARecord(Found::Null)),
            Err(NotARecord(Found::Undefined)),
            Err(NotARecord(Found::Kind(ValueKind::UInt32))),
        ],
        "a record per map, and the kind of every other element"
    );
    for (top, found) in [
        (s("x"), Found::Kind(ValueKind::String)),
        (Tree::Null, Found::Null),
        (Tree::Passthrough(Box::new(obj(vec![]))), Found::Passthrough),
    ] {
        assert!(
            matches!(into_raw_fields(&top), Ok(OneOrMany::One(Err(NotARecord(kind)))) if kind == found),
            "{found:?} at the top is not a record"
        );
    }

    // A typed null, at the top or as a batch element, is a null.
    let mut one = Vec::new();
    recipher_aead::leaf::write_typed_null(ty, &mut one);
    let top = Frame::parse(&one).expect("a frame");
    assert!(
        matches!(
            into_raw_fields(top),
            Ok(OneOrMany::One(Err(NotARecord(Found::Null))))
        ),
        "a typed null at the top is a null"
    );
    let mut batch = vec![ARRAY, 2, 0, 0, 0];
    batch.extend(&one);
    batch.extend(&one);
    let batch = Frame::parse(&batch).expect("a frame");
    assert!(
        matches!(
            into_raw_fields(batch),
            Ok(OneOrMany::Many(records))
                if records.len() == 2 && records.iter().all(|r| matches!(r, Err(NotARecord(Found::Null))))
        ),
        "a typed null in a batch is a null"
    );
}

/// A passthrough that stands where a record should be is not a record,
/// whatever its subtree is: a scalar, a map, a sequence or another
/// passthrough. A map inside a passthrough is not a record either.
#[test]
fn a_passthrough_where_a_record_should_be_is_not_a_record() {
    for subtree in [
        s("p"),
        Tree::Null,
        obj(vec![("a", Tree::Int32(1))]),
        Tree::Array(vec![obj(vec![("a", Tree::Int32(1))]), s("x")]),
        Tree::Passthrough(Box::new(obj(vec![("a", Tree::Int32(1))]))),
    ] {
        let top = Tree::Passthrough(Box::new(subtree.clone()));
        let Ok(OneOrMany::One(record)) = into_raw_fields(&top) else {
            panic!("one place for a record: {subtree:?}");
        };
        assert_eq!(
            bytes(&record),
            Err(NotARecord(Found::Passthrough)),
            "a passthrough of {subtree:?} at the top"
        );
    }
}

/// A passthrough in a batch is not a record. The rows before it and
/// after it are split as they are without it, each at its own position.
#[test]
fn a_passthrough_in_a_batch_is_not_a_record_and_the_rows_around_it_are_split() {
    let source = Tree::Array(vec![
        obj(vec![("a", Tree::Int32(1))]),
        Tree::Passthrough(Box::new(obj(vec![("a", Tree::Int32(2))]))),
        obj(vec![("b", s("x")), ("c", Tree::UInt32(3))]),
        Tree::Passthrough(Box::new(Tree::Array(vec![s("y"), Tree::Null]))),
        Tree::Passthrough(Box::new(s("p"))),
        obj(vec![("d", Tree::Passthrough(Box::new(s("q"))))]),
    ]);
    let Ok(OneOrMany::Many(records)) = into_raw_fields(&source) else {
        panic!("a batch");
    };
    let records: Vec<_> = records.iter().map(bytes).collect();
    assert_eq!(
        records,
        [
            Ok(vec![("a".to_owned(), owned(&Tree::Int32(1)))]),
            Err(NotARecord(Found::Passthrough)),
            Ok(vec![
                ("b".to_owned(), owned(&s("x"))),
                ("c".to_owned(), owned(&Tree::UInt32(3))),
            ]),
            Err(NotARecord(Found::Passthrough)),
            Err(NotARecord(Found::Passthrough)),
            Ok(vec![(
                "d".to_owned(),
                owned(&Tree::Passthrough(Box::new(s("q"))))
            )]),
        ],
        "a record for each map, and no record for each passthrough"
    );
}

/// The split reads the subtree of a passthrough that stands where a
/// record should be, and keeps nothing of it. So a source that returns
/// an error inside that subtree gives its own error, not "not a record".
/// The error names no field. In a batch it names the row of the
/// passthrough.
#[test]
fn the_subtree_of_a_passthrough_where_a_record_should_be_is_read_so_a_source_failure_in_it_is_returned(
) {
    /// A passthrough of a map with the field `a`. The source returns an
    /// error after it writes `a`, before the map ends.
    ///
    /// With `in_a_batch`, the passthrough is row 1 of a batch. Row 0 is a
    /// record with the field `a`.
    struct FailsInAPassthrough {
        in_a_batch: bool,
    }
    impl Encrypt for &FailsInAPassthrough {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let fail = || {
                <S::Error as recipher_aead::plaintext::Error>::source(SourceError::msg(
                    "getter threw",
                ))
            };
            let one = || Raw(None, Physical::Int(Int::I32(1)));
            if !self.in_a_batch {
                let mut subtree = sink.passthrough()?.map(Some(2))?;
                one().visit(subtree.entry("a")?)?;
                return Err(fail());
            }
            let mut seq = sink.seq(Some(3))?;
            let mut record = seq.element()?.map(Some(1))?;
            one().visit(record.entry("a")?)?;
            record.end()?;
            let mut subtree = seq.element()?.passthrough()?.map(Some(2))?;
            one().visit(subtree.entry("a")?)?;
            Err(fail())
        }
    }

    impl crate::EncryptNull for FailsInAPassthrough {}

    for (in_a_batch, row) in [(false, None), (true, Some(1))] {
        let failed = into_raw_fields(&FailsInAPassthrough { in_a_batch })
            .err()
            .expect("the error of the source");
        assert!(
            matches!(&failed.error, FrameWriteError::Source(cause) if cause.to_string() == "getter threw"),
            "in a batch: {in_a_batch}: the source's own error is kept: {:?}",
            failed.error
        );
        assert_eq!(failed.field, None, "in a batch: {in_a_batch}: no field");
        assert_eq!(failed.row, row, "in a batch: {in_a_batch}: the row");
    }
}

/// When the frame writer refuses a value, the error names the field of
/// that value. For a batch, the error also names the row.
#[test]
fn a_refusal_names_the_field_and_row_being_written() {
    let refused = |source: &Tree| into_raw_fields(source).err().expect("refused");
    let bad_date = Tree::Typed(Logical::Date, Box::new(Tree::Int64(i64::MAX)));

    let one = refused(&obj(vec![
        ("ok", Tree::Int32(1)),
        ("when", bad_date.clone()),
    ]));
    assert_eq!(one.field.as_deref(), Some("when"), "the field refused");
    assert_eq!(one.row, None, "a single record has no row");
    assert!(
        matches!(one.error, FrameWriteError::Invalid),
        "{:?}",
        one.error
    );

    let batch = refused(&Tree::Array(vec![
        obj(vec![("when", Tree::Int32(1))]),
        obj(vec![("at", Tree::Array(vec![bad_date.clone()]))]),
    ]));
    assert_eq!(batch.field.as_deref(), Some("at"), "the field refused");
    assert_eq!(batch.row, Some(1), "the second row");

    let repeated = refused(&obj(vec![(
        "doc",
        obj(vec![("k", Tree::Null), ("k", Tree::Null)]),
    )]));
    assert_eq!(repeated.field.as_deref(), Some("doc"), "the field refused");
    assert!(
        matches!(repeated.error, FrameWriteError::DuplicateKey),
        "{:?}",
        repeated.error
    );

    // A batch element that is not a record is read past, not written:
    // a value inside it that no frame could hold is not refused here.
    // The caller refuses the element itself, as not a record.
    let Ok(OneOrMany::Many(records)) = into_raw_fields(Tree::Array(vec![
        obj(vec![("a", Tree::Int32(1))]),
        Tree::Array(vec![bad_date]),
    ])) else {
        panic!("a batch");
    };
    assert!(
        matches!(
            records.as_slice(),
            [Ok(_), Err(NotARecord(Found::Kind(ValueKind::Array)))]
        ),
        "the second element is an array"
    );
}

/// When a source returns an error of its own, the split keeps that
/// error. The split also names the field and the row that it was
/// reading. An error after the fields of a record are written names no
/// field.
#[test]
fn a_source_failure_names_the_field_and_row_it_was_reading() {
    /// A batch of `rows` records, each with one field `a`. The source
    /// returns an error in the last record: inside the value of `a`, or
    /// after the record ends.
    struct Fails {
        rows: usize,
        after_the_record: bool,
    }
    impl Encrypt for &Fails {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let fail = || {
                <S::Error as recipher_aead::plaintext::Error>::source(SourceError::msg(
                    "getter threw",
                ))
            };
            let mut seq = sink.seq(Some(self.rows))?;
            for row in 0..self.rows {
                let mut map = seq.element()?.map(Some(1))?;
                let entry = map.entry("a")?;
                if row + 1 < self.rows || self.after_the_record {
                    Raw(None, Physical::Int(Int::I32(1))).visit(entry)?;
                    map.end()?;
                } else {
                    return Err(fail());
                }
            }
            Err(fail())
        }
    }

    impl crate::EncryptNull for Fails {}

    let failed = into_raw_fields(&Fails {
        rows: 3,
        after_the_record: false,
    })
    .err()
    .expect("refused");
    assert!(
        matches!(&failed.error, FrameWriteError::Source(cause) if cause.to_string() == "getter threw"),
        "the source's own error is kept: {:?}",
        failed.error
    );
    assert_eq!(failed.field.as_deref(), Some("a"), "the field being read");
    assert_eq!(failed.row, Some(2), "the row being read");

    let after = into_raw_fields(&Fails {
        rows: 2,
        after_the_record: true,
    })
    .err()
    .expect("refused");
    assert!(
        matches!(after.error, FrameWriteError::Source(_)),
        "{:?}",
        after.error
    );
    assert_eq!(after.field, None, "no field is being read");
    assert_eq!(after.row, None, "every row begun is finished");
}

/// The place where a source returns an error decides what the error
/// names. The error names a field only while the split is writing the
/// value of that field. The error names a row only while the split is
/// reading that row. An error names no field when it happens between
/// two fields, or after the list or map of a field ends. An error
/// between two rows names no field and no row.
#[test]
fn a_source_failure_names_only_the_field_and_row_still_open() {
    /// The place in a batch of records where the source returns an
    /// error.
    #[derive(Clone, Copy, Debug)]
    enum At {
        /// The error happens in row 0, after `age` is written and before
        /// `email` starts.
        BetweenFields,
        /// The error happens in row 0, inside the list `tags`, after its
        /// first element.
        InsideAList,
        /// The error happens in row 0, after the map `tags` has ended.
        AfterAMap,
        /// The error happens after row 0 is finished, before row 1
        /// starts.
        BetweenRows,
    }
    impl Encrypt for &At {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let fail = || {
                <S::Error as recipher_aead::plaintext::Error>::source(SourceError::msg(
                    "getter threw",
                ))
            };
            let one = || Raw(None, Physical::Int(Int::I32(1)));
            let mut seq = sink.seq(Some(2))?;
            let mut map = seq.element()?.map(Some(2))?;
            one().visit(map.entry("age")?)?;
            match self {
                At::BetweenFields => Err(fail()),
                At::InsideAList => {
                    let mut list = map.entry("tags")?.seq(Some(2))?;
                    one().visit(list.element()?)?;
                    Err(fail())
                }
                At::AfterAMap => {
                    let mut inner = map.entry("tags")?.map(Some(1))?;
                    one().visit(inner.entry("k")?)?;
                    inner.end()?;
                    Err(fail())
                }
                At::BetweenRows => {
                    one().visit(map.entry("email")?)?;
                    map.end()?;
                    Err(fail())
                }
            }
        }
    }

    impl crate::EncryptNull for At {}
    for (at, field, row) in [
        (At::BetweenFields, None, Some(0)),
        (At::InsideAList, Some("tags"), Some(0)),
        (At::AfterAMap, None, Some(0)),
        (At::BetweenRows, None, None),
    ] {
        let failed = into_raw_fields(&at).err().expect("refused");
        assert!(
            matches!(failed.error, FrameWriteError::Source(_)),
            "{at:?}: {:?}",
            failed.error
        );
        assert_eq!(failed.field.as_deref(), field, "{at:?}: the field");
        assert_eq!(failed.row, row, "{at:?}: the row");
    }
}

/// A source can start a batch element and drop its sink without
/// writing a value. That element leaves no record. The split returns an
/// error that names the row, when the next element starts or when the
/// batch ends. The split does not move the later rows up one position.
#[test]
fn a_batch_element_left_unwritten_is_refused_naming_its_row() {
    /// A batch of two rows. The source starts row `dropped` and drops
    /// its sink without writing a value.
    struct DropsARow {
        dropped: usize,
    }
    impl Encrypt for &DropsARow {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(2))?;
            for row in 0..2 {
                let element = seq.element()?;
                if row != self.dropped {
                    let mut map = element.map(Some(1))?;
                    Raw(None, Physical::Int(Int::I32(1))).visit(map.entry("a")?)?;
                    map.end()?;
                }
            }
            seq.end()
        }
    }

    impl crate::EncryptNull for DropsARow {}
    for dropped in [0, 1] {
        let refused = into_raw_fields(&DropsARow { dropped })
            .err()
            .expect("refused");
        assert!(
            matches!(refused.error, FrameWriteError::Unwritten),
            "row {dropped}: {:?}",
            refused.error
        );
        assert_eq!(refused.row, Some(dropped), "the row left unwritten");
        assert_eq!(refused.field, None, "no field is being written");
    }
}

/// An entry whose sink the source dropped unwritten has no frame: the
/// record is refused, naming it.
#[test]
fn an_unwritten_entry_is_refused_naming_it() {
    struct DropsAnEntry;
    impl Encrypt for &DropsAnEntry {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut map = sink.map(None)?;
            let _ = map.entry("dropped")?;
            Raw(None, Physical::Int(Int::I32(1))).visit(map.entry("kept")?)?;
            map.end()
        }
    }

    impl crate::EncryptNull for DropsAnEntry {}
    let refused = into_raw_fields(&DropsAnEntry).err().expect("refused");
    assert_eq!(
        refused.field.as_deref(),
        Some("dropped"),
        "the dropped entry"
    );
    assert!(
        matches!(refused.error, FrameWriteError::Unwritten),
        "{:?}",
        refused.error
    );
}

/// A known logical type over a null is a null (see `Found::scalar`),
/// through a record source too. A row of a batch has
/// the logical type date and a null value. `into_raw_fields` reports the
/// row as a null, and not as `Unknown`.
#[test]
fn a_row_that_is_a_known_logical_over_a_null_is_a_null() {
    struct Rows;
    impl recipher_aead::plaintext::Encrypt for &Rows {
        fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
            let mut seq = sink.seq(Some(1))?;
            Raw(Some(Logical::Date), Physical::Null).visit(seq.element()?)?;
            seq.end()
        }
    }

    impl crate::EncryptNull for Rows {}
    let Ok(OneOrMany::Many(rows)) = into_raw_fields(&Rows) else {
        panic!("a batch");
    };
    assert!(
        matches!(rows.as_slice(), [Err(NotARecord(Found::Null))]),
        "the row is a null"
    );
}

/// The field and the reason a [`Error::Source`] must report, in its
/// accessors, its payload and its message.
fn expect_source(error: &Error, field: Option<&str>, reason: Reason) {
    assert!(
        matches!(error, Error::Source { .. }),
        "expected a Source error, got {error:?}"
    );
    assert_eq!(error.field(), field, "{error}");
    assert_eq!(error.reason(), Some(reason), "{error}");
    let payload = error.payload();
    assert_eq!(payload["reason"], reason.as_str(), "{error}");
    assert_eq!(
        payload.get("field").and_then(|f| f.as_str()),
        field,
        "{error}"
    );
    if let Some(field) = field {
        assert!(error.to_string().contains(field), "{error}");
    }
}

/// An error from the split that names a field gets its reason from
/// its cause. An error that names no field is also an error in the
/// caller's input, with the reason `unframeable` and the row. There
/// are two causes. The source left a row unwritten. Or the source
/// kept an error from the frame writer and returned it after the
/// field ended.
#[test]
fn a_source_record_error_names_its_field_and_cause() {
    let refusal = |field: Option<&str>, error| {
        Error::from(SourceRecordError {
            row: None,
            field: field.map(str::to_owned),
            error,
        })
    };
    let in_row = |row, error| {
        Error::from(SourceRecordError {
            row: Some(row),
            field: Some("age".to_owned()),
            error,
        })
    };
    let fault = |error| refusal(Some("age"), error);
    expect_source(
        &fault(FrameWriteError::DuplicateKey),
        Some("age"),
        Reason::RepeatedKey,
    );
    expect_source(
        &fault(FrameWriteError::Invalid),
        Some("age"),
        Reason::FieldType,
    );
    for error in [FrameWriteError::TooDeep, FrameWriteError::Unwritten] {
        expect_source(&fault(error), Some("age"), Reason::Unframeable);
    }
    // An error in a row of a batch names the row, in the payload
    // and in the message.
    let error = in_row(3, FrameWriteError::DuplicateKey);
    expect_source(&error, Some("age"), Reason::RepeatedKey);
    assert_eq!(error.row(), Some(3), "the row: {error}");
    assert_eq!(error.payload()["row"], 3, "the payload's row: {error}");
    assert!(
        error.to_string().ends_with(r#" (row 3, field "age")"#),
        "the message names the row: {error}"
    );
    // An error for a row that the source left unwritten names no
    // field. The error is still about the caller's input. The error
    // is not a bug in this module.
    let unwritten = Error::from(SourceRecordError {
        row: Some(1),
        field: None,
        error: FrameWriteError::Unwritten,
    });
    expect_source(&unwritten, None, Reason::Unframeable);
    assert_eq!(unwritten.row(), Some(1), "the row left unwritten");
    assert!(
        matches!(crate::Error::from(unwritten), crate::Error::Input(_)),
        "an input refusal"
    );
    for error in [
        FrameWriteError::Invalid,
        FrameWriteError::DuplicateKey,
        FrameWriteError::TooDeep,
    ] {
        expect_source(&refusal(None, error), None, Reason::Unframeable);
    }
}

/// The messages of the split's two errors are fixed text. A message
/// names the kind of a value that is not a record, and never a value,
/// a field or a row.
#[test]
fn the_errors_of_the_split_have_fixed_messages() {
    assert_eq!(
        NotARecord(Found::Null).to_string(),
        "expected a record, found null",
        "a null in the place of a record"
    );
    assert_eq!(
        NotARecord(Found::Passthrough).to_string(),
        "expected a record, found a passthrough value",
        "a passthrough value in the place of a record"
    );
    let error = SourceRecordError {
        row: Some(2),
        field: Some("age".to_owned()),
        error: FrameWriteError::DuplicateKey,
    };
    assert_eq!(
        error.to_string(),
        "the source could not be read into records",
        "the message leaves out the row, the field and the cause"
    );
}
