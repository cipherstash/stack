//! Reads the value a caller asks to encrypt into records that fit the plan.
//!
//! A language SDK hands the engine a record as one value: a map from field
//! names to values, such as `{"email": "a@example.com", "age": 34}`. The
//! SDK can also hand over a batch: a sequence of such maps. The engine
//! encrypts each field on its own, with that field's settings from the
//! plan, so the engine first needs each field's value separately.
//!
//! The module works in two steps. The first step, `into_raw_fields`, is
//! called the split below. It reads the value once, from start to end. As
//! the split reaches each field, it writes that field's value into an
//! [`OwnedFrame`] of its own. The split copies nothing else.
//!
//! The result has one entry for each record:
//!
//! * A map is one record. The record keeps its fields in the order the
//!   value lists them. A field name that appears twice is kept twice.
//! * A sequence is a batch. Each element of the sequence is one record.
//! * Anything else is not a record: a single value, a null, a passthrough
//!   value, or a sequence inside a batch. The entry for that value is a
//!   `NotARecord` error with the kind of the value, as a [`Found`].
//!   Nothing inside the value is copied or checked.
//!
//! The first step does not compare the fields with the plan. The second
//! step does: [`into_source_records`] refuses a value that is not a
//! record, a missing field, an extra field, and a value of the wrong type.
//! What it returns for each record is a [`SourceRecord`].
//!
//! `into_raw_fields` returns an error in two cases:
//!
//! * The split cannot write a field's value into a frame. Examples are a
//!   date out of range, and a map that repeats a key.
//! * The value returns an error of its own while the split reads it. An
//!   example is a property getter in the caller's language that throws.
//!
//! The error names the row of a batch and the field whose value the split
//! was writing. So the caller can report where the error happened. An
//! error that happens outside the value of any field names no field.

use std::cell::{Cell, RefCell};

use recipher_aead::frame::{FrameMap, FrameSeq, FrameWriteError, FrameWriter, OwnedFrame};
use recipher_aead::plaintext::{
    Discard, Encrypt, FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull,
    TakesPassthrough, TakesScalar, TakesSeq, ValueKind,
};
use vitaminc_protected::Buffer;

use super::values::FieldValues;
use super::{absence, take, Absent, FieldPlan, NullMode, Output, Plan};
use crate::dynamic::kind::convert;
use crate::dynamic::one_or_many::OneOrMany;
use crate::dynamic::{Error, Reason, TargetError};
use crate::error::refusal::Found;
use recipher_aead::plaintext::SealedNull;

// =============================================================================
// The source as records that fit the plan
// =============================================================================

/// One record of a source, after it is compared with the plan.
///
/// - `values` holds the value of each field that the lowered plan runs.
/// - `targets` holds the value of each target field, in plan order, for
///   the resolver.
/// - `absent` names the fields that the record leaves out.
pub(super) struct SourceRecord {
    pub(super) values: FieldValues,
    pub(super) targets: Vec<OwnedFrame>,
    pub(super) absent: Absent,
}

/// The rows of a record source, each as the [`FieldValues`] the lowered
/// plan runs over, with everything that can be checked without a cipher
/// checked: the source is one object or an array of objects, every plan
/// field is present exactly once in every row and no row carries a field
/// the plan does not name, and each value fits its field ([`check_field`]).
///
/// The source is walked once (`into_raw_fields`): each field's value is written
/// into an [`OwnedFrame`] of its own as the walk reaches it, and nothing else
/// is copied. A value the frame cannot carry, or that holds a repeated key,
/// is refused naming its field.
pub(super) fn into_source_records(
    source: impl Encrypt,
    plan: &Plan,
) -> Result<OneOrMany<SourceRecord>, Error> {
    let row = |at: Option<usize>, record: RawRecord| match record {
        Ok(fields) => source_record(fields, plan),
        Err(NotARecord(found)) => Err(Error::Source {
            field: None,
            row: at,
            reason: Reason::NotAnObject,
            found: Some(found),
        }),
    };
    match into_raw_fields(source)? {
        OneOrMany::One(one) => Ok(OneOrMany::One(row(None, one)?)),
        OneOrMany::Many(rows) => Ok(OneOrMany::Many(
            rows.into_iter()
                .enumerate()
                .map(|(at, record)| row(Some(at), record))
                .collect::<Result<Vec<_>, _>>()?,
        )),
    }
}

/// Converts the error from `into_raw_fields` into the [`Error`] that the
/// caller gets. The result keeps the field and the row that the split
/// names.
///
/// An error that the source returned becomes [`Error::SourceFailed`], with
/// the source's error as its cause.
///
/// An error from the frame writer becomes [`Error::Source`]. When the
/// split names a field, the reason is:
///
/// - [`Reason::RepeatedKey`] for a map that repeats a key.
/// - [`Reason::FieldType`] for a scalar that its logical type does not
///   allow.
/// - [`Reason::Unframeable`] for anything else. Examples are a value that
///   is nested too deep or is too long for a frame, and a value that the
///   source never wrote.
///
/// When the split names no field, the reason is always
/// [`Reason::Unframeable`], with the row, because the error cannot name
/// the value at fault. That happens in two cases:
///
/// - The source started a row and never wrote it.
/// - The source kept an error from the frame writer and returned it after
///   the field ended.
impl From<SourceRecordError> for Error {
    fn from(SourceRecordError { row, field, error }: SourceRecordError) -> Self {
        let error = match error {
            FrameWriteError::Source(cause) => return Error::SourceFailed { field, row, cause },
            error => error,
        };
        let reason = match (error, field.is_some()) {
            (FrameWriteError::DuplicateKey, true) => Reason::RepeatedKey,
            (FrameWriteError::Invalid, true) => Reason::FieldType,
            _ => Reason::Unframeable,
        };
        Error::Source {
            field,
            row,
            reason,
            found: None,
        }
    }
}

fn source_record(mut row: RawFields, plan: &Plan) -> Result<SourceRecord, Error> {
    let misfit = |field: &str, reason| Error::bad_source(reason).in_field(field);
    let mut values = FieldValues::new();
    let mut targets = Vec::new();
    let mut absent = Absent::new();
    for field in plan.fields() {
        let Some((_, value)) = take(&mut row, field.name()) else {
            let reason = absence(
                &row,
                field.name(),
                Reason::FieldMissing,
                Reason::FieldRepeated,
            );
            if reason == Reason::FieldMissing && field.null() == Some(NullMode::Sql) {
                let _ = absent.insert(field.name().to_owned());
                continue;
            }
            return Err(misfit(field.name(), reason));
        };
        let value = match field.null() {
            Some(NullMode::Sql) if value.frame().is_null() => {
                let _ = absent.insert(field.name().to_owned());
                continue;
            }
            // A null the field seals: as a typed null of its type, as long
            // as a value of it, or as the plain null for a boolean, which
            // is already as long as one. `Plan::build` refuses a sealed
            // null on any other type, and on a field with a term other than
            // equality's, which a null has.
            Some(NullMode::Sealed) if value.frame().is_null() => {
                match field.field_type().and_then(ValueKind::sealed_null) {
                    Some(SealedNull::Typed(ty)) => OwnedFrame::typed_null(ty),
                    _ => value,
                }
            }
            _ => check_field(value, field)?,
        };
        if field.is_target() {
            targets.push(value);
        } else {
            let _ = values.insert(field.name(), value);
        }
    }
    // Every plan field is taken; anything left is a field the plan does not
    // name, which would otherwise be dropped unencrypted.
    if let Some((extra, _)) = row.first() {
        return Err(misfit(extra, Reason::UnknownField));
    }
    Ok(SourceRecord {
        values,
        targets,
        absent,
    })
}

/// A source value against its plan field, as the value the field takes: a
/// typed field's value is read as its type, converted when the conversion
/// is exact ([`read`](crate::dynamic::read)); every term output needs a scalar the
/// scheme defines the term for ([`IndexSpec::defines`](crate::target::IndexSpec::defines)); and a ciphertext
/// refuses a passthrough anywhere in the value. An [`OwnedFrame`] holds no
/// repeated key, and is a frame already, so a passthrough output needs
/// nothing more.
///
/// This is where a write meets its field's type, once: every write path
/// (`encrypt`, `encrypt_with`, `check_source`, [`Planned`](crate::dynamic::Planned)) splits its
/// source into rows here, and a target field's query reads its value here
/// too. What comes back is what is sealed: a value already of the type,
/// as it came, or the converted one, with the value it came as wiped.
pub(super) fn check_field(value: OwnedFrame, field: &FieldPlan) -> Result<OwnedFrame, Error> {
    let misfit = |reason| Error::bad_source(reason).in_field(field.name());
    let value = match field.field_type() {
        Some(declared) => convert(declared, value.frame())
            .map_err(|error| error.in_field(field.name()))?
            .unwrap_or(value),
        None => value,
    };
    let frame = value.frame();
    // A document is read by the engine's rules here, before any key, so a
    // check refuses what encrypt refuses, and no resolver has to. The
    // parse is kept to a check and the document dropped (wiped, as every
    // `JsonPlaintext` is): the resolver parses it again when it seals, so
    // a large document is parsed twice. Deliberate: the check runs before
    // any key or keyset load and needs no resolver, and a resolver takes
    // the field's value as a frame, as it does for every target, so it
    // reads the text it is handed.
    if field.field_type() == Some(ValueKind::Json) {
        if let Err(error) = crate::dynamic::read_json(frame) {
            return Err(Error::Target(TargetError::Json {
                name: field.name().to_owned(),
                target: field.target().unwrap_or_default().to_owned(),
                reason: error.code(),
            }));
        }
    }
    // A target field's value is sealed by the type's own plan, which
    // refuses a passthrough as any ciphertext does.
    let sealed = field.is_target() || field.outputs().contains(&Output::Ciphertext);
    if sealed && frame.has_passthrough() {
        return Err(misfit(Reason::Passthrough));
    }
    for output in field.outputs() {
        if let Output::Term(kind) = output {
            if !kind.defines(frame) {
                return Err(Error::Term {
                    field: Some(field.name().to_owned()),
                    kind: kind.clone(),
                });
            }
        }
    }
    Ok(value)
}

// =============================================================================
// The source as raw fields, before the plan
// =============================================================================

/// The fields of one record as the source lists them, before they are
/// compared with the plan. Each field is a name and a value, and each
/// value is in a frame of its own. A field name that the source gives
/// twice is here twice.
type RawFields = Vec<(String, OwnedFrame)>;

/// A value in the place of a record that is not a record. A record is a
/// map, and this value is not one.
///
/// The error contains the kind of the value, as a [`Found`]. It never
/// contains the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected a record, found {0}")]
struct NotARecord(Found);

/// One entry of a source read by [`into_raw_fields`]: the fields of a
/// record, or the kind of a value that is not a record.
type RawRecord = Result<RawFields, NotARecord>;

/// Why [`into_raw_fields`] failed, and where.
///
/// - `error` is the error from [`FrameWriter`], or the error that the
///   source returned. `FrameWriter` writes a value into a frame.
/// - `row` is the position of the row that the split was reading, counted
///   from 0. `None` when the source is not a batch, or the split was
///   between two rows.
/// - `field` is the field whose value the split was writing. `None` when
///   the split was not writing the value of a field.
#[derive(Debug, thiserror::Error)]
#[error("the source could not be read into records")]
struct SourceRecordError {
    row: Option<usize>,
    field: Option<String>,
    #[source]
    error: FrameWriteError,
}

/// Split a source into its records, writing each field's value into a
/// frame of its own. The [module documentation](self) says what counts as
/// a record and when the split fails.
fn into_raw_fields<P: Encrypt>(source: P) -> Result<OneOrMany<RawRecord>, SourceRecordError> {
    let cursor = Cursor::default();
    source
        .visit(SourceSink(&cursor))
        .map_err(|error| SourceRecordError {
            row: cursor.row.get(),
            field: cursor.field.take(),
            error,
        })
}

/// The current position of the split in the source.
///
/// `row` is the row of a batch that the split is reading. `field` is the
/// field whose value the split is writing.
///
/// The split sets each one when the source starts it, and clears it when
/// the source finishes it. So an error between two rows names no row, and
/// an error between two fields names no field. Every sink in one split
/// shares one `Cursor`.
///
/// Field names are not secret. The plan and the stored record both contain
/// them unencrypted. So the code does not wipe the name.
#[derive(Default)]
struct Cursor {
    row: Cell<Option<usize>>,
    field: RefCell<Option<String>>,
}

impl Cursor {
    /// Clears the field, because the source has finished writing its value.
    fn field_done(&self) {
        *self.field.borrow_mut() = None;
    }
}

/// Where a finished record goes: returned to the caller, or added to a
/// batch.
trait PutRecord {
    type Ok;
    fn put(self, record: RawRecord) -> Self::Ok;
}

/// The top of a source: the record is the result.
struct TopRecord;

impl PutRecord for TopRecord {
    type Ok = OneOrMany<RawRecord>;
    fn put(self, record: RawRecord) -> OneOrMany<RawRecord> {
        OneOrMany::One(record)
    }
}

/// The next record of a batch. [`put`](PutRecord::put) adds the record to
/// the batch and clears the row in [`Cursor`], because the row is finished.
struct BatchRecord<'s> {
    records: &'s mut Vec<RawRecord>,
    cursor: &'s Cursor,
}

impl PutRecord for BatchRecord<'_> {
    type Ok = ();
    fn put(self, record: RawRecord) {
        self.records.push(record);
        self.cursor.row.set(None);
    }
}

/// The top of a source.
struct SourceSink<'f>(&'f Cursor);

impl<'f> Sink for SourceSink<'f> {
    type Ok = OneOrMany<RawRecord>;
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<'f> TakesScalar for SourceSink<'f> {
    fn scalar(
        self,
        logical: Option<Logical>,
        value: Physical<'_>,
    ) -> Result<OneOrMany<RawRecord>, FrameWriteError> {
        Ok(OneOrMany::One(Err(NotARecord(Found::scalar(
            logical, &value,
        )))))
    }
}

impl<'f> TakesNull for SourceSink<'f> {
    fn null(self) -> Result<OneOrMany<RawRecord>, FrameWriteError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<OneOrMany<RawRecord>, FrameWriteError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<OneOrMany<RawRecord>, FrameWriteError> {
        Ok(OneOrMany::One(Err(NotARecord(Found::Null))))
    }
}

impl<'f> TakesSeq for SourceSink<'f> {
    type Seq = BatchSink<'f>;

    fn seq(self, _: Option<usize>) -> Result<BatchSink<'f>, FrameWriteError> {
        Ok(BatchSink {
            cursor: self.0,
            records: Vec::new(),
            begun: 0,
        })
    }
}

impl<'f> TakesMap for SourceSink<'f> {
    type Map = RecordMap<'f, TopRecord>;

    fn map(self, _: Option<usize>) -> Result<RecordMap<'f, TopRecord>, FrameWriteError> {
        Ok(RecordMap::new(self.0, TopRecord))
    }
}

impl<'f> TakesPassthrough for SourceSink<'f> {
    type Passthrough = PassthroughNotARecord<TopRecord>;

    fn passthrough(self) -> Result<Self::Passthrough, FrameWriteError> {
        Ok(PassthroughNotARecord(TopRecord))
    }
}

/// A batch: one record for each element.
///
/// `begun` counts the elements that the source started. A source can start
/// an element and then drop its sink without writing a value. That element
/// leaves no record, so every later row would move up one position. The
/// split returns an error for that batch instead
/// ([`check_written`](Self::check_written)).
struct BatchSink<'f> {
    cursor: &'f Cursor,
    records: Vec<RawRecord>,
    begun: usize,
}

impl BatchSink<'_> {
    /// Returns an error when the last element that the source started left
    /// no record, because the source dropped its sink without writing a
    /// value. The error names the row of that element.
    fn check_written(&self) -> Result<(), FrameWriteError> {
        if self.records.len() == self.begun {
            return Ok(());
        }
        self.cursor.row.set(Some(self.records.len()));
        Err(FrameWriteError::Unwritten)
    }
}

impl<'f> SeqSink for BatchSink<'f> {
    type Ok = OneOrMany<RawRecord>;
    type Error = FrameWriteError;
    type Element<'s>
        = ElementSink<'f, 's>
    where
        Self: 's;

    fn element(&mut self) -> Result<ElementSink<'f, '_>, FrameWriteError> {
        self.check_written()?;
        self.cursor.row.set(Some(self.begun));
        self.begun += 1;
        Ok(ElementSink {
            cursor: self.cursor,
            record: BatchRecord {
                records: &mut self.records,
                cursor: self.cursor,
            },
        })
    }

    fn end(self) -> Result<OneOrMany<RawRecord>, FrameWriteError> {
        self.check_written()?;
        Ok(OneOrMany::Many(self.records))
    }
}

/// One element of a batch. A map is a record. Anything else is not a
/// record, and the sink reads past its content.
struct ElementSink<'f, 's> {
    cursor: &'f Cursor,
    record: BatchRecord<'s>,
}

impl<'f, 's> Sink for ElementSink<'f, 's> {
    type Ok = ();
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<'f, 's> TakesScalar for ElementSink<'f, 's> {
    fn scalar(self, logical: Option<Logical>, value: Physical<'_>) -> Result<(), FrameWriteError> {
        self.record
            .put(Err(NotARecord(Found::scalar(logical, &value))));
        Ok(())
    }
}

impl<'f, 's> TakesNull for ElementSink<'f, 's> {
    fn null(self) -> Result<(), FrameWriteError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), FrameWriteError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<(), FrameWriteError> {
        self.record.put(Err(NotARecord(Found::Null)));
        Ok(())
    }
}

impl<'f, 's> TakesSeq for ElementSink<'f, 's> {
    type Seq = RecordSeq<'s>;

    fn seq(self, _: Option<usize>) -> Result<RecordSeq<'s>, FrameWriteError> {
        Ok(RecordSeq {
            record: self.record,
        })
    }
}

impl<'f, 's> TakesMap for ElementSink<'f, 's> {
    type Map = RecordMap<'f, BatchRecord<'s>>;

    fn map(self, _: Option<usize>) -> Result<RecordMap<'f, BatchRecord<'s>>, FrameWriteError> {
        Ok(RecordMap::new(self.cursor, self.record))
    }
}

impl<'f, 's> TakesPassthrough for ElementSink<'f, 's> {
    type Passthrough = PassthroughNotARecord<BatchRecord<'s>>;

    fn passthrough(self) -> Result<Self::Passthrough, FrameWriteError> {
        Ok(PassthroughNotARecord(self.record))
    }
}

/// A batch element that is a sequence, so is not a record. The source still
/// describes its elements, and [`Discard`] reads past them without copying
/// them. When the sequence ends, the batch records that the element was an
/// array.
struct RecordSeq<'s> {
    record: BatchRecord<'s>,
}

impl SeqSink for RecordSeq<'_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Element<'e>
        = Discard<FrameWriteError>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Discard<FrameWriteError>, FrameWriteError> {
        Ok(Discard::new())
    }

    fn end(self) -> Result<(), FrameWriteError> {
        self.record
            .put(Err(NotARecord(Found::Kind(ValueKind::Array))));
        Ok(())
    }
}

/// A sink for a passthrough that stands where a record should be. It
/// takes the subtree and keeps nothing of it. When the subtree ends, it
/// puts "not a record: a passthrough" in the place of the record.
struct PassthroughNotARecord<O>(O);

impl<O: PutRecord> PassthroughNotARecord<O> {
    fn done(self) -> O::Ok {
        self.0.put(Err(NotARecord(Found::Passthrough)))
    }
}

impl<O: PutRecord> Sink for PassthroughNotARecord<O> {
    type Ok = O::Ok;
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<O: PutRecord> TakesScalar for PassthroughNotARecord<O> {
    fn scalar(self, _: Option<Logical>, _: Physical<'_>) -> Result<O::Ok, FrameWriteError> {
        Ok(self.done())
    }
}

impl<O: PutRecord> TakesNull for PassthroughNotARecord<O> {
    fn null(self) -> Result<O::Ok, FrameWriteError> {
        Ok(self.done())
    }

    fn omitted_null(self) -> Result<O::Ok, FrameWriteError> {
        self.null()
    }

    fn typed_null(self, _: FixedType) -> Result<O::Ok, FrameWriteError> {
        Ok(self.done())
    }
}

impl<O: PutRecord> TakesSeq for PassthroughNotARecord<O> {
    type Seq = Self;

    fn seq(self, _: Option<usize>) -> Result<Self, FrameWriteError> {
        Ok(self)
    }
}

impl<O: PutRecord> TakesMap for PassthroughNotARecord<O> {
    type Map = Self;

    fn map(self, _: Option<usize>) -> Result<Self, FrameWriteError> {
        Ok(self)
    }
}

impl<O: PutRecord> TakesPassthrough for PassthroughNotARecord<O> {
    type Passthrough = Self;

    fn passthrough(self) -> Result<Self, FrameWriteError> {
        Ok(self)
    }
}

impl<O: PutRecord> SeqSink for PassthroughNotARecord<O> {
    type Ok = O::Ok;
    type Error = FrameWriteError;
    type Element<'e>
        = Discard<FrameWriteError>
    where
        Self: 'e;

    fn element(&mut self) -> Result<Discard<FrameWriteError>, FrameWriteError> {
        Ok(Discard::new())
    }

    fn end(self) -> Result<O::Ok, FrameWriteError> {
        Ok(self.done())
    }
}

impl<O: PutRecord> MapSink for PassthroughNotARecord<O> {
    type Ok = O::Ok;
    type Error = FrameWriteError;
    type Entry<'e>
        = Discard<FrameWriteError>
    where
        Self: 'e;

    fn entry(&mut self, _: &str) -> Result<Discard<FrameWriteError>, FrameWriteError> {
        Ok(Discard::new())
    }

    fn end(self) -> Result<O::Ok, FrameWriteError> {
        Ok(self.done())
    }
}

/// One record's fields, each value written into its own frame.
struct RecordMap<'f, O> {
    cursor: &'f Cursor,
    out: O,
    // The keys are field names. Field names are not secret, so they are
    // not wiped.
    entries: Vec<(String, Buffer)>,
}

impl<'f, O> RecordMap<'f, O> {
    fn new(cursor: &'f Cursor, out: O) -> Self {
        Self {
            cursor,
            out,
            entries: Vec::new(),
        }
    }
}

impl<'f, O: PutRecord> MapSink for RecordMap<'f, O> {
    type Ok = O::Ok;
    type Error = FrameWriteError;
    type Entry<'s>
        = FieldWriter<'s, 'f>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<FieldWriter<'_, 'f>, FrameWriteError> {
        *self.cursor.field.borrow_mut() = Some(key.to_owned());
        self.entries.push((key.to_owned(), Buffer::new()));
        let buffer = match self.entries.last_mut() {
            Some((_, buffer)) => buffer,
            // Pushed on the line above.
            None => unreachable!(),
        };
        Ok(FieldWriter {
            writer: FrameWriter::new(buffer),
            cursor: self.cursor,
        })
    }

    fn end(self) -> Result<O::Ok, FrameWriteError> {
        let mut record = Vec::with_capacity(self.entries.len());
        for (key, buffer) in self.entries {
            // A source that dropped an entry's sink without writing to it
            // left no frame.
            let value = OwnedFrame::from_buffer(buffer).map_err(|_| {
                *self.cursor.field.borrow_mut() = Some(key.clone());
                FrameWriteError::Unwritten
            })?;
            record.push((key, value));
        }
        Ok(self.out.put(Ok(record)))
    }
}

/// Writes the value of one field into a frame of its own.
///
/// The writer passes every call on to [`FrameWriter`]. When the value is
/// complete, the writer clears the field in [`Cursor`]. So an error after
/// the value of one field and before the next names no field.
struct FieldWriter<'s, 'f> {
    writer: FrameWriter<'s>,
    cursor: &'f Cursor,
}

impl<'s, 'f> Sink for FieldWriter<'s, 'f> {
    type Ok = ();
    type Error = FrameWriteError;
    type Checked = Self;

    fn checked(self) -> Self {
        self
    }
}

impl<'s, 'f> TakesScalar for FieldWriter<'s, 'f> {
    fn scalar(self, logical: Option<Logical>, value: Physical<'_>) -> Result<(), FrameWriteError> {
        self.writer.scalar(logical, value)?;
        self.cursor.field_done();
        Ok(())
    }
}

impl<'s, 'f> TakesNull for FieldWriter<'s, 'f> {
    fn null(self) -> Result<(), FrameWriteError> {
        self.scalar(None, Physical::Null)
    }

    fn omitted_null(self) -> Result<(), FrameWriteError> {
        self.writer.omitted_null()?;
        self.cursor.field_done();
        Ok(())
    }

    fn typed_null(self, ty: FixedType) -> Result<(), FrameWriteError> {
        self.writer.typed_null(ty)?;
        self.cursor.field_done();
        Ok(())
    }
}

impl<'s, 'f> TakesSeq for FieldWriter<'s, 'f> {
    type Seq = FieldSeq<'s, 'f>;

    fn seq(self, len: Option<usize>) -> Result<FieldSeq<'s, 'f>, FrameWriteError> {
        Ok(FieldSeq {
            inner: self.writer.seq(len)?,
            cursor: self.cursor,
        })
    }
}

impl<'s, 'f> TakesMap for FieldWriter<'s, 'f> {
    type Map = FieldMap<'s, 'f>;

    fn map(self, len: Option<usize>) -> Result<FieldMap<'s, 'f>, FrameWriteError> {
        Ok(FieldMap {
            inner: self.writer.map(len)?,
            cursor: self.cursor,
        })
    }
}

impl<'s, 'f> TakesPassthrough for FieldWriter<'s, 'f> {
    type Passthrough = Self;

    /// The field is finished when the subtree ends.
    fn passthrough(self) -> Result<Self, FrameWriteError> {
        Ok(FieldWriter {
            writer: self.writer.passthrough()?,
            cursor: self.cursor,
        })
    }
}

/// A field's value that is a sequence. The field is finished when the
/// sequence ends.
struct FieldSeq<'s, 'f> {
    inner: FrameSeq<'s>,
    cursor: &'f Cursor,
}

impl<'s> SeqSink for FieldSeq<'s, '_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Element<'e>
        = FrameWriter<'e>
    where
        Self: 'e;

    fn element(&mut self) -> Result<FrameWriter<'_>, FrameWriteError> {
        self.inner.element()
    }

    fn end(self) -> Result<(), FrameWriteError> {
        self.inner.end()?;
        self.cursor.field_done();
        Ok(())
    }
}

/// A field's value that is a map. The field is finished when the map
/// ends.
struct FieldMap<'s, 'f> {
    inner: FrameMap<'s>,
    cursor: &'f Cursor,
}

impl<'s> MapSink for FieldMap<'s, '_> {
    type Ok = ();
    type Error = FrameWriteError;
    type Entry<'e>
        = FrameWriter<'e>
    where
        Self: 'e;

    fn entry(&mut self, key: &str) -> Result<FrameWriter<'_>, FrameWriteError> {
        self.inner.entry(key)
    }

    fn end(self) -> Result<(), FrameWriteError> {
        self.inner.end()?;
        self.cursor.field_done();
        Ok(())
    }
}

#[cfg(test)]
mod tests;
