//! A stored record as a frame, and a frame back as a stored record. The
//! form, and why the plan is an argument, are in the
//! [`record` module docs](super#the-stored-record-as-a-frame).

use std::collections::HashSet;

use vitaminc_aead::frame::{Entries, Frame, FrameWriteError, FrameWriter, OwnedFrame};
use vitaminc_aead::plaintext::{Logical, MapSink, Physical, SeqSink, Sink};
use vitaminc_aead::Encrypt as _;
use vitaminc_protected::Buffer;

use super::{stored_kind, FieldPlan, NullMode, Output, Plan, EQL_KEY};
use crate::dynamic::term::OneScalar;
use crate::dynamic::{Error, Found, Reason};
use crate::{CipherText, PassthroughFrame, SealedValue, StackCipherText};

/// The text before the bytes of an empty list's marker under `c`.
const EMPTY_SEQUENCE: &str = "empty_seq";

/// The text before the bytes of an empty map's marker under `c`.
const EMPTY_MAP: &str = "empty_map";

/// Write a stored record, or a batch of records, as a frame.
///
/// `record` is what [`encrypt`](super::encrypt) returned under `plan`. The
/// result has the frame form that the [module docs](super#the-frame-form)
/// describe. The frame is in a buffer that is wiped when it is dropped, as
/// every frame that the engine returns is.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
///
/// use stack_encrypt::dynamic::{frame::OwnedFrame, record};
/// use stack_encrypt::{AsProtectedRef, StackCipher};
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
/// let declaration = recipher_frame::serde::to_vec(&serde_json::json!({
///     "email": { "context": ["users", "email"], "outputs": ["c", "eq"], "type": "string" },
///     "id": { "context": ["users", "id"], "outputs": ["passthrough"] },
/// }))?;
/// let plan = record::plan(declaration.as_protected_ref())?;
///
/// let row = BTreeMap::from([("email", "ada@example.com"), ("id", "u-7")]);
/// let row = OwnedFrame::of(&row)?;
/// let stored = record::encrypt(&keyset, &row, &plan)?.await?;
///
/// // The stored record as a frame. The binding builds its language's value
/// // from it: `{ email: { c: <bytes>, eq: <bytes> }, id: { passthrough: "u-7" } }`.
/// let frame = record::stored_frame(&stored, &plan)?;
/// let fields = frame.frame().entries().expect("an object of fields");
/// let names: Vec<&str> = fields.map(|(name, _)| name).collect();
/// assert_eq!(names, ["email", "id"]);
///
/// // The binding reads its value back as a frame, and the record in it
/// // decrypts.
/// let stored = record::read_stored(frame.frame(), &plan)?;
/// let opened = record::decrypt(&cipher, stored, &plan, None)?.await?;
/// assert_eq!(opened.frame(), row.frame());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
///
/// # Errors
///
/// [`Error::Record`] when `plan` could not read the record back. The error
/// names the field, the output, and the row of a batch, where there is
/// one. The reasons are:
///
/// - [`Reason::NotAnObject`]: the record is not a map, or not a sequence of
///   maps.
/// - [`Reason::UnknownField`]: the record has a field that the plan does
///   not name.
/// - [`Reason::FieldRepeated`]: the record has a field twice.
/// - [`Reason::OutputsNotMap`]: a field is not a map of outputs.
/// - [`Reason::UndeclaredOutput`]: a field has an output that it does not
///   declare.
/// - [`Reason::RepeatedKey`]: a field has an output twice, or a map under
///   `c` repeats a key.
/// - [`Reason::Passthrough`]: a passthrough is under `c`.
/// - [`Reason::NotPassthrough`]: an output in the clear is not a
///   passthrough that contains one frame, or a term or an EQL value is not
///   bytes.
/// - [`Reason::Unframeable`]: the frame would nest deeper than a frame can.
///
/// [`Error::Internal`] if the frame writer finishes without one frame. That
/// is a defect in this crate, never the caller's input.
///
/// The frame has one more level than the value, for each field's outputs.
/// An empty list or map under `c` adds one more. So a value nested to the
/// frame's limit can be sealed, and still be refused here.
pub fn stored_frame(record: &StackCipherText, plan: &Plan) -> Result<OwnedFrame, Error> {
    let mut out = Buffer::new();
    let writer = FrameWriter::new(&mut out);
    match record {
        CipherText::Map(fields) => write_record(writer, fields, plan)?,
        CipherText::Sequence(records) => {
            let unframeable = |error| Error::bad_record(written(error));
            let mut batch = writer.seq(Some(records.len())).map_err(unframeable)?;
            for (at, record) in records.iter().enumerate() {
                let CipherText::Map(fields) = record else {
                    return Err(not_an_object(Some(at), stored_kind(record)));
                };
                let element = batch
                    .element()
                    .map_err(|error| in_row(unframeable(error), at))?;
                write_record(element, fields, plan).map_err(|error| in_row(error, at))?;
            }
            batch.end().map_err(unframeable)?;
        }
        other => return Err(not_an_object(None, stored_kind(other))),
    }
    // The writer checked each container as it ended, so the buffer
    // contains one frame.
    OwnedFrame::from_buffer(out).map_err(|_| Error::Internal)
}

/// Read a stored record, or a batch of records, back from its frame.
///
/// `frame` has the frame form that the [module docs](super#the-frame-form)
/// describe. It is what [`stored_frame`] wrote, or the same frame written
/// from a binding's value. The result is the record to give to
/// [`decrypt`](super::decrypt) under the same `plan`. Each sealed value is
/// read from its bytes ([`SealedValue::from_bytes`]). Each output in the
/// clear keeps its frame as it is.
///
/// An output in the clear is copied into the record in memory that is not
/// wiped, as [`encrypt`](super::encrypt) stores it. A passthrough is not
/// secret by contract: a [`PassthroughFrame`] is never wiped. So a
/// passthrough field must not hold a secret.
///
/// A field with `"null": "sql"` has no entry in the result when the frame
/// leaves it out, or gives it as null. `decrypt` opens it as a null.
///
/// # Errors
///
/// [`Error::Record`]. The error names the field, the output, and the row of
/// a batch, where there is one. The reasons are:
///
/// - [`Reason::NotAnObject`]: the frame is not an object, or not an array
///   of objects. The error names the kind found, and the row in an array.
/// - [`Reason::UnknownField`]: the frame has a field that the plan does not
///   name.
/// - [`Reason::OutputsNotMap`]: a field is not an object of outputs. A null
///   is refused in the same way, unless the field has `"null": "sql"`.
/// - [`Reason::UndeclaredOutput`]: a field has an output that it does not
///   declare.
/// - [`Reason::Passthrough`]: a node under `c` is a passthrough.
/// - [`Reason::NotSealed`]: a node under `c` is not in the frame form.
/// - [`Reason::NotPassthrough`]: a term or an EQL value is not bytes.
///
/// `decrypt` makes every other check, such as the check for a missing `c`.
pub fn read_stored(frame: Frame<'_>, plan: &Plan) -> Result<StackCipherText, Error> {
    if let Some(fields) = frame.entries() {
        return read_record(fields, plan).map(CipherText::Map);
    }
    let Some(records) = frame.elements() else {
        return Err(not_an_object(None, Found::of_frame(frame)));
    };
    records
        .enumerate()
        .map(|(at, record)| match record.entries() {
            Some(fields) => read_record(fields, plan)
                .map(CipherText::Map)
                .map_err(|error| in_row(error, at)),
            None => Err(not_an_object(Some(at), Found::of_frame(record))),
        })
        .collect::<Result<_, _>>()
        .map(CipherText::Sequence)
}

/// Write one field's node as a frame. The node is the map of the field's
/// outputs. The frame is the field's entry in the frame that
/// [`stored_frame`] writes.
///
/// # Errors
///
/// [`Error::Plan`] with [`Reason::NoSuchField`] if `plan` has no field
/// named `field`. Otherwise, the errors for a field's node that
/// [`stored_frame`] lists.
pub fn stored_field_frame(
    node: &StackCipherText,
    plan: &Plan,
    field: &str,
) -> Result<OwnedFrame, Error> {
    let field = plan_field(plan, field)?;
    let mut out = Buffer::new();
    write_outputs(FrameWriter::new(&mut out), node, field)?;
    OwnedFrame::from_buffer(out).map_err(|_| Error::Internal)
}

/// Read one field's node back from its frame. The node is the map of the
/// field's outputs. The frame is the field's entry in the frame that
/// [`read_stored`] reads.
///
/// A null is refused, whatever the field's null mode, because a field with
/// no value has no node.
///
/// # Errors
///
/// [`Error::Plan`] with [`Reason::NoSuchField`] if `plan` has no field
/// named `field`. Otherwise, the errors for a field's node that
/// [`read_stored`] lists.
pub fn read_stored_field(
    frame: Frame<'_>,
    plan: &Plan,
    field: &str,
) -> Result<StackCipherText, Error> {
    read_outputs(frame, plan_field(plan, field)?)
}

/// What a field's output contains, as the plan declares it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Content {
    /// A sealed node: `c`.
    Sealed,
    /// A passthrough node that contains bytes: a term or an EQL value.
    Bytes,
    /// A passthrough node that contains a passthrough field's value, of any
    /// kind.
    Value,
}

/// What the output under `key` contains. `None` if `field` declares no such
/// output.
fn content(field: &FieldPlan, key: &str) -> Option<Content> {
    if field.is_target() {
        return (key == EQL_KEY).then_some(Content::Bytes);
    }
    field
        .outputs
        .iter()
        .find(|output| output.key() == key)
        .map(|output| match output {
            Output::Ciphertext => Content::Sealed,
            Output::Term(_) => Content::Bytes,
            Output::Passthrough => Content::Value,
        })
}

/// The plan field named `name`.
fn plan_field<'p>(plan: &'p Plan, name: &str) -> Result<&'p FieldPlan, Error> {
    plan.fields
        .iter()
        .find(|field| field.name == name)
        .ok_or_else(|| Error::bad_plan(Reason::NoSuchField).in_field(name))
}

/// The plan field named `name`, for a field of a stored record.
fn record_field<'p>(plan: &'p Plan, name: &str) -> Result<&'p FieldPlan, Error> {
    plan.fields
        .iter()
        .find(|field| field.name == name)
        .ok_or_else(|| misfit(name, Reason::UnknownField))
}

/// A stored record that does not fit the plan, at `field`.
fn misfit(field: &str, reason: Reason) -> Error {
    Error::bad_record(reason).in_field(field)
}

/// A stored record that does not fit the plan, at the output `key` of
/// `field`.
fn output_misfit(field: &str, key: &str, reason: Reason) -> Error {
    Error::Record {
        field: Some(field.to_owned()),
        row: None,
        reason,
        found: None,
        output: Some(key.to_owned()),
    }
}

/// A record, or the row `at` of a batch, that is `found` and not a map.
fn not_an_object(row: Option<usize>, found: Found) -> Error {
    Error::Record {
        field: None,
        row,
        reason: Reason::NotAnObject,
        found: Some(found),
        output: None,
    }
}

/// `error`, as a refusal of the row `at` of a batch.
fn in_row(error: Error, at: usize) -> Error {
    match error {
        Error::Record {
            field,
            row: None,
            reason,
            found,
            output,
        } => Error::Record {
            field,
            row: Some(at),
            reason,
            found,
            output,
        },
        other => other,
    }
}

/// Whether a frame is bytes. A term and an EQL value are bytes.
fn is_bytes(frame: Frame<'_>) -> bool {
    frame
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Bytes(_)) => Ok(()),
                _ => Err(None),
            },
        ))
        .is_ok()
}

/// The reason for a frame writer's refusal of a node. A map that repeats a
/// key is [`Reason::RepeatedKey`]. Any other refusal is a node that a frame
/// cannot contain.
fn written(error: FrameWriteError) -> Reason {
    match error {
        FrameWriteError::DuplicateKey => Reason::RepeatedKey,
        _ => Reason::Unframeable,
    }
}

// =============================================================================
// The stored record as a frame
// =============================================================================

fn write_record(
    writer: FrameWriter<'_>,
    fields: &[(String, StackCipherText)],
    plan: &Plan,
) -> Result<(), Error> {
    let mut record = writer
        .map(Some(fields.len()))
        .map_err(|error| Error::bad_record(written(error)))?;
    let mut seen = HashSet::with_capacity(fields.len());
    for (name, node) in fields {
        let field = record_field(plan, name)?;
        if !seen.insert(name.as_str()) {
            return Err(misfit(name, Reason::FieldRepeated));
        }
        let entry = record
            .entry(name)
            .map_err(|error| misfit(name, written(error)))?;
        write_outputs(entry, node, field)?;
    }
    record
        .end()
        .map_err(|error| Error::bad_record(written(error)))
}

fn write_outputs(
    writer: FrameWriter<'_>,
    node: &StackCipherText,
    field: &FieldPlan,
) -> Result<(), Error> {
    let at_fault = |reason| misfit(&field.name, reason);
    let CipherText::Map(outputs) = node else {
        return Err(at_fault(Reason::OutputsNotMap));
    };
    let mut map = writer
        .map(Some(outputs.len()))
        .map_err(|error| at_fault(written(error)))?;
    let mut seen = HashSet::with_capacity(outputs.len());
    for (key, node) in outputs {
        let in_output = |reason| output_misfit(&field.name, key, reason);
        let content = content(field, key).ok_or_else(|| in_output(Reason::UndeclaredOutput))?;
        if !seen.insert(key.as_str()) {
            return Err(in_output(Reason::RepeatedKey));
        }
        let entry = map.entry(key).map_err(|error| in_output(written(error)))?;
        match content {
            Content::Sealed => write_sealed(entry, node).map_err(in_output)?,
            Content::Bytes | Content::Value => {
                let CipherText::Passthrough(payload) = node else {
                    return Err(in_output(Reason::NotPassthrough));
                };
                let value = payload
                    .parse()
                    .map_err(|_| in_output(Reason::NotPassthrough))?;
                if content == Content::Bytes && !is_bytes(value) {
                    return Err(in_output(Reason::NotPassthrough));
                }
                value
                    .visit(entry)
                    .map_err(|error| in_output(written(error)))?;
            }
        }
    }
    map.end().map_err(|error| at_fault(written(error)))
}

/// Write the sealed node under `c`. A passthrough anywhere in it is
/// refused, because it would be handed back as if it had been opened.
fn write_sealed(writer: FrameWriter<'_>, node: &StackCipherText) -> Result<(), Reason> {
    match node {
        CipherText::Single(leaf) => writer
            .scalar(None, Physical::Bytes(&leaf.to_bytes()))
            .map_err(written),
        CipherText::Sequence(items) => {
            let mut sequence = writer.seq(Some(items.len())).map_err(written)?;
            for item in items {
                write_sealed(sequence.element().map_err(written)?, item)?;
            }
            sequence.end().map_err(written)
        }
        CipherText::Map(entries) => {
            let mut map = writer.map(Some(entries.len())).map_err(written)?;
            for (key, item) in entries {
                write_sealed(map.entry(key).map_err(written)?, item)?;
            }
            map.end().map_err(written)
        }
        CipherText::EmptySequence(leaf) => write_marker(writer, EMPTY_SEQUENCE, leaf),
        CipherText::EmptyMap(leaf) => write_marker(writer, EMPTY_MAP, leaf),
        CipherText::Passthrough(_) => Err(Reason::Passthrough),
    }
}

fn write_marker(writer: FrameWriter<'_>, tag: &str, leaf: &SealedValue) -> Result<(), Reason> {
    let mut marker = writer.seq(Some(2)).map_err(written)?;
    marker
        .element()
        .map_err(written)?
        .scalar(None, Physical::Text(tag))
        .map_err(written)?;
    marker
        .element()
        .map_err(written)?
        .scalar(None, Physical::Bytes(&leaf.to_bytes()))
        .map_err(written)?;
    marker.end().map_err(written)
}

// =============================================================================
// The frame as a stored record
// =============================================================================

fn read_record(fields: Entries<'_>, plan: &Plan) -> Result<Vec<(String, StackCipherText)>, Error> {
    let mut record = Vec::with_capacity(fields.len());
    for (name, value) in fields {
        let field = record_field(plan, name)?;
        // The column contains SQL `NULL`. The record has no entry for the
        // field. `decrypt` opens a missing entry as a null.
        if value.is_null() && field.null == Some(NullMode::Sql) {
            continue;
        }
        record.push((name.to_owned(), read_outputs(value, field)?));
    }
    Ok(record)
}

fn read_outputs(frame: Frame<'_>, field: &FieldPlan) -> Result<StackCipherText, Error> {
    let at_fault = |reason| misfit(&field.name, reason);
    let entries = frame
        .entries()
        .ok_or_else(|| at_fault(Reason::OutputsNotMap))?;
    let mut outputs = Vec::with_capacity(entries.len());
    for (key, node) in entries {
        let in_output = |reason| output_misfit(&field.name, key, reason);
        let content = content(field, key).ok_or_else(|| in_output(Reason::UndeclaredOutput))?;
        if content == Content::Bytes && !is_bytes(node) {
            return Err(in_output(Reason::NotPassthrough));
        }
        let node = match content {
            Content::Sealed => read_sealed(node).map_err(in_output)?,
            // A passthrough is in the clear by contract. Its frame is kept
            // as it is, as `encrypt` keeps it.
            Content::Bytes | Content::Value => {
                CipherText::Passthrough(PassthroughFrame(node.as_bytes().to_vec()))
            }
        };
        outputs.push((key.to_owned(), node));
    }
    Ok(CipherText::Map(outputs))
}

/// Read the sealed node under `c`. The kind of each frame node decides how
/// it is read. Its bytes never do.
fn read_sealed(frame: Frame<'_>) -> Result<StackCipherText, Reason> {
    if let Some(entries) = frame.entries() {
        return entries
            .map(|(key, item)| Ok((key.to_owned(), read_sealed(item)?)))
            .collect::<Result<_, _>>()
            .map(CipherText::Map);
    }
    if let Some(mut items) = frame.elements() {
        // A sealed node is never text, so an array that starts with a
        // marker's text is a marker. Any other text is refused below, as
        // an element that is not sealed.
        if let Some(marker) = items.clone().next().and_then(marker) {
            let (Some(_), Some(leaf), None) = (items.next(), items.next(), items.next()) else {
                return Err(Reason::NotSealed);
            };
            let leaf = sealed_value(leaf).ok_or(Reason::NotSealed)?;
            return Ok(match marker {
                Marker::Sequence => CipherText::EmptySequence(leaf),
                Marker::Map => CipherText::EmptyMap(leaf),
            });
        }
        return items
            .map(read_sealed)
            .collect::<Result<_, _>>()
            .map(CipherText::Sequence);
    }
    if Found::of_frame(frame) == Found::Passthrough {
        return Err(Reason::Passthrough);
    }
    sealed_value(frame)
        .map(CipherText::Single)
        .ok_or(Reason::NotSealed)
}

/// The marker that the text at the start of an array under `c` names.
enum Marker {
    /// `empty_seq`: an empty list.
    Sequence,
    /// `empty_map`: an empty map.
    Map,
}

/// The marker that a frame of text names. `None` if the frame is not the
/// text of a marker.
fn marker(frame: Frame<'_>) -> Option<Marker> {
    frame
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Text(EMPTY_SEQUENCE)) => Ok(Marker::Sequence),
                (None, Physical::Text(EMPTY_MAP)) => Ok(Marker::Map),
                _ => Err(None),
            },
        ))
        .ok()
}

/// The sealed value in a frame of bytes. `None` if the frame is not bytes,
/// or the bytes are not a sealed value's.
fn sealed_value(frame: Frame<'_>) -> Option<SealedValue> {
    frame
        .visit(OneScalar::new(
            |ty: Option<Logical>, value: Physical<'_>| match (ty, value) {
                (None, Physical::Bytes(bytes)) => SealedValue::from_bytes(bytes).map_err(|_| None),
                _ => Err(None),
            },
        ))
        .ok()
}

#[cfg(test)]
mod tests;
