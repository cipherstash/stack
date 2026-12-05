//! JSON text at the engine's boundary: how a language SDK hands the JSON
//! index a document, and how it gets one back.
//!
//! A binding has no `serde_json::Value` to pass. It sends the document as
//! UTF-8 JSON text, and the engine parses it here, once, by one set of
//! rules, so every language seals the same document for the same text:
//!
//! - **Numbers** are signed or unsigned 64-bit integers, or binary64
//!   floats. An integer literal (no fraction, no exponent) outside
//!   `i64::MIN ..= u64::MAX` is refused ([`JsonTextError::IntegerRange`])
//!   rather than read as the nearest `f64`, which would seal a different
//!   number than the text names. A literal with a fraction or an exponent
//!   is the nearest binary64 (correctly rounded, as serde_json's
//!   `float_roundtrip` parser reads it), so
//!   `1e400` is refused as not JSON this engine reads, and `0.1` is the
//!   double nearest to it.
//! - **An object names each member once.** A repeated key is refused
//!   ([`JsonTextError::DuplicateKey`]) rather than resolved, since two JSON
//!   parsers keep different ones (Go's `encoding/json` the last, others the
//!   first) and the sealed document would depend on which ran.
//! - **Text is valid Unicode**: invalid UTF-8 and an unpaired surrogate
//!   escape (`"\ud800"`) are refused as not JSON.
//! - **Nesting** is limited by the parser (127 levels of containers,
//!   serde_json's limit) and by the index
//!   ([`TermError::JsonTooDeep`](crate::index::TermError::JsonTooDeep)).
//!
//! What comes back out ([`to_text`]) is JSON text serde_json writes:
//! numbers in their shortest round-tripping form, members in the order the
//! document holds them. Key order, whitespace and the spelling of a number
//! (`1.0`, `1e0`) are not promised to survive: the document is sealed as
//! values, not as text.
//!
//! Every error names a class and, for a syntax error, a line and column,
//! and never a byte of the text.

use serde_json::{Map, Number, Value};
use stack_encrypt_jsonpath::json_string::{self, raw_len};
use zeroize::{Zeroize, Zeroizing};

/// Why JSON text was refused at the boundary. Each says what kind of
/// mistake it was and where, never what the text held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JsonTextError {
    /// Not JSON text: a syntax error, text that is not UTF-8, an unpaired
    /// surrogate, a float out of range, nesting past the parser's limit, or
    /// anything after the value.
    #[error("not JSON text (line {line}, column {column})")]
    Syntax {
        /// The line of the first byte refused, from 1.
        line: usize,
        /// Its column, from 1.
        column: usize,
    },
    /// An object names one member twice.
    #[error("an object names a member twice (line {line}, column {column})")]
    DuplicateKey {
        /// The line of the second name, from 1.
        line: usize,
        /// Its column, from 1.
        column: usize,
    },
    /// An integer literal outside the signed and unsigned 64-bit range.
    #[error("an integer literal is outside the 64-bit range")]
    IntegerRange,
}

impl JsonTextError {
    /// The error's machine-readable code: `json_syntax`,
    /// `json_duplicate_key` or `json_integer_range`.
    pub fn code(&self) -> &'static str {
        match self {
            JsonTextError::Syntax { .. } => "json_syntax",
            JsonTextError::DuplicateKey { .. } => "json_duplicate_key",
            JsonTextError::IntegerRange => "json_integer_range",
        }
    }
}

/// Parse a document from UTF-8 JSON text by the rules in the module docs.
///
/// The parser is the engine's own, not serde_json's deserializer, so that
/// it leaves no string and no array buffer in a heap block it frees: each
/// string is decoded into a buffer sized for it before it is read, so it
/// never grows; an array's buffer is wiped before it is replaced by a
/// larger one; numbers are read from the text in place; and on a refusal
/// the part of the document built so far is wiped
/// ([`wipe_value`](super::wipe_value)) before it drops.
///
/// An object's members go into serde_json's map, a `BTreeMap`, which
/// splits a full node by copying half its members to a new one and does
/// not clear the slots it leaves. Strings move by pointer, so their bytes
/// never sit in those slots, but a number or a boolean is held inline: in
/// an object of twelve or more members, a scalar member's value can stay
/// in a node the map frees. Numbers and booleans are wiped best-effort, as
/// [`wipe_value`](super::wipe_value) says.
///
/// # Errors
///
/// [`JsonTextError`]: the text is not JSON, an object repeats a member,
/// or an integer literal is out of range.
///
/// ```
/// use stack_encrypt::index::json::{parse_text, JsonTextError};
///
/// let value = parse_text(br#"{"name": "Alice", "age": 34}"#)?;
/// assert_eq!(value["age"], 34);
/// assert!(matches!(parse_text(br#"{"a": 1, "a": 2}"#), Err(JsonTextError::DuplicateKey { .. })));
/// assert_eq!(parse_text(b"18446744073709551616"), Err(JsonTextError::IntegerRange));
/// # Ok::<(), JsonTextError>(())
/// ```
pub fn parse_text(text: &[u8]) -> Result<Value, JsonTextError> {
    let mut parser = Parser { text, rest: text };
    let mut value = parser.value(MAX_DEPTH)?;
    parser.skip_whitespace();
    if !parser.rest.is_empty() {
        super::wipe_value(&mut value);
        return Err(parser.syntax());
    }
    Ok(value)
}

/// The document as JSON text: what opening returns to a binding. The
/// buffer is sized from the text's length before it is written, so it is
/// never reallocated and no freed block holds part of it.
///
/// # Errors
///
/// None in practice: every `Value` serializes. The `Result` is serde_json's.
pub fn to_text(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    to_wiped_text(value).map(|mut text| std::mem::take(&mut *text))
}

/// [`to_text`] into a buffer that is wiped when it is dropped: the text a
/// document is sealed as. The buffer is allocated once at the text's
/// length, so writing it leaves no shorter copy behind, and it is wiped if
/// the writer fails part way. The one place a document is written as text:
/// [`to_text`] takes its buffer from here.
pub(crate) fn to_wiped_text(value: &Value) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value)?;
    let mut text = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *text, value)?;
    Ok(text)
}

/// A writer that counts the bytes it is given and keeps none.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// How deep containers nest: serde_json's limit, so a document either
/// parser reads, the other reads too.
pub(super) const MAX_DEPTH: usize = 127;

/// Whether `value` nests at most `limit` levels of arrays and objects, the
/// way the parser counts them: a scalar is no level, `[1]` is one. The walk
/// goes no deeper than `limit`, so it is safe on a document of any depth,
/// where writing or parsing one recurses once per level.
pub(super) fn nests_within(value: &Value, limit: usize) -> bool {
    match value {
        Value::Array(items) => limit > 0 && items.iter().all(|item| nests_within(item, limit - 1)),
        Value::Object(members) => {
            limit > 0
                && members
                    .values()
                    .all(|member| nests_within(member, limit - 1))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

/// The parser's place: the whole text, for reporting a position, and the
/// part not read yet. It moves by re-slicing `rest`, never by index
/// arithmetic.
struct Parser<'t> {
    text: &'t [u8],
    rest: &'t [u8],
}

impl<'t> Parser<'t> {
    /// A syntax error at the first byte not read.
    fn syntax(&self) -> JsonTextError {
        self.syntax_at(self.rest)
    }

    /// A syntax error at the first byte of `at`, a tail of the text.
    fn syntax_at(&self, at: &[u8]) -> JsonTextError {
        let (line, column) = self.place(at);
        JsonTextError::Syntax { line, column }
    }

    /// The line and column, from 1, of the first byte of `at`, a tail of
    /// the text (the end, for an empty one).
    fn place(&self, at: &[u8]) -> (usize, usize) {
        let before = &self.text[..self.text.len() - at.len()];
        let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
        let column = before.iter().rev().take_while(|&&b| b != b'\n').count() + 1;
        (line, column)
    }

    fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// Step past the next byte, which the caller has peeked.
    fn bump(&mut self) {
        if let [_, tail @ ..] = self.rest {
            self.rest = tail;
        }
    }

    fn skip_whitespace(&mut self) {
        while let [b' ' | b'\t' | b'\n' | b'\r', tail @ ..] = self.rest {
            self.rest = tail;
        }
    }

    /// One value, after any whitespace, nested at most `depth` more levels.
    fn value(&mut self, depth: usize) -> Result<Value, JsonTextError> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'n') => self.literal(b"null", Value::Null),
            _ => Err(self.syntax()),
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, JsonTextError> {
        match self.rest.strip_prefix(word) {
            Some(tail) => {
                self.rest = tail;
                Ok(value)
            }
            None => Err(self.syntax()),
        }
    }

    /// A container's opening byte, consumed, at one level less depth.
    fn open(&mut self, depth: usize) -> Result<usize, JsonTextError> {
        let Some(inner) = depth.checked_sub(1) else {
            return Err(self.syntax());
        };
        self.bump();
        Ok(inner)
    }

    /// After a container's member: a comma, or `close` to end it.
    fn next_or_close(&mut self, close: u8) -> Result<bool, JsonTextError> {
        self.skip_whitespace();
        match self.peek() {
            Some(b',') => {
                self.bump();
                Ok(true)
            }
            Some(byte) if byte == close => {
                self.bump();
                Ok(false)
            }
            _ => Err(self.syntax()),
        }
    }

    /// Whether the container is empty, consuming its `close` if so.
    fn empty(&mut self, close: u8) -> bool {
        self.skip_whitespace();
        if self.peek() == Some(close) {
            self.bump();
            return true;
        }
        false
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonTextError> {
        let inner = self.open(depth)?;
        let mut items = Vec::new();
        let result = self.items(inner, &mut items);
        let mut value = Value::Array(items);
        match result {
            Ok(()) => Ok(value),
            Err(error) => {
                super::wipe_value(&mut value);
                Err(error)
            }
        }
    }

    fn items(&mut self, depth: usize, items: &mut Vec<Value>) -> Result<(), JsonTextError> {
        if self.empty(b']') {
            return Ok(());
        }
        loop {
            push_wiping(items, self.value(depth)?);
            if !self.next_or_close(b']')? {
                return Ok(());
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonTextError> {
        let inner = self.open(depth)?;
        let mut members = Map::new();
        let result = self.members(inner, &mut members);
        let mut value = Value::Object(members);
        match result {
            Ok(()) => Ok(value),
            Err(error) => {
                super::wipe_value(&mut value);
                Err(error)
            }
        }
    }

    fn members(
        &mut self,
        depth: usize,
        members: &mut Map<String, Value>,
    ) -> Result<(), JsonTextError> {
        if self.empty(b'}') {
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.syntax());
            }
            let name = self.rest;
            let mut key = self.string()?;
            if members.contains_key(&key) {
                key.zeroize();
                // The place of the name's closing quote, as serde_json
                // reports it: the last byte the name took.
                let quote = &name[name.len() - self.rest.len() - 1..];
                let (line, column) = self.place(quote);
                return Err(JsonTextError::DuplicateKey { line, column });
            }
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                key.zeroize();
                return Err(self.syntax());
            }
            self.bump();
            match self.value(depth) {
                Ok(value) => {
                    let _ = members.insert(key, value);
                }
                Err(error) => {
                    key.zeroize();
                    return Err(error);
                }
            }
            if !self.next_or_close(b'}')? {
                return Ok(());
            }
        }
    }

    /// A string, from its opening quote. Its decoded text is never longer
    /// than its raw text, so the buffer is sized to that before anything is
    /// written and never grows; on a refusal it is wiped. The decoder is the
    /// one a path's quoted names are read with.
    fn string(&mut self) -> Result<String, JsonTextError> {
        self.bump();
        let mut out = String::with_capacity(raw_len(self.rest));
        match json_string::decode(&mut self.rest, &mut out) {
            Ok(()) => Ok(out),
            Err(json_string::StringSyntaxError) => {
                out.zeroize();
                Err(self.syntax())
            }
        }
    }

    /// A number, read from the text in place: an integer literal is a
    /// signed or unsigned 64-bit integer or refused, and one with a
    /// fraction or an exponent is the nearest binary64 (std's parser,
    /// correctly rounded, as serde_json's `float_roundtrip` is).
    fn number(&mut self) -> Result<Value, JsonTextError> {
        let start = self.rest;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(self.syntax()),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            self.bump();
            self.some_digits()?;
            float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            self.some_digits()?;
            float = true;
        }
        let token = &start[..start.len() - self.rest.len()];
        // ASCII by the grammar just read.
        let token = std::str::from_utf8(token).map_err(|_| self.syntax_at(start))?;
        let number = if float {
            token
                .parse::<f64>()
                .ok()
                .and_then(Number::from_f64)
                .ok_or_else(|| self.syntax_at(start))?
        } else if !negative {
            Number::from(
                token
                    .parse::<u64>()
                    .map_err(|_| JsonTextError::IntegerRange)?,
            )
        } else {
            match token
                .parse::<i64>()
                .map_err(|_| JsonTextError::IntegerRange)?
            {
                // serde_json reads `-0` as the float negative zero.
                0 => Number::from_f64(-0.0).ok_or_else(|| self.syntax_at(start))?,
                n => Number::from(n),
            }
        };
        Ok(Value::Number(number))
    }

    fn digits(&mut self) {
        while let [b'0'..=b'9', tail @ ..] = self.rest {
            self.rest = tail;
        }
    }

    /// At least one digit.
    fn some_digits(&mut self) -> Result<(), JsonTextError> {
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(self.syntax());
        }
        self.digits();
        Ok(())
    }
}

/// Push onto `items`, wiping the old buffer when it is replaced by a larger
/// one: the values it held were moved, but their bytes (a number, the
/// pointer and length of a string) stay in the freed block otherwise.
fn push_wiping(items: &mut Vec<Value>, value: Value) {
    // Full when there is no spare capacity; asked of the buffer rather
    // than compared, so a mutation of the test cannot make every push grow
    // it (and wipe ever larger buffers) instead of failing.
    if items.spare_capacity_mut().is_empty() {
        let mut grown = Vec::with_capacity(items.capacity().saturating_mul(2).max(4));
        grown.append(items);
        items.spare_capacity_mut().zeroize();
        *items = grown;
    }
    items.push(value);
}

#[cfg(test)]
mod tests;
