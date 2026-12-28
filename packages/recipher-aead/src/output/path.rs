//! The labelled path of an output, and the rule of one path segment.
//!
//! A path is the labelled segments that a declaration states, such as
//! `users` and `email`. The path is part of the encryption context. It is
//! stored in the clear beside the ciphertext. Each segment follows one
//! rule, and [`SegmentError::for_text`] is that rule.

use std::borrow::Cow;

/// The labelled path segments that a declaration states, such as `users`
/// and `email`.
///
/// A path is part of the encryption context. It is stored in the clear
/// beside the ciphertext. Each segment follows the rule of a
/// [`PathSegment`], so a `Path` never has a segment that breaks it. A path
/// can have no segment: a value with no labelled segment has an empty path.
///
/// There are two ways to make one:
///
/// - [`Path::from_segments`] takes segments that are already checked, such
///   as segments made with [`PathSegment::from_static`] when the program
///   compiles.
/// - [`Path::from_texts`] checks text that the program reads when it runs,
///   such as a path read back from a stored value.
///
/// ```
/// use recipher_aead::output::{Path, PathSegment};
///
/// const USERS: PathSegment = PathSegment::from_static("users");
/// const EMAIL: PathSegment = PathSegment::from_static("email");
///
/// let stated = Path::from_segments(vec![USERS, EMAIL]);
///
/// // The same path, read back from its text.
/// let stored: Vec<String> = stated.segments().iter().map(|segment| segment.as_str().to_owned()).collect();
/// let read = Path::from_texts(stored).expect("each stored segment follows the rule");
/// assert_eq!(read, stated, "the path should read back from its text unchanged");
///
/// // Text that breaks the rule is refused, with the index of the segment.
/// let refused = Path::from_texts(["users", "email "]).expect_err("a segment ends with a space");
/// assert_eq!(refused.index(), 1, "the second segment should be refused");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Path {
    segments: Vec<PathSegment>,
}

impl Path {
    /// Returns a path with no segment.
    pub const fn empty() -> Self {
        Self {
            segments: Vec::new(),
        }
    }

    /// Returns the path of these segments, outermost first.
    ///
    /// Each segment is already checked, so this cannot fail.
    pub fn from_segments(segments: Vec<PathSegment>) -> Self {
        Self { segments }
    }

    /// Returns the path of these texts, outermost first, when each text
    /// follows the rule of a [`PathSegment`].
    ///
    /// Use it for text that the program reads when it runs, such as a path
    /// read back from a stored value.
    ///
    /// # Errors
    ///
    /// Returns a [`PathError`] for the first text that breaks the rule. It
    /// says the index of that text and the rule that it breaks.
    pub fn from_texts<TEXTS>(texts: TEXTS) -> Result<Self, PathError>
    where
        TEXTS: IntoIterator,
        TEXTS::Item: Into<Cow<'static, str>>,
    {
        texts
            .into_iter()
            .enumerate()
            .map(|(index, text)| {
                PathSegment::from_text(text).map_err(|why| PathError { index, why })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self::from_segments)
    }

    /// Returns the segments of this path, outermost first.
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    /// Returns the segments of this path, owned, outermost first.
    pub fn into_segments(self) -> Vec<PathSegment> {
        self.segments
    }

    /// Returns `true` when this path has no segment.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

/// One segment of a [`Path`], such as `users` or `first name`.
///
/// The text of a segment:
///
/// - is not empty;
/// - has no control character, such as a NUL byte, a tab, or a newline;
/// - does not begin or end with whitespace.
///
/// Any other text is a segment. A space inside it is allowed. So
/// `first name`, `2fa_secret`, `a/b`, and `users (old)` are each one
/// segment.
///
/// A segment often ends up as the name of a table or a column. PostgreSQL
/// refuses a NUL byte in a name. And `"email "` looks like `"email"`, but
/// the two are different contexts: a value encrypted under one does not
/// decrypt under the other. So both are refused.
///
/// ```
/// use recipher_aead::output::{PathSegment, SegmentError};
///
/// const NAME: PathSegment = PathSegment::from_static("first name");
/// assert_eq!(NAME, "first name", "a space inside a segment should be allowed");
///
/// let read = PathSegment::from_text(String::from("email"));
/// assert_eq!(read.as_ref().map(PathSegment::as_str), Ok("email"), "text that follows the rule should be a segment");
///
/// let refused = PathSegment::from_text("email ");
/// assert_eq!(refused, Err(SegmentError::LeadingOrTrailingWhitespace), "a trailing space should be refused");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathSegment(Cow<'static, str>);

impl PathSegment {
    /// Returns the segment of a string literal, and checks the literal when
    /// the program compiles.
    ///
    /// Call it in a `const` item or a `const` block. There, a literal that
    /// breaks the rule does not compile. For text that the program reads
    /// when it runs, use [`PathSegment::from_text`].
    ///
    /// ```compile_fail
    /// use recipher_aead::output::PathSegment;
    ///
    /// const EMAIL: PathSegment = PathSegment::from_static("email ");
    /// ```
    ///
    /// # Panics
    ///
    /// Panics when `text` breaks the rule of a segment. In a `const` item or
    /// block, the panic is a compile error.
    #[track_caller]
    pub const fn from_static(text: &'static str) -> Self {
        match SegmentError::for_text(text) {
            None => Self(Cow::Borrowed(text)),
            Some(SegmentError::Empty) => panic!("a path segment is empty"),
            Some(SegmentError::ControlCharacter) => panic!(
                "a path segment has a control character, such as a NUL byte, a tab, or a newline"
            ),
            Some(SegmentError::LeadingOrTrailingWhitespace) => {
                panic!("a path segment begins or ends with whitespace")
            }
        }
    }

    /// Returns the segment of `text`, when `text` follows the rule of a
    /// segment.
    ///
    /// Use it for text that the program reads when it runs, such as a
    /// segment read back from a stored value.
    ///
    /// # Errors
    ///
    /// Returns the [`SegmentError`] of the rule that `text` breaks.
    pub fn from_text(text: impl Into<Cow<'static, str>>) -> Result<Self, SegmentError> {
        let text = text.into();
        match SegmentError::for_text(&text) {
            None => Ok(Self(text)),
            Some(why) => Err(why),
        }
    }

    /// Returns the text of this segment.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PathSegment {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for PathSegment {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for PathSegment {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Why text is not a path segment.
///
/// A segment names data, such as a table or a column. So a segment is
/// refused when it could not be such a name, or when it looks like another
/// segment. The message names the rule that the text breaks. It does not
/// quote the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    /// The segment is empty.
    #[error("a path segment is empty")]
    Empty,
    /// The segment has a control character, such as a NUL byte, a tab, or a
    /// newline.
    #[error("a path segment has a control character, such as a NUL byte, a tab, or a newline")]
    ControlCharacter,
    /// The segment begins or ends with whitespace, such as a space.
    #[error("a path segment begins or ends with whitespace")]
    LeadingOrTrailingWhitespace,
}

impl SegmentError {
    /// Returns the rule that `text` breaks as a path segment, or `None`
    /// when `text` is a segment.
    ///
    /// This is the one copy of the rule. A `const` item or block can call
    /// it, so a macro can refuse a literal when the program compiles. A
    /// control character is reported before whitespace at the start or the
    /// end.
    ///
    /// ```
    /// use recipher_aead::output::SegmentError;
    ///
    /// const REFUSED: Option<SegmentError> = SegmentError::for_text("users\0");
    /// assert_eq!(REFUSED, Some(SegmentError::ControlCharacter), "a NUL byte should be refused");
    /// assert_eq!(SegmentError::for_text("users"), None, "a plain name should be a segment");
    /// ```
    pub const fn for_text(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Some(Self::Empty);
        }
        let mut at = 0;
        let mut starts_with_whitespace = false;
        let mut last = ' ';
        while at < bytes.len() {
            let (found, length) = Self::char_at(bytes, at);
            if Self::is_control(found) {
                return Some(Self::ControlCharacter);
            }
            if at == 0 {
                starts_with_whitespace = found.is_whitespace();
            }
            last = found;
            at += length;
        }
        if starts_with_whitespace || last.is_whitespace() {
            Some(Self::LeadingOrTrailingWhitespace)
        } else {
            None
        }
    }

    /// Returns the character that starts at the byte `at` of the UTF-8 text
    /// `bytes`, and its length in bytes.
    ///
    /// `str::chars` cannot be called in a `const fn`, so the rule decodes
    /// the text itself. The bytes come from a `&str`, so they are valid
    /// UTF-8. The caller gives the start of a character as `at`.
    const fn char_at(bytes: &[u8], at: usize) -> (char, usize) {
        // The bits of a character are spread over its bytes with no
        // overlap, so adding them puts each in its place.
        let first = bytes[at] as u32;
        let (code, length) = if first <= 0x7F {
            (first, 1)
        } else if first <= 0xDF {
            (((first & 0x1F) << 6) + Self::bits_at(bytes, at + 1), 2)
        } else if first <= 0xEF {
            (
                ((first & 0x0F) << 12)
                    + (Self::bits_at(bytes, at + 1) << 6)
                    + Self::bits_at(bytes, at + 2),
                3,
            )
        } else {
            (
                ((first & 0x07) << 18)
                    + (Self::bits_at(bytes, at + 1) << 12)
                    + (Self::bits_at(bytes, at + 2) << 6)
                    + Self::bits_at(bytes, at + 3),
                4,
            )
        };
        match char::from_u32(code) {
            Some(found) => (found, length),
            // Valid UTF-8 decodes to a valid character, so this branch
            // cannot be reached. The replacement character is neither a
            // control character nor whitespace.
            None => (char::REPLACEMENT_CHARACTER, length),
        }
    }

    /// Returns `true` for a control character, as `char::is_control` does.
    ///
    /// `char::is_control` cannot be called in a `const fn`. A control
    /// character is one of the Unicode category `Cc`, and Unicode never
    /// changes that category. A test compares the two for every character.
    const fn is_control(found: char) -> bool {
        matches!(found as u32, 0x00..=0x1F | 0x7F..=0x9F)
    }

    /// Returns the six bits of the UTF-8 continuation byte at `at`.
    const fn bits_at(bytes: &[u8], at: usize) -> u32 {
        (bytes[at] as u32) & 0x3F
    }
}

/// Why a list of texts is not a [`Path`]: the index of the first refused
/// text, and the rule of a segment that it breaks.
///
/// The message names the rule and the index, never the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("segment {index} of the path is refused: {why}")]
pub struct PathError {
    index: usize,
    #[source]
    why: SegmentError,
}

impl PathError {
    /// Returns the index of the refused text in the list, counting from
    /// zero.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Returns the rule that the refused text breaks.
    pub fn why(&self) -> SegmentError {
        self.why
    }
}

#[cfg(test)]
mod tests {
    use super::SegmentError;

    mod given_the_utf8_of_a_character {
        use super::*;

        #[test]
        fn the_rule_decodes_it_as_str_chars_does() {
            let mut utf8 = [0; 4];
            for found in (0..=0x10FFFF).filter_map(char::from_u32) {
                let bytes = found.encode_utf8(&mut utf8).as_bytes();
                assert_eq!(
                    SegmentError::char_at(bytes, 0),
                    (found, found.len_utf8()),
                    "U+{:04X} should decode to itself and its length",
                    found as u32
                );
            }
        }
    }
}
