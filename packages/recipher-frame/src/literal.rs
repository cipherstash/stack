//! [`frame!`](crate::frame!), and the functions that its expansion calls.
//!
//! The macro writes with the [`FrameWriter`] that every other source uses.
//! So it writes only a frame that [`Frame::parse`](crate::Frame::parse)
//! accepts.

use recipher_aead::frame::FrameWriteError;
use recipher_aead::plaintext::{
    Encrypt, Int, Logical, MapSink, Physical, SeqSink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};
pub use vitaminc_protected::Buffer;

use crate::{FrameWriter, OwnedFrame};

type Writer<'o> = FrameWriter<'o>;
type List<'o> = <Writer<'o> as TakesSeq>::Seq;
type Map<'o> = <Writer<'o> as TakesMap>::Map;

/// Writes a frame from a literal, as `json!` writes a JSON value.
///
/// The macro is for tests. A language SDK sends frames, and a test that uses
/// `frame!` shows that its input is one. The result is an [`OwnedFrame`].
///
/// ```
/// use recipher_frame::frame;
///
/// let id = 42u64;
/// let person = frame!({
///     "id": id,
///     "name": "Ada",
///     "age": 36u8,
///     "height": 1.7f64,
///     "admin": true,
///     "manager": null,
///     "tags": ["a", "b"],
///     "key": b"\x00\xff",
/// });
///
/// // Borrow the frame, or its bytes.
/// assert_eq!(person.frame().kind(), Some(recipher_aead::ValueKind::Object));
/// assert_eq!(frame!(7i16).frame().as_bytes(), [0x0e, 7, 0]);
/// ```
///
/// # Syntax
///
/// | Form | What it writes |
/// |---|---|
/// | `null` | A null |
/// | `undefined` | The `undefined` of JavaScript |
/// | `[a, b]` | A list |
/// | `{ "key": a, (key): b }` | A map. A key is text, or an expression in parentheses that gives text |
/// | `passthrough(a)` | A value that is carried in the clear |
/// | `logical(ty, a)` | An integer or bytes `a`, under the [`Logical`] type `ty` |
/// | Any other expression | The value of the expression |
///
/// A value in a list, a map, or a `passthrough` can have any of these
/// forms.
///
/// An expression can be a `u8`, or any type that implements [`Encrypt`].
/// Those types include each other fixed-width integer, `f32`, `f64`,
/// `bool`, text, and bytes. An [`OwnedFrame`] is one too, so a frame can go
/// inside another frame. A date, a decimal, or a uuid type needs the feature
/// `jiff`, `rust_decimal`, or `uuid` of `recipher-aead`.
///
/// The `a` in `logical(ty, a)` can have these types, or be a borrow of one:
///
/// - `i8`, `i16`, `i32`, `i64`, `i128`, `u8`, `u16`, `u32`, `u64`, or `u128`.
/// - `[u8; N]`, `Vec<u8>`, or a borrowed `[u8]`.
///
/// ```
/// use recipher_aead::plaintext::{Logical, TimeUnit};
/// use recipher_frame::frame;
///
/// let address = frame!({ "city": "Sydney" });
/// let person = frame!({
///     "address": &address,
///     "born": logical(Logical::Date, 20_000i32),
///     "seen": logical(Logical::Timestamp(TimeUnit::Millis), 1_700_000_000_000i64),
///     "balance": logical(Logical::Decimal { scale: 2 }, 1_050i64),
///     "row": passthrough({ "id": 7u32 }),
/// });
///
/// assert!(person.frame().has_passthrough());
/// ```
///
/// # A number has its type
///
/// A frame keeps the width of each integer and each float. So a number in
/// the macro must have its type, such as `42u64`. A number with no type does
/// not compile:
///
/// ```compile_fail
/// recipher_frame::frame!({ "id": 42 });
/// ```
///
/// The check reads the number at the start of an expression. The number can
/// be after a `-`, `&`, `*`, `!`, or an opening bracket. The number can also
/// be in `Some(..)`, or the first element of a `vec!` or an array. So
/// `Some(42)` and `vec![1, 2]` do not compile. Write `Some(42u64)` and
/// `vec![1u16, 2]`.
///
/// All the elements of a `vec!` or an array have one type, so the check reads
/// only the first.
///
/// A number in any other place is not checked. Rust gives that number its
/// type. The type can be `i32`. The places are:
///
/// - A variable, such as `id` after `let id = 42;`.
/// - An argument of any other function, such as `Option::Some(42)` or
///   `std::cmp::max(1, 2)`.
/// - After the start of an expression, such as the `1` in `x + 1`.
/// - After the first element of a `vec!` or an array, such as
///   `vec![None, Some(42)]`.
/// - In an `if` or a `match`.
///
/// # Bytes
///
/// Square brackets always write a list. So `[1u8, 2u8]` is a list of two
/// integers. Write bytes as `b"\x01\x02"`, as `&[1u8, 2u8]`, or as a variable
/// that is a `Vec<u8>` or a `&[u8]`.
///
/// # Panics
///
/// The macro panics when the value has no frame. The cases are:
///
/// - A map has the same key two times.
/// - A value is not valid for its logical type.
/// - The value is nested deeper than [`MAX_DEPTH`](crate::MAX_DEPTH).
/// - The [`Encrypt`] of a value gives an error.
///
/// To test a frame that is not well formed, write its bytes by hand.
#[macro_export]
#[cfg_attr(docsrs, doc(cfg(feature = "test-support")))]
macro_rules! frame {
    // `@children`: each child of the open list or map `$open`.
    (@children $open:ident list;) => {};
    (@children $open:ident list; $($rest:tt)+) => {
        $crate::frame!(@child $open list ($crate::__private::element(&mut $open)); $($rest)+)
    };
    (@children $open:ident map;) => {};
    (@children $open:ident map; ($key:expr) : $($rest:tt)+) => {
        $crate::frame!(@child $open map ($crate::__private::entry(&mut $open, &$key)); $($rest)+)
    };
    (@children $open:ident map; $key:literal : $($rest:tt)+) => {
        $crate::frame!(@child $open map ($crate::__private::entry(&mut $open, $key)); $($rest)+)
    };

    // `@child`: the value up to the next comma, then the children after it.
    // A value is one token tree, or a word and its group, or an expression.
    (@child $open:ident $kind:ident $sink:tt; $value:tt $(, $($rest:tt)*)?) => {
        $crate::frame!(@write $sink $value);
        $crate::frame!(@children $open $kind; $($($rest)*)?);
    };
    (@child $open:ident $kind:ident $sink:tt; $word:ident $group:tt $(, $($rest:tt)*)?) => {
        $crate::frame!(@write $sink $word $group);
        $crate::frame!(@children $open $kind; $($($rest)*)?);
    };
    (@child $open:ident $kind:ident $sink:tt; $value:expr $(, $($rest:tt)*)?) => {
        $crate::frame!(@write $sink $value);
        $crate::frame!(@children $open $kind; $($($rest)*)?);
    };

    // `@write`: one value into the writer `$sink`.
    (@write $sink:tt null) => {
        $crate::__private::null($sink)
    };
    (@write $sink:tt undefined) => {
        $crate::__private::undefined($sink)
    };
    (@write $sink:tt [ $($items:tt)* ]) => {{
        #[allow(unused_mut)]
        let mut list = $crate::__private::list($sink);
        $crate::frame!(@children list list; $($items)*);
        $crate::__private::end_list(list);
    }};
    (@write $sink:tt { $($entries:tt)* }) => {{
        #[allow(unused_mut)]
        let mut map = $crate::__private::map($sink);
        $crate::frame!(@children map map; $($entries)*);
        $crate::__private::end_map(map);
    }};
    (@write $sink:tt passthrough ( $($value:tt)+ )) => {
        $crate::frame!(@write ($crate::__private::passthrough($sink)) $($value)+)
    };
    (@write $sink:tt logical ( $ty:expr, $value:expr $(,)? )) => {{
        $crate::frame!(@typed $value);
        $crate::__private::logical($sink, $ty, $value);
    }};
    (@write $sink:tt $value:expr) => {{
        $crate::frame!(@typed $value);
        $crate::__private::value($sink, $value);
    }};

    // `@typed`: refuse a number with no type when the code compiles.
    (@typed $value:expr) => {
        const _: () = ::core::assert!(
            $crate::__private::number_has_its_type(::core::stringify!($value)),
            "a number in `frame!` needs its type, such as `42u64` or `1.5f64`"
        );
    };

    // Tokens that no rule above takes.
    (@children $open:ident map; $($rest:tt)+) => {
        ::core::compile_error!(
            "an entry of a map in `frame!` is `\"key\": value` or `(key): value`"
        )
    };
    (@ $($rest:tt)*) => {
        ::core::compile_error!("`frame!` cannot read this value: is a comma missing?")
    };
    () => {
        ::core::compile_error!("`frame!` needs a value, such as `frame!(null)`")
    };

    ($($value:tt)+) => {{
        let mut buffer = $crate::__private::Buffer::new();
        $crate::frame!(@write ($crate::__private::writer(&mut buffer)) $($value)+);
        $crate::__private::finish(buffer)
    }};
}

/// The result of a write, or a panic at the line of the caller's `frame!`.
#[track_caller]
fn written<T>(result: Result<T, FrameWriteError>) -> T {
    match result {
        Ok(value) => value,
        Err(refused) => panic!("`frame!` cannot write this value: {refused}"),
    }
}

/// The writer of the root value.
pub fn writer(buffer: &mut Buffer) -> Writer<'_> {
    FrameWriter::new(buffer)
}

/// The finished frame.
#[track_caller]
pub fn finish(buffer: Buffer) -> OwnedFrame {
    written(OwnedFrame::from_buffer(buffer).map_err(|_| FrameWriteError::Unfinished))
}

/// Writes a null.
#[track_caller]
pub fn null(sink: Writer<'_>) {
    written(sink.null());
}

/// Writes the `undefined` of JavaScript.
#[track_caller]
pub fn undefined(sink: Writer<'_>) {
    written(sink.scalar(Some(Logical::Undefined), Physical::Null));
}

/// Opens a list.
#[track_caller]
pub fn list(sink: Writer<'_>) -> List<'_> {
    written(sink.seq(None))
}

/// The writer of the next element of a list.
#[track_caller]
pub fn element<'s>(list: &'s mut List<'_>) -> Writer<'s> {
    written(list.element())
}

/// Ends a list.
#[track_caller]
pub fn end_list(list: List<'_>) {
    written(list.end());
}

/// Opens a map.
#[track_caller]
pub fn map(sink: Writer<'_>) -> Map<'_> {
    written(sink.map(None))
}

/// The writer of the value under `key`.
#[track_caller]
pub fn entry<'s, Key>(map: &'s mut Map<'_>, key: &Key) -> Writer<'s>
where
    Key: AsRef<str> + ?Sized,
{
    written(map.entry(key.as_ref()))
}

/// Ends a map. A repeated key is refused here.
#[track_caller]
pub fn end_map(map: Map<'_>) {
    written(map.end());
}

/// The writer of a value that is carried in the clear.
#[track_caller]
pub fn passthrough(sink: Writer<'_>) -> Writer<'_> {
    written(sink.passthrough())
}

/// Writes `value` under the logical type `ty`.
#[track_caller]
pub fn logical<Value>(sink: Writer<'_>, ty: Logical, value: Value)
where
    Value: LogicalBody,
{
    written(sink.scalar(Some(ty), value.physical()));
}

/// Writes the value of an expression.
#[track_caller]
pub fn value<Value, How>(sink: Writer<'_>, value: Value)
where
    Value: FrameValue<How>,
{
    written(value.write(sink));
}

/// A value that an expression in `frame!` can have.
///
/// `How` says which impl applies. A `u8` is not an [`Encrypt`], so it has an
/// impl of its own. `How` lets that impl stand beside the one for every
/// `Encrypt`. The compiler infers it.
#[diagnostic::on_unimplemented(
    message = "`frame!` cannot write a `{Self}`",
    label = "this value has no frame",
    note = "`frame!` writes a `u8`, and each type that implements `recipher_aead::Encrypt`"
)]
pub trait FrameValue<How> {
    /// Writes the value.
    fn write(self, sink: Writer<'_>) -> Result<(), FrameWriteError>;
}

/// The [`FrameValue`] of an [`Encrypt`].
pub struct Source;

/// The [`FrameValue`] of a `u8`.
pub struct Byte;

impl<Value> FrameValue<Source> for Value
where
    Value: Encrypt,
{
    fn write(self, sink: Writer<'_>) -> Result<(), FrameWriteError> {
        self.visit(sink)
    }
}

impl FrameValue<Byte> for u8 {
    fn write(self, sink: Writer<'_>) -> Result<(), FrameWriteError> {
        sink.scalar(None, Physical::Int(Int::U8(self)))
    }
}

/// A value that can be under a logical type: an integer or bytes.
#[diagnostic::on_unimplemented(
    message = "`logical(..)` in `frame!` cannot write a `{Self}`",
    label = "not an integer or bytes",
    note = "a date, a timestamp, and a decimal are over an integer. A uuid is over 16 bytes"
)]
pub trait LogicalBody {
    /// The value without its logical type.
    fn physical(&self) -> Physical<'_>;
}

macro_rules! integer_bodies {
    ($($ty:ty),* $(,)?) => {
        $(
            impl LogicalBody for $ty {
                fn physical(&self) -> Physical<'_> {
                    Physical::Int((*self).into())
                }
            }
        )*
    };
}

integer_bodies!(i8, i16, i32, i64, i128, u8, u16, u32, u64, u128);

impl LogicalBody for [u8] {
    fn physical(&self) -> Physical<'_> {
        Physical::Bytes(self)
    }
}

impl<const N: usize> LogicalBody for [u8; N] {
    fn physical(&self) -> Physical<'_> {
        Physical::Bytes(self)
    }
}

impl LogicalBody for Vec<u8> {
    fn physical(&self) -> Physical<'_> {
        Physical::Bytes(self)
    }
}

impl<Value> LogicalBody for &Value
where
    Value: LogicalBody + ?Sized,
{
    fn physical(&self) -> Physical<'_> {
        (**self).physical()
    }
}

/// Whether the number at the start of an expression has a type suffix. An
/// expression that does not start with a number gives `true`.
///
/// The number can be after a sign, a borrow, an opening bracket, `Some(`, or
/// `vec!`. Inside a list or a map, `stringify!` writes `Some (` with a space.
///
/// The type system cannot answer this. `42` and `42i32` are both an `i32` to
/// a generic function.
pub const fn number_has_its_type(expression: &str) -> bool {
    let text = expression.as_bytes();
    let mut at = 0;
    loop {
        at += match text.split_at(at).1 {
            [b'S', b'o', b'm', b'e', b'(' | b' ', ..] => 5,
            [b'v', b'e', b'c', b'!', ..] => 4,
            [b'-' | b'!' | b'&' | b'*' | b'(' | b'[' | b'{', ..] => 1,
            [space, ..] if space.is_ascii_whitespace() => 1,
            _ => break,
        };
    }
    if at == text.len() || !text[at].is_ascii_digit() {
        return true;
    }
    let hex = matches!(text.split_at(at).1, [b'0', b'x', ..]);
    while at < text.len() {
        match text[at] {
            b'i' | b'u' => return true,
            // `f` is a digit of a hexadecimal number.
            b'f' if !hex => return true,
            // A method on the number, such as `1.min(2)`.
            b'.' if at + 1 < text.len() && text[at + 1].is_ascii_alphabetic() => return false,
            // The sign of an exponent, such as `1e-5f64`.
            b'-' | b'+' if !hex && matches!(text[at - 1], b'e' | b'E') => {}
            b'.' | b'_' => {}
            other if other.is_ascii_alphanumeric() => {}
            _ => return false,
        }
        at += 1;
    }
    false
}

/// The forms that `frame!` refuses when the code compiles. Each one has a
/// form beside it that compiles and differs only in the fault.
///
/// ```
/// recipher_frame::frame!(-7i16);
/// recipher_frame::frame!(1.5f64);
/// recipher_frame::frame!([1u8, 2u8]);
/// recipher_frame::frame!(passthrough(7u8));
/// recipher_frame::frame!({ "a": 7u8 });
/// recipher_frame::frame!("a");
/// use recipher_aead::plaintext::Logical;
/// recipher_frame::frame!(logical(Logical::Date, 7i32));
/// recipher_frame::frame!(logical(Logical::Date, &7i32));
/// recipher_frame::frame!(Some(7u8 as u16));
/// recipher_frame::frame!(Some(-7i16));
/// recipher_frame::frame!({ "a": Some(7u32) });
/// recipher_frame::frame!(vec![1u16, 2]);
/// recipher_frame::frame!(vec![1u16; 2]);
/// recipher_frame::frame!(&[1u8, 2]);
/// recipher_frame::frame!([1u16, 2].to_vec());
/// recipher_frame::frame!((7u16));
/// recipher_frame::frame!(Some(vec![1u16, 2]));
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(-7);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!((7));
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(Some(7));
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(Some(-7));
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!({ "a": Some(7) });
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!([Some(7)]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(vec![1, 2]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(vec![1; 2]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(&[1, 2]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!([1, 2].to_vec());
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(Some(vec![1, 2]));
/// ```
///
/// ```compile_fail
/// use recipher_aead::plaintext::Logical;
/// recipher_frame::frame!(logical(Logical::Date, &7));
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(1.5);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!([1u8, 2]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!(passthrough(7));
/// ```
///
/// ```compile_fail
/// use recipher_aead::plaintext::Logical;
/// recipher_frame::frame!(logical(Logical::Date, 7));
/// ```
///
/// A list with no comma, a key with no quotes, a key that is not text, and a
/// `char`:
///
/// ```compile_fail
/// recipher_frame::frame!([1u8 2u8]);
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!({ a: 7u8 });
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!({ 1u8: 7u8 });
/// ```
///
/// ```compile_fail
/// recipher_frame::frame!('a');
/// ```
#[cfg(doctest)]
pub struct RefusedForms;

#[cfg(test)]
mod tests;
