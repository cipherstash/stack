//! What `segment!` refuses:
//!
//! - an empty segment;
//! - a segment with a control character;
//! - a segment that begins or ends with whitespace;
//! - a value that is not a string literal.
//!
//! Any other text is a segment.
//! `tests/ui/pass/path_segments.rs` has the segments that compile.
use stack_encrypt::segment;

fn main() {
    // An empty segment names no data.
    let _ = segment!("");

    // A NUL byte is never part of a PostgreSQL name.
    let _ = segment!("users\0");

    // A tab is a control character.
    let _ = segment!("first\tname");

    // `" email"` and `"email "` look like `"email"`, but each is another
    // context.
    let _ = segment!(" email");
    let _ = segment!("email ");

    // A segment is a string literal, so the text is known when the
    // program compiles.
    let name = "users";
    let _ = segment!(name);

    // A number is not text.
    let _ = segment!(42);
}
