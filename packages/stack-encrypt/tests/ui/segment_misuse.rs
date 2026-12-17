//! What `segment!` refuses: an empty segment, and a value that is not a
//! string literal. Any other text is a segment.
//! `tests/ui/pass/path_segments.rs` has the segments that compile.
use stack_encrypt::segment;

fn main() {
    // An empty segment names no data.
    let _ = segment!("");

    // A segment is a string literal, so the text is known when the
    // program compiles.
    let name = "users";
    let _ = segment!(name);

    // A number is not text.
    let _ = segment!(42);
}
