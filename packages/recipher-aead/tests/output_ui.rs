//! Compile-fail tests of the typed output in `recipher_aead::output`.
//!
//! A caller finds a label or a term by its type, and the compiler finds
//! the item. So two mistakes do not compile: a list with two items of the
//! type, and a list with none. These tests pin the messages.
//!
//! Regenerate the expected output with `TRYBUILD=overwrite cargo test -p
//! recipher-aead --test output_ui` after an intentional change.

// `trybuild` starts rustc and reads the filesystem. Neither can run inside
// Miri.
#[cfg(not(miri))]
#[test]
fn a_lookup_by_type_needs_one_item_of_the_type() {
    let tests = trybuild::TestCases::new();
    tests.compile_fail("tests/ui/output/*.rs");
}
