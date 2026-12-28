//! Compile-fail tests of the typed output in `recipher_aead::output`.
//!
//! A caller finds a label or a term by its type, and the compiler finds
//! the item. So two mistakes do not compile: a list with two items of the
//! type, and a list with none. A path segment made from a literal in a
//! `const` item does not compile when the literal breaks the rule of a
//! segment. These tests pin the messages.
//!
//! Regenerate the expected output with `TRYBUILD=overwrite cargo test -p
//! recipher-aead --test output_ui` after an intentional change.

// `trybuild` starts rustc and reads the filesystem. Neither can run inside
// Miri.
#[cfg(not(miri))]
#[test]
fn an_output_that_breaks_a_rule_does_not_compile() {
    let tests = trybuild::TestCases::new();
    tests.compile_fail("tests/ui/output/*.rs");
}
