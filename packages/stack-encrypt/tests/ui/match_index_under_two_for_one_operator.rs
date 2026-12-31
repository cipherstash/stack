//! A declaration takes one match index, whatever its options. A match index
//! under the options of a type is a match index too.
use stack_encrypt::encrypt::{ciphertext, matching, Declaration as _};
use stack_encrypt::index::{DefaultMatch, MatchConfig, MatchOptions};

/// The options of `matching()`: 3-grams with no token filter.
struct NoFilter;

impl MatchConfig for NoFilter {
    fn options() -> MatchOptions {
        MatchOptions {
            downcase: false,
            ..MatchOptions::default()
        }
    }
}

fn main() {
    // `matching()`, then the same options named by a type.
    let _ = ciphertext()
        .index(matching())
        .index(matching().under::<NoFilter>());

    // The options of a type, then `matching()`.
    let _ = ciphertext()
        .index(matching().under::<NoFilter>())
        .index(matching());

    // The options of two types.
    let _ = ciphertext()
        .index(matching().under::<NoFilter>())
        .index(matching().under::<DefaultMatch>());
}
