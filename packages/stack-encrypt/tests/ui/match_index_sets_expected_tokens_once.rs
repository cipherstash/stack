//! A match index has one number of expected tokens. So
//! `with_expected_tokens` is called once. A second call does not compile,
//! whatever is called between the two.
use stack_encrypt::encrypt::matching;
use stack_encrypt::index::Tokenizer;

fn main() {
    // Two numbers.
    let _ = matching().with_expected_tokens(20).with_expected_tokens(200);

    // Two numbers, with another option between them.
    let _ = matching()
        .with_expected_tokens(20)
        .with_tokenizer(Tokenizer::Standard)
        .with_expected_tokens(20);
}
