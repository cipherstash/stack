//! A match index has one tokenizer. So `with_tokenizer` is called once. A
//! second call does not compile, whatever is called between the two.
use stack_encrypt::encrypt::{downcase, matching};
use stack_encrypt::index::Tokenizer;

fn main() {
    // Two tokenizers.
    let _ = matching()
        .with_tokenizer(Tokenizer::Standard)
        .with_tokenizer(Tokenizer::Ngram { length: 4 });

    // Two tokenizers, with another option between them.
    let _ = matching()
        .with_tokenizer(Tokenizer::Standard)
        .with_filter(downcase())
        .with_tokenizer(Tokenizer::Standard);
}
