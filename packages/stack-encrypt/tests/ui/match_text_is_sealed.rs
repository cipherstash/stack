//! Only stack-encrypt implements `MatchText`, the text that the match index
//! takes. Its supertrait is sealed. So code outside the crate cannot make a
//! type of its own into text for the index.

use stack_encrypt::encrypt::operations::MatchText;

#[derive(stack_encrypt::Encrypt)]
struct Name(String);

impl MatchText for Name {
    fn into_text(self) -> String {
        self.0
    }
}

fn main() {}
