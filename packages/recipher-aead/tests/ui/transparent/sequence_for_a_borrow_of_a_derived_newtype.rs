//! The derive writes `Transparent` for a borrow of a newtype too. So a
//! hand-written impl of `EncryptSeq` for `&Tags` is a second impl. A
//! second impl does not compile, for `&Tags` as for `Tags`.

use recipher_aead::plaintext::{EncryptSeq, TakesSeq};
use recipher_aead::Encrypt;

#[derive(Encrypt)]
struct Tags(Vec<String>);

impl<'a> EncryptSeq for &'a Tags {
    fn visit_seq<S: TakesSeq>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self.0).visit_seq(sink)
    }
}

fn main() {}
