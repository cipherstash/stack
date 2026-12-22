//! Each use of the match index here must compile. The index is beside the
//! equality index and an order index. A function names its query in its
//! return type. Text is given in each form. The index is on a field of a
//! record and on the elements of a sequence, where a value can be null.
//! The index is `Clone` and not `Copy`, so each call but the last clones
//! its declaration.
use stack_encrypt::context::{given, TenantId};
use stack_encrypt::encrypt::{
    ciphertext, downcase, equality, matching, ore, record, sequence, short_words,
    Declaration as _, EncryptionDeclaration, Encrypts, Queries, RecordDeclaration as _,
};
use stack_encrypt::index::Tokenizer;
use stack_encrypt::{op, segment, KeysetCipher};

/// A field with the equality index, an order index, and the match index.
/// The return type names the query of `op::Matches`, and what it takes.
fn name() -> impl EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
       + Encrypts<String>
       + Queries<
    op::Matches,
    Query: EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
               + Encrypts<String>,
> + Queries<op::Eq>
       + Queries<op::Lt>
       + Clone {
    ciphertext()
        .index(equality())
        .index(ore::<String>())
        .index(matching())
        .path(segment!("users"))
        .path(segment!("name"))
        .partition(given::<TenantId<u64>>())
}

#[derive(stack_encrypt::Encrypt)]
struct User {
    name: Option<String>,
}

fn calls<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let _ = name().encrypt(String::from("Ada Lovelace"), keyset);
    let _ = name()
        .query::<op::Matches>()
        .encrypt(String::from("lovelace"), keyset);

    // Stored and queried text, by value and by reference.
    let text = String::from("Ada Lovelace");
    let named = ciphertext().index(matching()).path(segment!("name"));
    let _ = named.clone().encrypt(text.as_str(), keyset);
    let _ = named.clone().encrypt(&text, keyset);
    let _ = named.clone().query::<op::Matches>().encrypt("lovelace", keyset);
    let _ = named.clone().query::<op::Matches>().encrypt(&text, keyset);
    let _ = named.query::<op::Matches>().encrypt(text, keyset);

    // Every option, and a term alone.
    let short = ciphertext()
        .index(
            matching()
                .with_tokenizer(Tokenizer::Ngram { length: 4 })
                .with_filter(downcase())
                .with_filter(short_words())
                .with_bloom_filter(6, 2048)
                .with_expected_tokens(20),
        )
        .path(segment!("name"));
    let _ = short.clone().encrypt("Ng", keyset);
    let _ = short
        .query::<op::Matches>()
        .encrypt("Ng", keyset)
        .with_result_verifier();
    let _ = matching().path(segment!("name")).encrypt("Ada", keyset);

    // A nullable field of a record, and nullable elements of a sequence.
    let users = record()
        .path(segment!("users"))
        .field("name", ciphertext().index(matching()).path(segment!("name")));
    let _ = users.encrypt(User { name: None }, keyset);
    let tags = sequence().each(ciphertext().index(matching()).path(segment!("tags")));
    let _ = tags.encrypt(vec![Some("red wine"), None], keyset);
}

fn main() {}
