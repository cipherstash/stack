//! The order indexes of a declaration that must compile: each of text
//! beside the equality index, a function that names its queries in its
//! return type, the query of `op::Eq` through an order index of an
//! integer, and integer literals that take the type of the order index.
use stack_encrypt::context::{given, TenantId};
use stack_encrypt::encrypt::{
    ciphertext, equality, ope, ore, ore_block, record, sequence, Declaration as _,
    EncryptionDeclaration, Encrypts, Queries, RecordDeclaration as _,
};
use stack_encrypt::{op, segment, KeysetCipher};

/// A field with an ORE index of a `u32`. Its return type names the
/// queries of `op::Eq`, `op::Lt`, and `op::Between`, and what each takes.
fn age() -> impl EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
       + Encrypts<u32>
       + Queries<
    op::Eq,
    Query: EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
               + Encrypts<u32>,
> + Queries<
    op::Lt,
    Query: EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
               + Encrypts<u32>,
> + Queries<
    op::Between,
    Query: EncryptionDeclaration<GivenPartitions = (TenantId<u64>, ()), GivenBinds = (), GivenPaths = ()>
               + Encrypts<(u32, u32)>,
> + Clone {
    ciphertext()
        .index(ore::<u32>())
        .path(segment!("users"))
        .path(segment!("age"))
        .partition(given::<TenantId<u64>>())
}

fn calls<K: 'static>(keyset: &KeysetCipher<'_, K>) {
    let _ = age().encrypt(34u32, keyset);
    let _ = age().query::<op::Eq>().encrypt(34u32, keyset);
    let _ = age().query::<op::Lt>().encrypt(40u32, keyset);
    let _ = age().query::<op::Between>().encrypt((18u32, 65u32), keyset);

    // A literal with no suffix takes the type of the order index: each of
    // these is a `u32`. A value and a bound can be a reference too.
    let age = ciphertext().index(ore::<u32>()).path(segment!("age"));
    let _ = age.encrypt(40, keyset);
    let _ = age.query::<op::Lt>().encrypt(65, keyset);
    let _ = age.query::<op::Eq>().encrypt(65, keyset);
    let _ = age.query::<op::Between>().encrypt((18, 65), keyset);
    let low = 18u32;
    let _ = age.encrypt(&low, keyset);
    let _ = age.query::<op::Gte>().encrypt(&low, keyset);
    let _ = age.query::<op::Between>().encrypt((&low, &low), keyset);
    let _ = ore_block::<i64>().path(segment!("n")).encrypt(-7, keyset);
    let score = ciphertext().index(ope::<f64>()).path(segment!("score"));
    let _ = score.query::<op::Lt>().encrypt(2.5, keyset);

    // Each order index of an integer or a float answers `op::Eq`.
    let _ = ciphertext().index(ope::<i64>()).path(segment!("n")).query::<op::Eq>().encrypt(-7, keyset);
    let _ = score.query::<op::Eq>().encrypt(2.5, keyset);
    let _ = ciphertext().index(ore_block::<u16>()).path(segment!("n")).query::<op::Eq>().encrypt(7, keyset);

    // Each order index of text, after the equality index or before it.
    let _ = ciphertext().index(equality()).index(ope::<String>()).path(segment!("n"));
    let _ = ciphertext().index(ore_block::<String>()).index(equality()).path(segment!("n"));

    // Text, a float, and a reference to text.
    let name = ciphertext().index(ore_block::<String>()).path(segment!("name"));
    let _ = name.encrypt(String::from("Ada"), keyset);
    let _ = name.query::<op::Gte>().encrypt("Ad", keyset);
    let _ = name.query::<op::Between>().encrypt(("Ada", "Bob"), keyset);
    let _ = ciphertext().index(ope::<f64>()).path(segment!("score")).encrypt(1.5f64, keyset);

    // Text read in place from a local `String`, so the reference is not
    // `'static`: a value and each bound of a query.
    let local = String::from("Ada");
    let _ = name.encrypt(local.as_str(), keyset);
    let _ = name.query::<op::Lt>().encrypt(local.as_str(), keyset);
    let _ = name.query::<op::Between>().encrypt((local.as_str(), local.as_str()), keyset);
    let _ = name.encrypt(&local, keyset);
    let _ = name.query::<op::Lt>().encrypt(&local, keyset);

    // A term alone, a field of a record, and the element of a sequence.
    let _ = ore::<u32>().path(segment!("age")).encrypt(34u32, keyset);
    let _ = record()
        .path(segment!("users"))
        .field("age", ciphertext().index(ore::<u32>()).path(segment!("age")));
    let _ = sequence().each(ciphertext().index(ope::<u32>()).path(segment!("ages")));
}

fn main() {}
