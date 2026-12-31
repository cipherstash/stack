//! A match index has one Bloom filter. So `with_bloom_filter` is called
//! once. A second call does not compile, whatever is called between the
//! two.
use stack_encrypt::encrypt::matching;

fn main() {
    // Two Bloom filters.
    let _ = matching().with_bloom_filter(6, 1024).with_bloom_filter(3, 256);

    // Two Bloom filters, with another option between them.
    let _ = matching()
        .with_bloom_filter(6, 1024)
        .with_expected_tokens(20)
        .with_bloom_filter(6, 1024);
}
