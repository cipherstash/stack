//! An order index of every type except text answers `op::Eq`: two values
//! have equal terms exactly when they have equal equality terms. So the
//! equality index beside it is a second index for `op::Eq`, and does not
//! compile, in either order. That holds for a float, a timestamp, and a
//! decimal too. The error names the type of the order index, and says to
//! remove `equality()`.
use stack_encrypt::context::{TenantId, UniqueId};
use stack_encrypt::encrypt::{ciphertext, equality, ope, ore, ore_block, Declaration as _};
use stack_encrypt::segment;
use stack_encrypt::value::{Date, Decimal, Timestamp};

fn main() {
    // The equality index first.
    let _ = ciphertext().index(equality()).index(ore::<u32>());

    // The order index first.
    let _ = ciphertext().index(ore::<u32>()).index(equality());

    // A float: `-0.0` and `0.0` tie in both indexes.
    let _ = ciphertext().index(equality()).index(ore::<f64>());

    // A timestamp, after the order index.
    let _ = ciphertext().index(ope::<Timestamp>()).index(equality());

    // A decimal: `1.5` and `1.50` tie in both indexes.
    let _ = ciphertext().index(equality()).index(ore_block::<Decimal>());

    // An order index of a date, with a path, a partition, and a bind after
    // the indexes.
    let _ = ciphertext()
        .index(ope::<Date>())
        .index(equality())
        .path(segment!("users"))
        .path(segment!("joined"))
        .partition(TenantId(7u64))
        .bind(UniqueId(1));
}
