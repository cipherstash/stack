//! Only stack-encrypt implements the traits that say what an order index
//! and its query take. Each of them has a sealed supertrait. The parameter
//! of the supertrait holds the parameter of the trait. So code outside the
//! crate cannot implement one, even with a type of its own as the
//! parameter.

use stack_encrypt::encrypt::operations::{OrderValueOf, TakesQuery};
use stack_encrypt::encrypt::OrderIndex;
use stack_encrypt::Ore;

struct Mine;

// A `u32` that an order index over `Mine` takes.
impl OrderValueOf<Mine> for u32 {}

// A query of an order index over `u32` that takes a `Mine`.
impl TakesQuery<Mine> for OrderIndex<Ore, u32> {
    type Value = u32;
    type Via = Ore;

    fn via(&self) -> &Ore {
        unimplemented!()
    }

    fn into_value(_: Mine) -> u32 {
        0
    }
}

fn main() {}
