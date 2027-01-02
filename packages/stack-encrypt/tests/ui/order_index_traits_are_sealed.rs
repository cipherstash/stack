//! Only stack-encrypt implements the traits that say what an order index
//! and its query take, and the nullness of a plaintext. Each of them has a
//! sealed supertrait. The supertrait of a trait with a parameter is over
//! that parameter too. So code outside the crate cannot implement one, even
//! with a type of its own as the parameter.

use stack_encrypt::encrypt::operations::{OrderValueOf, TakesQuery};
use stack_encrypt::encrypt::{IndexPlaintext, Nullness, OrderIndex, TakesValue};
use stack_encrypt::output::Term;
use stack_encrypt::Ore;

struct Mine;

// A `u32` that an order index over `Mine` takes.
impl OrderValueOf<Mine> for u32 {}

// A query of an order index over `u32` that takes a `Mine`.
impl TakesQuery<Mine, u32> for OrderIndex<Ore, u32> {
    type Value = u32;
    type Via = Ore;

    fn via(&self) -> &Ore {
        unimplemented!()
    }

    fn into_value(_: Mine) -> u32 {
        0
    }
}

// An order index over `u32` that takes a `Mine` as its value.
impl TakesValue<Mine, u32> for OrderIndex<Ore, u32> {}

// An order index over `u32` under a plaintext of `Mine`.
impl IndexPlaintext<Mine> for OrderIndex<Ore, u32> {
    type Plaintext = u32;
}

// A nullness of a plaintext other than the two of the crate.
impl Nullness for Mine {
    type Item<TERM: Term> = TERM;

    fn item<TERM: Term>(term: Option<TERM>) -> Option<TERM> {
        term
    }
}

fn main() {}
