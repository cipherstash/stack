//! A list whose items can each have their own type, and the two macros that
//! write one.

/// The end of a list: a list with no items.
///
/// A list is a chain of [`HCons`] cells that ends in `HNil`. Write the type
/// of a list with [`HList!`](crate::output::HList) and its value with
/// [`list!`](macro@crate::output::list).
///
/// ```
/// use recipher_aead::output::{list, HList, HNil};
///
/// let empty: HList![] = list![];
/// assert_eq!(empty, HNil, "an empty list should be HNil");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HNil;

/// One item of a list, and the rest of the list after it.
///
/// `HCons(a, HCons(b, HNil))` is a list of two items. The type says the
/// type of each item, so `a` and `b` can be of different types.
///
/// ```
/// use recipher_aead::output::{list, HCons, HList, HNil};
///
/// let items: HList![u64, &str] = list![7, "seven"];
/// assert_eq!(items, HCons(7, HCons("seven", HNil)), "the macro should write the cells");
///
/// let HCons(number, HCons(text, HNil)) = items;
/// assert_eq!((number, text), (7, "seven"), "a list should take apart as a pattern");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HCons<HEAD, TAIL>(pub HEAD, pub TAIL);

/// The type of a list: `HList![A, B]` is `HCons<A, HCons<B, HNil>>`.
///
/// Use it through [`recipher_aead::output::HList`](crate::output::HList).
#[doc(hidden)]
#[macro_export]
macro_rules! __recipher_aead_output_list_type {
    () => { $crate::output::HNil };
    ($head:ty $(, $tail:ty)* $(,)?) => {
        $crate::output::HCons<$head, $crate::__recipher_aead_output_list_type![$($tail),*]>
    };
}

/// The value of a list: `list![a, b]` is `HCons(a, HCons(b, HNil))`.
///
/// Use it through [`recipher_aead::output::list`](macro@crate::output::list).
#[doc(hidden)]
#[macro_export]
macro_rules! __recipher_aead_output_list_value {
    () => { $crate::output::HNil };
    ($head:expr $(, $tail:expr)* $(,)?) => {
        $crate::output::HCons($head, $crate::__recipher_aead_output_list_value![$($tail),*])
    };
}

/// A list, and then the items of another list after its own.
///
/// Each item has its own type in the joined list.
///
/// ```
/// use recipher_aead::output::{list, Concat, HList};
///
/// let joined: HList![u64, &str, bool] = list![1].concat(list!["two", true]);
/// assert_eq!(joined, list![1, "two", true], "the items of this list should come first");
/// ```
pub trait Concat<RIGHT> {
    /// The list of the items of this list, then the items of `RIGHT`.
    type Output;

    /// Returns the items of this list, then the items of `right`.
    fn concat(self, right: RIGHT) -> Self::Output;
}

impl<RIGHT> Concat<RIGHT> for HNil {
    type Output = RIGHT;

    fn concat(self, right: RIGHT) -> RIGHT {
        right
    }
}

impl<HEAD, TAIL: Concat<RIGHT>, RIGHT> Concat<RIGHT> for HCons<HEAD, TAIL> {
    type Output = HCons<HEAD, TAIL::Output>;

    fn concat(self, right: RIGHT) -> Self::Output {
        HCons(self.0, self.1.concat(right))
    }
}

/// A list, and the same list with one more item at its end.
///
/// An engine that builds a list from the inside of a declaration out adds
/// each item at the end. The innermost item is then the first, so the list
/// is in the order of the declaration. [`Push::pop`] takes the last item
/// off again.
///
/// ```
/// use recipher_aead::output::{list, HList, Push};
///
/// let pushed: HList![u64, &str, bool] = list![1, "two"].push(true);
/// assert_eq!(pushed, list![1, "two", true], "the item should come last");
///
/// let (items, last) = <HList![u64, &str]>::pop(pushed);
/// assert_eq!(items, list![1, "two"], "pop should give the items before the last");
/// assert!(last, "pop should give the last item");
/// ```
pub trait Push<ITEM>: Sized {
    /// The list of the items of this list, then `ITEM`.
    type Output;

    /// Returns the items of this list, then `item`.
    fn push(self, item: ITEM) -> Self::Output;

    /// Returns the items of `pushed` before its last item, and its last
    /// item.
    fn pop(pushed: Self::Output) -> (Self, ITEM);
}

impl<ITEM> Push<ITEM> for HNil {
    type Output = HCons<ITEM, HNil>;

    fn push(self, item: ITEM) -> HCons<ITEM, HNil> {
        HCons(item, HNil)
    }

    fn pop(pushed: HCons<ITEM, HNil>) -> (HNil, ITEM) {
        let HCons(item, HNil) = pushed;
        (HNil, item)
    }
}

impl<HEAD, TAIL: Push<ITEM>, ITEM> Push<ITEM> for HCons<HEAD, TAIL> {
    type Output = HCons<HEAD, TAIL::Output>;

    fn push(self, item: ITEM) -> Self::Output {
        HCons(self.0, self.1.push(item))
    }

    fn pop(pushed: Self::Output) -> (Self, ITEM) {
        let HCons(head, tail) = pushed;
        let (tail, item) = TAIL::pop(tail);
        (HCons(head, tail), item)
    }
}

/// The one item of the type `ITEM` in a list.
///
/// The compiler finds the item: `PLACE` is its place in the list, and a
/// caller never writes it. A list with no item of the type `ITEM` does not
/// compile at the call. Nor does a list with two items of the type `ITEM`,
/// because the compiler cannot choose between them.
///
/// ```
/// use recipher_aead::output::{list, Get};
///
/// #[derive(Debug, PartialEq)]
/// struct Tenant(u64);
///
/// let items = list!["users", Tenant(42), true];
/// let tenant: &Tenant = items.get();
/// assert_eq!(tenant, &Tenant(42), "the item of the type Tenant should be found");
/// ```
#[diagnostic::on_unimplemented(
    message = "the list has no item of the type `{ITEM}`",
    label = "no item of the type `{ITEM}` in this list",
    note = "an item is found by its type, so the list needs one item of the type `{ITEM}`"
)]
pub trait Get<ITEM, PLACE> {
    /// Returns the item of the type `ITEM`.
    fn get(&self) -> &ITEM;
}

impl<ITEM, TAIL> Get<ITEM, place::Here> for HCons<ITEM, TAIL> {
    fn get(&self) -> &ITEM {
        &self.0
    }
}

impl<HEAD, TAIL: Get<ITEM, PLACE>, ITEM, PLACE> Get<ITEM, place::There<PLACE>>
    for HCons<HEAD, TAIL>
{
    fn get(&self) -> &ITEM {
        self.1.get()
    }
}

/// The place of an item in a list, as types. A caller never names them, so
/// they are public only in this private module.
mod place {
    use std::marker::PhantomData;

    /// The item is the first item of the list.
    pub struct Here;

    /// The item is at the place `PLACE` in the rest of the list.
    pub struct There<PLACE>(PhantomData<PLACE>);
}
