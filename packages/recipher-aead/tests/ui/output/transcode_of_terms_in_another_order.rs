//! A stored type built from two terms in one order is not built from the
//! same terms in the other order.

use recipher_aead::output::{
    list, Encrypted, HList, IntoLeaf, Path, Reader, Term, Transcode, UnsupportedShape, Visitor,
};

struct EqualityTerm(Vec<u8>);

impl Term for EqualityTerm {
    const KEY: &'static str = "eq";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

struct OrderTerm(Vec<u8>);

impl Term for OrderTerm {
    const KEY: &'static str = "ore";

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

struct Sealed(&'static str);

impl IntoLeaf for Sealed {
    type Leaf = Sealed;

    fn into_leaf(self) -> Sealed {
        self
    }
}

struct Row;

struct RowVisitor;

impl Visitor<Sealed> for RowVisitor {
    type Value = Row;
    type Error = UnsupportedShape;
}

/// A row is built from the equality term, then the order term.
impl Transcode<Sealed, Encrypted<Sealed, HList![EqualityTerm, OrderTerm]>> for Row {
    type Visitor = RowVisitor;

    fn visitor() -> RowVisitor {
        RowVisitor
    }
}

fn main() {
    let stored: Encrypted<Sealed, HList![OrderTerm, EqualityTerm]> = Encrypted::from_parts(
        Sealed("sealed"),
        Path::empty(),
        list![OrderTerm(vec![2]), EqualityTerm(vec![1])],
        list![],
    );
    let _ = stored.transcode::<Row>();
}
