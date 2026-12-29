//! Only stack-encrypt says which encrypted components a field can store, and
//! how the visitor of a stored struct takes each one. `EncryptedComponent`,
//! `TakesComponent`, and `LabelsFromStored` have a sealed supertrait. So code
//! outside the crate cannot add a component, or a kind, or a list of labels.
use stack_encrypt::output::stored::{
    EncryptedComponent, LabelsFromStored, TakesComponent, VisitorError,
};

/// An encrypted component that stack-encrypt does not know.
struct Mine;

impl EncryptedComponent for Mine {
    type Kind = MyKind;
}

/// A kind that stack-encrypt does not know.
struct MyKind;

impl TakesComponent<Mine> for MyKind {
    type Error = ();

    fn into_component<ERROR>(_: Option<Mine>, _: &'static str) -> Result<Mine, ERROR>
    where
        ERROR: VisitorError,
    {
        Ok(Mine)
    }
}

impl LabelsFromStored<Mine> for Mine {
    type Error = ();

    fn from_stored(from: Mine) -> Result<Self, ()> {
        Ok(from)
    }
}

fn main() {}
