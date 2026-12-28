//! A place in a caller's value: [`Location`].

use vitaminc_protected::OpaqueDebug;

/// One step from a sequence or a map to one of its parts: an index or a
/// key.
///
/// A map key can be user data, so `Debug` masks it. An index is structure,
/// so `Debug` shows it. Read a key by matching on the step.
///
/// Steps compare by value, keys included. A key is not secret from the
/// ciphertext, because the ciphertext has every map key in the clear. Only
/// logs are kept free of it.
#[derive(Clone, PartialEq, Eq, OpaqueDebug)]
pub enum Step {
    /// The element at this index of a sequence.
    Index(#[non_sensitive] usize),
    /// The entry at this key of a map.
    Key(String),
}

/// A place in a caller's value: the field names and positions from the top
/// of the value to one scalar, top first.
///
/// The second element of the field `tags` has two steps: the key `tags`,
/// then the index `1`. The whole value has no steps.
///
/// A location has two uses:
///
/// - where an error happened. A [`Refusal`](crate::Refusal) and a
///   [`SourceError`](super::SourceError) each have one.
/// - which scalar a term belongs to. A term of `recipher-normalize` has
///   one.
///
/// A location is not the labelled path of a declaration, an
/// [`output::Path`](crate::output::Path). That path is part of the
/// encryption context. A location has positions. Its keys come from
/// the caller's data, so they can be user data. It is never stored.
///
/// The `Display` of an error never shows a location, because map keys can
/// be user data. `Debug` shows its
/// shape, with every key masked (see [`Step`]). Read the steps with
/// [`steps`](Location::steps). Two locations are equal when their steps
/// are equal.
///
/// ```
/// use recipher_aead::plaintext::{Location, Step};
///
/// let location = Location::new(vec![Step::Index(1)]).under(Step::Key("tags".into()));
/// assert_eq!(
///     location.steps(),
///     [Step::Key("tags".into()), Step::Index(1)],
///     "the step of the field should come before the step of the element"
/// );
/// ```
#[derive(Clone, Default, PartialEq, Eq, OpaqueDebug)]
pub struct Location(#[non_sensitive] Vec<Step>);

impl Location {
    /// A location of these steps, top first.
    pub fn new(steps: Vec<Step>) -> Self {
        Self(steps)
    }

    /// The steps, top first.
    pub fn steps(&self) -> &[Step] {
        &self.0
    }

    /// This location, one step further from the top: `step` comes first.
    ///
    /// A sequence or a map uses it for a location that one of its parts gave.
    /// The location then starts at the sequence or the map, not at the part.
    pub fn under(mut self, step: Step) -> Self {
        self.0.insert(0, step);
        self
    }
}

/// The steps of a location, top first, moved out of it.
impl From<Location> for Vec<Step> {
    fn from(location: Location) -> Self {
        location.0
    }
}

/// A location written out for a test's assertion: `.key` for an entry and
/// `[i]` for an element. So `.m[0].k` is the entry `k` of the first element
/// of the entry `m`.
///
/// Not an API: it shows every key. A test needs every key, and a log must
/// have none. This crate's tests and, through the `test-support`
/// feature, its sibling crates' tests share this one copy.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn render(location: &Location) -> String {
    location
        .steps()
        .iter()
        .map(|step| match step {
            Step::Index(i) => format!("[{i}]"),
            Step::Key(k) => format!(".{k}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_writes_keys_and_indexes() {
        let location = Location::new(vec![
            Step::Key("m".into()),
            Step::Index(0),
            Step::Key("k".into()),
        ]);
        assert_eq!(
            render(&location),
            ".m[0].k",
            "a key should be written .key and an index [i]"
        );
        assert_eq!(
            render(&Location::default()),
            "",
            "a location with no steps should be written as nothing"
        );
    }

    #[test]
    fn steps_are_kept_top_first() {
        let location = Location::new(vec![Step::Key("a".into()), Step::Index(2)]);
        assert_eq!(
            location.steps(),
            [Step::Key("a".into()), Step::Index(2)],
            "the steps should be kept in the order given"
        );
        assert!(
            Location::default().steps().is_empty(),
            "the default location should have no steps"
        );
    }

    #[test]
    fn under_puts_the_step_first() {
        let location = Location::new(vec![Step::Index(0)]).under(Step::Key("tags".into()));
        assert_eq!(
            location.steps(),
            [Step::Key("tags".into()), Step::Index(0)],
            "the new step should come before the steps of the location"
        );
        assert_eq!(
            Location::default().under(Step::Index(2)).steps(),
            [Step::Index(2)],
            "under a location with no steps, the new step should be the only step"
        );
    }

    #[test]
    fn the_steps_move_out_top_first() {
        let location = Location::new(vec![Step::Key("tags".into()), Step::Index(0)]);
        assert_eq!(
            Vec::from(location),
            [Step::Key("tags".into()), Step::Index(0)],
            "the steps should come out in the order of the location"
        );
    }

    #[test]
    fn places_compare_step_by_step() {
        let location = |steps: Vec<Step>| Location::new(steps);
        let a = location(vec![Step::Key("a".into()), Step::Index(2)]);
        assert_eq!(a, a.clone(), "a location should equal its copy");
        assert_ne!(
            a,
            location(vec![Step::Key("b".into()), Step::Index(2)]),
            "a different key should make a different location"
        );
        assert_ne!(
            a,
            location(vec![Step::Key("a".into()), Step::Index(3)]),
            "a different index should make a different location"
        );
        assert_ne!(
            a,
            location(vec![Step::Key("a".into())]),
            "a step fewer should make a different location"
        );
        assert_ne!(
            Step::Index(0),
            Step::Key("0".into()),
            "an index should not equal a key of the same text"
        );
        assert_eq!(
            Location::default(),
            location(Vec::new()),
            "the default location should be the location of no steps"
        );
    }

    #[test]
    fn debug_shows_indexes_and_masks_keys() {
        let location = Location::new(vec![Step::Key("ada@example.com".into()), Step::Index(2)]);
        let shown = format!("{location:?}");
        assert!(!shown.contains("ada"), "Debug should mask a key: {shown}");
        assert!(
            shown.contains("Key(\"***\")"),
            "Debug should show a masked key: {shown}"
        );
        assert!(
            shown.contains("Index(2)"),
            "Debug should show an index: {shown}"
        );
    }
}
