//! The rules a value's shape must keep to be encrypted, for every sink that
//! has to agree with encryption on which values it accepts.
//!
//! [`EncryptSink`](crate::EncryptSink) keeps these rules as it plans a
//! value. A sink that walks a value without encrypting it, such as the
//! terms sink in recipher-normalize, keeps the same ones through this
//! module, so it refuses exactly the values encryption refuses, for the
//! same [`Unencryptable`] reason and at the same [`Location`]:
//!
//! - nothing may sit deeper than [`MAX_DEPTH`] ([`scalar`], [`container`],
//!   [`frame_passthrough`]);
//! - a scalar must be a valid value of its logical type ([`scalar`]);
//! - a passthrough subtree must frame ([`frame_passthrough`]);
//! - a map may not give a key twice ([`MapRules::entry`]);
//! - a source may not drop a child sink without writing a value into it
//!   ([`SeqRules`], [`MapRules`]);
//! - a container with children must seal at least one of them, because a
//!   passthrough authenticates nothing and an all-passthrough container
//!   would decrypt under any AAD ([`SeqRules::end`], [`MapRules::end`]).
//!
//! The location of each part of a value is a chain of [`Locate`] links to the
//! sequences and maps around it, so a walk builds no [`Location`]. The
//! location of a [`Refusal`] is built from the chain only when a value is
//! refused.

use std::collections::HashMap;

use vitaminc_protected::{Controlled, OpaqueDebug, Protected};

use crate::frame::{to_frame_at, FrameWriteError, MAX_DEPTH};
use crate::plaintext::{Encrypt, Error, Location, Logical, Physical, Step};

/// Why a value cannot be encrypted as given.
///
/// `#[non_exhaustive]`, so a rule can be added without breaking a caller.
/// No reason carries any part of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Unencryptable {
    /// A map gave the same key twice.
    #[error("duplicate key")]
    DuplicateKey,
    /// A sequence has elements but seals none of them: every element is a
    /// passthrough, which authenticates nothing.
    #[error("sequence has nothing sealed")]
    SequenceHasNothingSealed,
    /// A map has entries but seals none of them.
    #[error("map has nothing sealed")]
    MapHasNothingSealed,
    /// A scalar is not a valid value of its logical type.
    #[error("value is not valid for its logical type")]
    InvalidValue,
    /// A scalar cannot be written as a leaf.
    #[error("value cannot be written as a leaf")]
    Unwritable,
    /// A passthrough subtree cannot be framed.
    #[error("passthrough subtree cannot be framed")]
    UnframablePassthrough,
    /// The source took an element or entry sink and dropped it without
    /// writing a value into it.
    #[error("a child sink was dropped without a value")]
    DroppedChild,
    /// The value nests deeper than [`MAX_DEPTH`].
    #[error("value nests deeper than {MAX_DEPTH} levels")]
    TooDeep,
    /// A map gave a key that the sink takes no entry for. A sink that
    /// takes a fixed set of keys, such as the fields of a record, gives
    /// this reason.
    #[error("unknown key")]
    UnknownKey,
    /// A map ended without a key that the sink needs.
    #[error("missing key")]
    MissingKey,
    /// The sink takes a map, and the value is not one.
    #[error("value is not a map")]
    NotAMap,
    /// The value is not a sequence. The sink takes only a sequence.
    #[error("value is not a sequence")]
    NotASequence,
    /// The value is not a scalar or a null. The sink takes only those two.
    #[error("value is not a scalar")]
    NotAScalar,
    /// The sink takes no value of this type. A sink that takes values of
    /// some types only gives this reason. A sink of order terms over
    /// integers is one: it takes no text.
    #[error("value is of a type that the sink does not take")]
    WrongType,
    /// The scalar is undefined ([`Logical::Undefined`]), and the sink
    /// takes no undefined value. A sink for a JSON document is one: JSON
    /// has no undefined value. No sink in this crate gives this reason.
    #[error("value is undefined")]
    Undefined,
}

/// A value refused for its shape: the rule it broke, and where.
///
/// `Display` shows only the reason, because the location can have map keys.
/// A map key can be user data. `Debug` shows the reason and the shape
/// of the location, with every key masked. Read the location with
/// [`location`](Refusal::location).
#[derive(Clone, OpaqueDebug, thiserror::Error)]
#[error("{reason}")]
pub struct Refusal {
    #[non_sensitive]
    reason: Unencryptable,
    #[non_sensitive]
    location: Location,
}

impl Refusal {
    /// A refusal for `reason`, at `location` in the value.
    ///
    /// The sinks of this crate make their own refusals. This is for a sink
    /// in another crate that refuses a value for its shape. A sink that
    /// takes a fixed set of keys is one.
    pub fn new(reason: Unencryptable, location: Location) -> Self {
        Self { reason, location }
    }

    /// The rule the value broke.
    pub fn reason(&self) -> Unencryptable {
        self.reason
    }

    /// Where the value was refused, from the top: the scalar, sequence, or
    /// map that broke the rule. For [`Unencryptable::DuplicateKey`], the
    /// entry at the repeated key. For a passthrough subtree that cannot be
    /// framed, the passthrough itself.
    pub fn location(&self) -> &Location {
        &self.location
    }

    /// The location of this refusal, moved out: [`location`](Refusal::location)
    /// without a copy. Read the reason first, with
    /// [`reason`](Refusal::reason).
    pub fn into_location(self) -> Location {
        self.location
    }

    /// This refusal, made in the child at `step` of a container. The
    /// reason is the same. The location starts at the container.
    ///
    /// For a sink in another crate that hands out the sinks of a
    /// container's children. Such a sink puts the step of each child in
    /// front of each refusal that comes back from that child.
    pub fn under(self, step: Step) -> Self {
        Self {
            reason: self.reason,
            location: self.location.under(step),
        }
    }
}

/// The location of one part of a value, as a chain of links to the sequences
/// and maps around it.
///
/// Each child sink holds a borrow of its parent container's location and its
/// own step, so the walk builds no [`Location`]. One is built only when
/// it is needed, by following the links up to the top.
pub trait Locate {
    /// Append the steps from the top of the value to this part.
    fn locate(&self, steps: &mut Vec<Step>);
}

/// The location of the whole value. It has no steps.
pub struct Root;

impl Locate for Root {
    fn locate(&self, _: &mut Vec<Step>) {}
}

/// Refuse the part of the value at `at` for `reason`.
pub(crate) fn refuse(at: &dyn Locate, reason: Unencryptable) -> Refusal {
    refuse_under(at, None, reason)
}

/// Refuse the part of the value at `at`, or its child at `step`, for
/// `reason`.
fn refuse_under(at: &dyn Locate, step: Option<Step>, reason: Unencryptable) -> Refusal {
    let mut steps = Vec::new();
    at.locate(&mut steps);
    steps.extend(step);
    Refusal {
        reason,
        location: Location::new(steps),
    }
}

/// Refuse a part of the value more than [`MAX_DEPTH`] below the top, as
/// the transport decoder refuses it.
fn depth(depth: usize, at: &dyn Locate) -> Result<(), Refusal> {
    if depth > MAX_DEPTH {
        return Err(refuse(at, Unencryptable::TooDeep));
    }
    Ok(())
}

/// The rules for a scalar `depth` levels below the root: not too deep, and
/// a valid value of its logical type, if it has one.
///
/// # Errors
///
/// [`Unencryptable::TooDeep`], then [`Unencryptable::InvalidValue`], at
/// `at`.
pub fn scalar(
    depth: usize,
    ty: Option<Logical>,
    value: &Physical<'_>,
    at: &dyn Locate,
) -> Result<(), Refusal> {
    self::depth(depth, at)?;
    if ty.is_some_and(|ty| !ty.admits(value)) {
        return Err(refuse(at, Unencryptable::InvalidValue));
    }
    Ok(())
}

/// The rule for opening a sequence or map `depth` levels below the root:
/// not too deep. What it holds is [`SeqRules`] or [`MapRules`].
///
/// # Errors
///
/// [`Unencryptable::TooDeep`] at `at`.
pub fn container(depth: usize, at: &dyn Locate) -> Result<(), Refusal> {
    self::depth(depth, at)
}

/// Frame a passthrough subtree `depth` levels below the root, as
/// encryption frames it. The frame's root sits one level below the
/// passthrough, as the transport decoder counts it.
///
/// # Errors
///
/// A source's own failure inside the subtree as `E::source`. Otherwise
/// `refused` of a [`Refusal`] at `at`: [`Unencryptable::TooDeep`] if the
/// passthrough or anything in it is too deep, or
/// [`Unencryptable::UnframablePassthrough`] if the subtree breaks a rule
/// of the frame.
pub fn frame_passthrough<P, E>(
    value: P,
    depth: usize,
    at: &dyn Locate,
    refused: impl FnOnce(Refusal) -> E,
) -> Result<Protected<Vec<u8>>, E>
where
    P: Encrypt,
    E: Error,
{
    if let Err(refusal) = passthrough_starts(depth, at) {
        return Err(refused(refusal));
    }

    to_frame_at(value, depth + 1)
        .map(|frame| Protected::new(frame.risky_unwrap()))
        .map_err(|e| passthrough_error(e, at, refused))
}

/// The sink of a subtree in the clear, and the slot that its frame goes to:
/// what [`frame_passthrough`] is for a sink that returns the sink of the
/// subtree. A sink in another crate of this family that keeps these rules
/// opens one with `PassthroughSink::open`. Not a stable interface.
#[doc(hidden)]
pub use super::sink::{PassthroughSink, Slot};

/// Check that a subtree in the clear can start at `depth`.
pub(crate) fn passthrough_starts(depth: usize, at: &dyn Locate) -> Result<(), Refusal> {
    self::depth(depth, at)
}

/// The error of the walk for a frame writer's error inside a subtree in the
/// clear that starts at `at`.
pub(crate) fn passthrough_error<E: Error>(
    error: FrameWriteError,
    at: &dyn Locate,
    refused: impl FnOnce(Refusal) -> E,
) -> E {
    match error {
        FrameWriteError::Source(e) => E::source(e),
        FrameWriteError::TooDeep => refused(refuse(at, Unencryptable::TooDeep)),
        _ => refused(refuse(at, Unencryptable::UnframablePassthrough)),
    }
}

/// How a container's children have gone: how many were handed a sink, how
/// many have put a node, and whether any of those sealed something.
#[derive(Default)]
struct Children {
    handed: usize,
    settled: usize,
    sealed: bool,
}

impl Children {
    /// Refuse the container at `at` if a child sink was dropped without a
    /// value: each one handed out must have settled by the next child or
    /// the end.
    fn settled(&self, at: &dyn Locate) -> Result<(), Refusal> {
        if self.settled != self.handed {
            return Err(refuse(at, Unencryptable::DroppedChild));
        }
        Ok(())
    }

    /// Hand out the next child, and return its position.
    fn hand(&mut self) -> usize {
        let position = self.handed;
        self.handed += 1;
        position
    }

    fn end(&self, at: &dyn Locate, nothing_sealed: Unencryptable) -> Result<(), Refusal> {
        self.settled(at)?;
        if self.handed > 0 && !self.sealed {
            return Err(refuse(at, nothing_sealed));
        }
        Ok(())
    }
}

/// The rules a sequence keeps for its elements: no element sink dropped
/// without a value, and, if it has any elements, at least one sealed.
#[derive(Default)]
pub struct SeqRules(Children);

impl SeqRules {
    /// A sequence with no elements yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Before handing out the next element's sink. The returned [`Settle`]
    /// says how the element ended.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] at the sequence, `at`, if the last
    /// element's sink was dropped without a value.
    pub fn element(&mut self, at: &dyn Locate) -> Result<Settle<'_>, Refusal> {
        self.0.settled(at)?;
        Ok(Settle {
            step: Under::Element(self.0.hand()),
            children: &mut self.0,
        })
    }

    /// At the sequence's end.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`], then
    /// [`Unencryptable::SequenceHasNothingSealed`], at the sequence, `at`.
    pub fn end(&self, at: &dyn Locate) -> Result<(), Refusal> {
        self.0.end(at, Unencryptable::SequenceHasNothingSealed)
    }
}

/// The rules a map keeps for its entries: [`SeqRules`]' rules, and no key
/// given twice.
///
/// It keeps one copy of each key, which is what checking for a repeat
/// exactly costs.
#[derive(Default)]
pub struct MapRules {
    /// Every key handed an entry sink, and its entry's position.
    keys: HashMap<String, usize>,
    children: Children,
}

impl MapRules {
    /// A map with no entries yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Before handing out the sink for the entry under `key`. The returned
    /// [`Settle`] says how the entry ended.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`] at the map, `at`, if the last
    /// entry's sink was dropped without a value, then
    /// [`Unencryptable::DuplicateKey`] at the entry under `key`.
    pub fn entry(&mut self, key: &str, at: &dyn Locate) -> Result<Settle<'_>, Refusal> {
        let Self { keys, children } = self;
        children.settled(at)?;
        if keys.contains_key(key) {
            let step = Step::Key(key.to_owned());
            return Err(refuse_under(at, Some(step), Unencryptable::DuplicateKey));
        }
        keys.insert(key.to_owned(), children.hand());
        Ok(Settle {
            step: Under::Entry(keys.get_key_value(key).map(|(key, _)| key.as_str())),
            children,
        })
    }

    /// At the map's end.
    ///
    /// # Errors
    ///
    /// [`Unencryptable::DroppedChild`], then
    /// [`Unencryptable::MapHasNothingSealed`], at the map, `at`.
    pub fn end(&self, at: &dyn Locate) -> Result<(), Refusal> {
        self.children.end(at, Unencryptable::MapHasNothingSealed)
    }

    /// Each key, moved out, with its entry's position.
    pub(crate) fn into_keys(self) -> impl Iterator<Item = (String, usize)> {
        self.keys.into_iter()
    }
}

/// The step from a container to the child a [`Settle`] belongs to.
enum Under<'r> {
    Element(usize),
    /// Borrowed from the map's keys, so always there: [`MapRules::entry`]
    /// inserts the key before it lends it.
    Entry(Option<&'r str>),
}

/// One child's hold on its container's rules: the child says how it ended
/// by consuming it. A child dropped without either is refused at the next
/// child or the end.
pub struct Settle<'r> {
    step: Under<'r>,
    children: &'r mut Children,
}

impl Settle<'_> {
    /// The child put a sealed node: a scalar, a container, or an empty
    /// container's marker.
    pub fn sealed(self) {
        self.children.settled += 1;
        self.children.sealed = true;
    }

    /// The child put a passthrough, which seals nothing.
    pub fn passthrough(self) {
        self.children.settled += 1;
    }

    /// Append the steps to this child from the root, given its container's
    /// location.
    pub(crate) fn locate_under(&self, parent: &dyn Locate, steps: &mut Vec<Step>) {
        parent.locate(steps);
        match self.step {
            Under::Element(index) => steps.push(Step::Index(index)),
            Under::Entry(key) => steps.extend(key.map(|key| Step::Key(key.to_owned()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod given_a_refusal_that_another_crate_makes {
        use super::*;

        fn unknown_key() -> Refusal {
            Refusal::new(
                Unencryptable::UnknownKey,
                Location::new(vec![Step::Key(String::from("name"))]),
            )
        }

        #[test]
        fn keeps_the_reason() {
            assert_eq!(
                unknown_key().reason(),
                Unencryptable::UnknownKey,
                "the refusal should have the reason that it was made with"
            );
        }

        #[test]
        fn keeps_the_place() {
            assert_eq!(
                unknown_key().location().steps(),
                [Step::Key(String::from("name"))],
                "the refusal should have the location that it was made with"
            );
        }

        #[test]
        fn gives_up_its_place() {
            assert_eq!(
                unknown_key().into_location().steps(),
                [Step::Key(String::from("name"))],
                "the location that moves out should be the location that the refusal was made with"
            );
        }

        #[test]
        fn puts_the_step_of_a_container_first() {
            let refused = unknown_key().under(Step::Index(3));

            assert_eq!(
                (refused.reason(), refused.location().steps()),
                (
                    Unencryptable::UnknownKey,
                    &[Step::Index(3), Step::Key(String::from("name"))][..]
                ),
                "the reason should stay, and the step should come before the location"
            );
        }

        #[test]
        fn shows_the_reason_and_not_the_key() {
            assert_eq!(
                unknown_key().to_string(),
                "unknown key",
                "a key can be user data, so the text should not have it"
            );
        }
    }

    mod given_the_reasons_of_a_sink_with_fixed_keys {
        use super::*;

        #[test]
        fn says_each_reason_in_plain_words() {
            let texts = [
                Unencryptable::UnknownKey,
                Unencryptable::MissingKey,
                Unencryptable::NotAMap,
            ]
            .map(|reason| reason.to_string());

            assert_eq!(
                texts,
                ["unknown key", "missing key", "value is not a map"],
                "each reason should have its own text"
            );
        }
    }

    mod given_the_reason_of_a_sink_that_takes_a_sequence {
        use super::*;

        #[test]
        fn says_the_reason_in_plain_words() {
            assert_eq!(
                Unencryptable::NotASequence.to_string(),
                "value is not a sequence",
                "the reason should say what the sink takes"
            );
        }
    }

    mod given_the_reason_of_a_sink_that_takes_a_scalar {
        use super::*;

        #[test]
        fn says_the_reason_in_plain_words() {
            assert_eq!(
                Unencryptable::NotAScalar.to_string(),
                "value is not a scalar",
                "the reason should say what the sink takes"
            );
        }
    }

    mod given_the_reason_of_a_sink_that_takes_some_types {
        use super::*;

        #[test]
        fn says_the_reason_in_plain_words() {
            assert_eq!(
                Unencryptable::WrongType.to_string(),
                "value is of a type that the sink does not take",
                "the reason should say that the sink does not take the type"
            );
        }
    }

    mod given_the_reason_of_a_sink_that_takes_no_undefined_value {
        use super::*;

        #[test]
        fn says_the_reason_in_plain_words() {
            assert_eq!(
                Unencryptable::Undefined.to_string(),
                "value is undefined",
                "the reason should say that the value is undefined"
            );
        }
    }
}
