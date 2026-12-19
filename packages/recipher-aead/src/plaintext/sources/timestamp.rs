//! [`Timestamp`]: a UTC instant that is handled as plaintext.

use vitaminc_protected::{OpaqueDebug, TimingSafeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::decrypt::FromScalar;
use crate::plaintext::{
    depth, AnySink, Encrypt, FixedType, Int, Logical, Physical, Scalar, TakesScalar, TimeUnit,
    Width,
};

/// A UTC instant that is wiped when dropped, and always encrypts.
///
/// A `jiff::Timestamp` is `Copy` and its fields are private, so it cannot
/// be wiped, and it compares and hashes in variable time. A `Timestamp`
/// holds the same instant as a count of seconds and of nanoseconds, which
/// it wipes when dropped. Both encrypt to the same leaf, so a
/// `jiff::Timestamp` field can become a `Timestamp` without changing its
/// ciphertext.
///
/// jiff 1.0.0 can make a `jiff::Timestamp` just before its own minimum
/// (see [`OutOfRange`]), which has no encoding: encrypting one fails at
/// runtime. A `Timestamp` refuses it when it is built instead, so a field
/// of this type is never refused when its struct is encrypted.
///
/// ```
/// use recipher_aead::Timestamp;
///
/// let instant = jiff::Timestamp::new(1_700_000_000, 0)?;
/// let ts = Timestamp::new(instant)?;
/// assert_eq!(ts.to_jiff(), instant);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// A `Timestamp` is plaintext, so it is handled as the data model's other
/// scalars are. Equality is constant time (see [`TimingSafeEq`]). It is
/// not `Copy` or `Clone`, so it is not copied without a trace, and it has
/// no ordering or hash, which would compare plaintext in variable time.
/// `Debug` is redacted. `Default` is the Unix epoch, as for
/// `jiff::Timestamp`, so a `#[aead(skip)]` or `#[aead(take)]` field can
/// change from one to the other.
#[derive(Default, OpaqueDebug, TimingSafeEq, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
pub struct Timestamp {
    /// Whole seconds since the Unix epoch, rounded towards negative
    /// infinity.
    secs: i64,
    /// Nanoseconds past `secs`, below one second.
    nanos: u32,
}

/// A `jiff::Timestamp` outside the wire's range, which a [`Timestamp`]
/// cannot hold.
///
/// The wire's range is jiff's. But jiff 1.0.0's `Offset::to_timestamp`,
/// which parsing text with a UTC offset goes through, can return an instant
/// up to a second before `jiff::Timestamp::MIN` (in year -9999;
/// BurntSushi/jiff#714). Such a value has no encoding, so it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a timestamp outside jiff's range has no encoding")]
#[cfg_attr(docsrs, doc(cfg(feature = "jiff")))]
pub struct OutOfRange;

impl Timestamp {
    /// The instant, unless it is outside the wire's range.
    ///
    /// # Errors
    ///
    /// [`OutOfRange`] if `instant` lies before `jiff::Timestamp::MIN`.
    pub fn new(instant: jiff::Timestamp) -> Result<Self, OutOfRange> {
        let count = crate::plaintext::kinds::jiff::timestamp_nanos(instant).ok_or(OutOfRange)?;
        let per_second = i128::from(NANOS_PER_SECOND);
        // The count is in the wire's range, so the seconds fit an `i64`,
        // and the remainder is the nanoseconds past them, below one second.
        Ok(Self {
            secs: count.div_euclid(per_second) as i64,
            nanos: count.rem_euclid(per_second) as u32,
        })
    }

    /// The instant, as a `jiff::Timestamp`. The copy is the caller's to
    /// look after: it cannot be wiped.
    pub fn to_jiff(&self) -> jiff::Timestamp {
        // A `Timestamp` is only built from an instant in the wire's range,
        // which is jiff's, so the fallback is never taken. It is there so
        // this cannot panic.
        jiff::Timestamp::from_nanosecond(self.count()).unwrap_or_default()
    }

    /// Nanoseconds since the epoch: the leaf a `jiff::Timestamp` encrypts
    /// to.
    fn count(&self) -> i128 {
        i128::from(self.secs) * i128::from(NANOS_PER_SECOND) + i128::from(self.nanos)
    }
}

const NANOS_PER_SECOND: i32 = 1_000_000_000;

impl TryFrom<jiff::Timestamp> for Timestamp {
    type Error = OutOfRange;

    fn try_from(instant: jiff::Timestamp) -> Result<Self, OutOfRange> {
        Self::new(instant)
    }
}

impl From<Timestamp> for jiff::Timestamp {
    fn from(ts: Timestamp) -> Self {
        ts.to_jiff()
    }
}

/// The same leaf as `jiff::Timestamp`: a timestamp in nanoseconds. A
/// `Timestamp` always has one, so this never fails for its own sake.
impl Encrypt for Timestamp {
    const DEPTH: Option<usize> = depth::SCALAR;
    const NULL_TYPE: Option<FixedType> = <&Timestamp as Encrypt>::NULL_TYPE;
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for Timestamp {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        (&self).visit_scalar(sink)
    }
}

impl Encrypt for &Timestamp {
    const DEPTH: Option<usize> = depth::SCALAR;
    const NULL_TYPE: Option<FixedType> =
        FixedType::new(Some(Logical::Timestamp(TimeUnit::Nanos)), Width::I128);
    fn visit<S: AnySink>(self, sink: S) -> Result<S::Ok, S::Error> {
        self.visit_scalar(sink)
    }
}

impl Scalar for &Timestamp {
    fn visit_scalar<S: TakesScalar>(self, sink: S) -> Result<S::Ok, S::Error> {
        sink.scalar(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(self.count())),
        )
    }
}

const _: () = assert!(depth::is_scalar(<Timestamp as Encrypt>::DEPTH));

/// Any unit, as for `jiff::Timestamp`, and the same range: the wire's.
impl FromScalar for Timestamp {
    const EXPECTED: &'static str = "timestamp";
    fn from_scalar(ty: Option<Logical>, value: Physical<'_>) -> Option<Self> {
        jiff::Timestamp::from_scalar(ty, value).and_then(|instant| Self::new(instant).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::to_frame;
    use vitaminc_protected::Controlled;

    fn frame<P: Encrypt>(value: P) -> Vec<u8> {
        to_frame(value).expect("frames").risky_ref().to_vec()
    }

    fn at(secs: i64, nanos: i32) -> jiff::Timestamp {
        jiff::Timestamp::new(secs, nanos).expect("instant")
    }

    /// Every instant comes back unchanged, so the fallback in `to_jiff` is
    /// never taken.
    #[test]
    fn every_instant_comes_back_as_it_went_in() {
        for instant in [
            jiff::Timestamp::MIN,
            jiff::Timestamp::MAX,
            jiff::Timestamp::UNIX_EPOCH,
            at(-1, -1),
            at(0, -1),
            at(-1, 0),
            at(1_700_000_000, 123_456_789),
        ] {
            let ts = Timestamp::new(instant).expect("in range");
            assert_eq!(ts.to_jiff(), instant, "{instant}");
            let via = Timestamp::try_from(instant).expect("in range");
            assert_eq!(jiff::Timestamp::from(via), instant);
            assert!(ts.nanos < 1_000_000_000, "{instant}");
        }
        assert_eq!(Timestamp::default().to_jiff(), jiff::Timestamp::UNIX_EPOCH);
    }

    /// Plaintext handling: constant-time equality, wiped by `zeroize`, and
    /// a redacted `Debug`.
    #[test]
    fn it_compares_in_constant_time_wipes_and_redacts() {
        let ts = |secs, nanos| Timestamp::new(at(secs, nanos)).expect("in range");
        assert!(bool::from(ts(5, 1).ts_eq(&ts(5, 1))));
        assert!(ts(5, 1) == ts(5, 1));
        assert!(ts(5, 1) != ts(5, 2));
        assert!(ts(5, 1) != ts(6, 1));
        // The same instant, however jiff was given it.
        assert!(ts(-1, -500_000_000) == ts(-2, 500_000_000));
        let mut wiped = ts(1_700_000_000, 7);
        wiped.zeroize();
        assert!(wiped == Timestamp::default());
        let shown = format!("{:?}", ts(1_700_000_000, 7));
        assert!(!shown.contains("1700000000"), "{shown}");
    }

    /// A `Timestamp` gives the same leaf as the `jiff::Timestamp` it was
    /// built from, owned or borrowed.
    #[test]
    fn it_walks_as_the_instant_it_holds() {
        for instant in [
            at(1, 5),
            at(-1, -1),
            jiff::Timestamp::MIN,
            jiff::Timestamp::MAX,
        ] {
            let ts = Timestamp::new(instant).expect("in range");
            assert_eq!(frame(&ts), frame(instant), "{instant}");
            assert_eq!(frame(ts), frame(instant), "{instant}");
        }
        assert_eq!(<Timestamp as Encrypt>::DEPTH, Some(0));
        assert_eq!(<&Timestamp as Encrypt>::DEPTH, Some(0));

        let decoded = Timestamp::from_scalar(
            Some(Logical::Timestamp(TimeUnit::Nanos)),
            Physical::Int(Int::I128(1_000_000_005)),
        )
        .expect("a timestamp");
        assert_eq!(decoded.to_jiff(), at(1, 5));
        assert!(Timestamp::from_scalar(None, Physical::Int(Int::I128(1))).is_none());
    }

    /// No `jiff::Timestamp` lies below jiff's own minimum, so none reaches
    /// the wire out of range. jiff 1.0.0 parsed this text to an instant half
    /// a second below its minimum, in a build without debug assertions
    /// (BurntSushi/jiff#714). From jiff 1.0.1, which this crate requires,
    /// the parse is refused; `Timestamp::new` keeps its `OutOfRange` check
    /// as a second line.
    #[test]
    fn an_instant_jiff_cannot_rebuild_is_refused() {
        assert!("-009999-01-02T01:59:58.5Z"
            .parse::<jiff::Timestamp>()
            .is_err());
        assert_eq!(
            Timestamp::new(jiff::Timestamp::MIN).map(|ts| ts.to_jiff()),
            Ok(jiff::Timestamp::MIN)
        );
    }

    #[test]
    fn out_of_range_says_why_without_the_value() {
        assert_eq!(
            OutOfRange.to_string(),
            "a timestamp outside jiff's range has no encoding"
        );
    }
}
