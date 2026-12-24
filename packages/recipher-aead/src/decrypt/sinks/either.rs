use crate::plaintext::{
    FixedType, Logical, MapSink, Physical, SeqSink, Sink, TakesMap, TakesNull, TakesPassthrough,
    TakesScalar, TakesSeq,
};

/// One of two sinks. The sink a derived struct hands out for an entry is
/// one of its fields' sinks, which have different types, so `entry`
/// returns them as a chain of `Either`s. The two sides share an error;
/// the result is whichever side ran, which nobody reads, since an entry
/// sink writes into its parent. The chain composes through containers:
/// the `Seq` of an `Either` is an `Either` of the two `Seq`s, and so on
/// down.
///
/// It takes a shape when both sides take it.
pub enum Either<L, R> {
    /// Use the left sink and preserve its result as `Left`.
    Left(L),
    /// Use the right sink and preserve its result as `Right`.
    Right(R),
}

impl<L: Sink, R: Sink<Error = L::Error>> Sink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Checked = Either<L::Checked, R::Checked>;

    fn checked(self) -> Self::Checked {
        match self {
            Either::Left(l) => Either::Left(l.checked()),
            Either::Right(r) => Either::Right(r.checked()),
        }
    }
}

impl<L: TakesScalar, R: TakesScalar<Error = L::Error>> TakesScalar for Either<L, R> {
    fn scalar(self, ty: Option<Logical>, v: Physical<'_>) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.scalar(ty, v).map(Either::Left),
            Either::Right(r) => r.scalar(ty, v).map(Either::Right),
        }
    }

    fn json_text(self, text: &str) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.json_text(text).map(Either::Left),
            Either::Right(r) => r.json_text(text).map(Either::Right),
        }
    }
}

impl<L: TakesNull, R: TakesNull<Error = L::Error>> TakesNull for Either<L, R> {
    fn null(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.null().map(Either::Left),
            Either::Right(r) => r.null().map(Either::Right),
        }
    }

    fn typed_null(self, ty: FixedType) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.typed_null(ty).map(Either::Left),
            Either::Right(r) => r.typed_null(ty).map(Either::Right),
        }
    }
}

impl<L: TakesSeq, R: TakesSeq<Error = L::Error>> TakesSeq for Either<L, R> {
    type Seq = Either<L::Seq, R::Seq>;

    fn seq(self, len: Option<usize>) -> Result<Self::Seq, Self::Error> {
        match self {
            Either::Left(l) => l.seq(len).map(Either::Left),
            Either::Right(r) => r.seq(len).map(Either::Right),
        }
    }
}

impl<L: TakesMap, R: TakesMap<Error = L::Error>> TakesMap for Either<L, R> {
    type Map = Either<L::Map, R::Map>;

    fn map(self, len: Option<usize>) -> Result<Self::Map, Self::Error> {
        match self {
            Either::Left(l) => l.map(len).map(Either::Left),
            Either::Right(r) => r.map(len).map(Either::Right),
        }
    }
}

impl<L: TakesPassthrough, R: TakesPassthrough<Error = L::Error>> TakesPassthrough for Either<L, R> {
    type Passthrough = Either<L::Passthrough, R::Passthrough>;

    fn passthrough(self) -> Result<Self::Passthrough, Self::Error> {
        match self {
            Either::Left(l) => l.passthrough().map(Either::Left),
            Either::Right(r) => r.passthrough().map(Either::Right),
        }
    }
}

impl<L: SeqSink, R: SeqSink<Error = L::Error>> SeqSink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Element<'s>
        = Either<L::Element<'s>, R::Element<'s>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, Self::Error> {
        match self {
            Either::Left(l) => l.element().map(Either::Left),
            Either::Right(r) => r.element().map(Either::Right),
        }
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.end().map(Either::Left),
            Either::Right(r) => r.end().map(Either::Right),
        }
    }
}

impl<L: MapSink, R: MapSink<Error = L::Error>> MapSink for Either<L, R> {
    type Ok = Either<L::Ok, R::Ok>;
    type Error = L::Error;
    type Entry<'s>
        = Either<L::Entry<'s>, R::Entry<'s>>
    where
        Self: 's;

    fn entry(&mut self, key: &str) -> Result<Self::Entry<'_>, Self::Error> {
        match self {
            Either::Left(l) => l.entry(key).map(Either::Left),
            Either::Right(r) => r.entry(key).map(Either::Right),
        }
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        match self {
            Either::Left(l) => l.end().map(Either::Left),
            Either::Right(r) => r.end().map(Either::Right),
        }
    }
}
