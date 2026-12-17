use core::marker::PhantomData;

use crate::decrypt::{DecodeError, Decrypt};
use crate::plaintext::{Checked, SeqOnly, SeqSink, Sink, TakesSeq};

use super::{Forward, Push};

/// `Vec<T>`: a sequence, each element decoded by `T`'s sink. It takes a
/// sequence, and no other shape.
pub struct List<T>(PhantomData<T>);

impl<T: Decrypt> Sink for List<T> {
    type Ok = Vec<T>;
    type Error = DecodeError;
    type Checked = Checked<Self, SeqOnly>;

    fn checked(self) -> Self::Checked {
        Checked::refusing(self, |_| DecodeError::Expected("sequence"))
    }
}

impl<T: Decrypt> TakesSeq for List<T> {
    type Seq = ListSeq<T>;

    fn seq(self, len: Option<usize>) -> Result<ListSeq<T>, DecodeError> {
        Ok(ListSeq(Vec::with_capacity(len.unwrap_or(0).min(1024))))
    }
}

/// In-progress typed sequence produced by [`List`].
/// Each completed child is appended in order; errors drop collected values
/// according to their own drop behavior. Use protected targets for secrets.
pub struct ListSeq<T>(Vec<T>);

impl<T: Decrypt> SeqSink for ListSeq<T> {
    type Ok = Vec<T>;
    type Error = DecodeError;
    type Element<'s>
        = Forward<<T::Sink as Sink>::Checked, Push<'s, T>>
    where
        Self: 's;

    fn element(&mut self) -> Result<Self::Element<'_>, DecodeError> {
        Ok(Forward(T::sink().checked(), Push(&mut self.0)))
    }

    fn end(self) -> Result<Vec<T>, DecodeError> {
        Ok(self.0)
    }
}

impl<T: Decrypt> Decrypt for Vec<T> {
    type Sink = List<T>;
    fn sink() -> List<T> {
        List(PhantomData)
    }
}
