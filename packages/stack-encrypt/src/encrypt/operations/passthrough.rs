//! The [`passthrough()`] operation.

use recipher_aead::{FrameWriter, OwnedFrame};

use crate::context::DeclarationContext;
use crate::encrypt::{Declaration, Encryptable, Outputs, WalkError};
use crate::{Buffer, Error, KeysetCipher, PassthroughFrame, Pending};

/// Keep the value in the clear. [`passthrough()`] returns it.
pub struct Passthrough;

/// Keep the value in the clear.
///
/// The output is the value's frame, under the key `passthrough`. It is
/// **not encrypted and not authenticated**. Nothing ties it to the
/// ciphertexts beside it. So anyone who can write the encrypted record can
/// change this value, and no check finds the change.
///
/// To keep a value readable and find a change to it, seal the value, and
/// give it an equality index for lookup.
///
/// This declaration has no context. So it takes no path, and it can run
/// as it is.
pub fn passthrough() -> Passthrough {
    Passthrough
}

/// What [`Passthrough`] stages: the bytes of the value's frame.
pub struct PassthroughStaged(Buffer);

impl Default for PassthroughStaged {
    fn default() -> Self {
        Self(Buffer::new())
    }
}

impl Declaration for Passthrough {
    type Staged = PassthroughStaged;
    type Sink<'s> = FrameWriter<'s, WalkError>;

    fn sink<'s>(&'s self, staged: &'s mut Self::Staged) -> Self::Sink<'s> {
        FrameWriter::reporting(&mut staged.0, 0)
    }

    fn finish<'a, K: 'static>(
        self,
        staged: Self::Staged,
        cipher: &'a KeysetCipher<'_, K>,
        _: DeclarationContext,
    ) -> Pending<'a, Outputs, K> {
        // `from_buffer` refuses bytes that are not one whole frame, such as
        // the bytes of a walk that wrote nothing.
        let outputs = OwnedFrame::from_buffer(staged.0)
            .map(|frame| PassthroughFrame(frame.frame().as_bytes().to_vec()))
            .map(Outputs::passthrough)
            .map_err(|_| Error::Aead);
        Pending::ready(cipher, outputs)
    }
}

/// A passthrough has no context to need. So it can run.
impl Encryptable for Passthrough {}
