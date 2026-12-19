#![no_main]

use libfuzzer_sys::fuzz_target;
use stack_encrypt::context::{fuzz_frame_of, fuzz_value_in};

// Fuzz the reader of the value of a label. Decryption reads a label from
// the encrypted value, and nothing authenticates a label node. So the frame
// is attacker-controlled, and reading it must never panic.
//
// A value that is read must have a frame, as encryption writes it, and that
// frame must be read back as the same value.
fuzz_target!(|bytes: &[u8]| {
    if let Some(value) = fuzz_value_in(bytes) {
        let frame = fuzz_frame_of(&value).expect("a value read from a label has a frame");
        assert_eq!(
            fuzz_value_in(&frame),
            Some(value),
            "the value of a label is not read back as itself"
        );
    }
});
