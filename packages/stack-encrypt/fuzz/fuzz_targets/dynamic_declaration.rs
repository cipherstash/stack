#![no_main]

use libfuzzer_sys::fuzz_target;
use stack_encrypt::dynamic::{DynamicDeclaration, DynamicGivenValues};
use vitaminc_protected::Controlled as _;

// Fuzz the readers of a dynamic declaration (`DynamicDeclaration`) and of
// the values of one call (`DynamicGivenValues`). A language SDK sends each
// as JSON or as a transport frame, and the caller writes it. So reading it
// must never panic, in either form. A declaration that is read must be
// written in a form that reads back as itself:
//
// - the first byte says the form of the rest: an even byte for JSON, and
//   an odd byte for a frame;
// - a declaration read from either form reads back from its frame as
//   itself;
// - a declaration read from JSON reads back from its JSON as itself;
// - a declaration read from a frame may have a value with no form in JSON,
//   such as a `u32`. Writing it to JSON is then refused. If it is written,
//   it reads back as the same declaration;
// - a frame holds data one level deeper than JSON does. So a declaration
//   with sequences inside sequences can be too deep for the reader of JSON.
//   That reader then refuses it with an error.
fuzz_target!(|bytes: &[u8]| {
    let Some((form, input)) = bytes.split_first() else {
        return;
    };
    let from_json = form % 2 == 0;
    let read = if from_json {
        let _ = serde_json::from_slice::<DynamicGivenValues>(input);
        serde_json::from_slice::<DynamicDeclaration>(input).ok()
    } else {
        let _ = recipher_frame::serde::from_slice::<DynamicGivenValues>(input);
        recipher_frame::serde::from_slice::<DynamicDeclaration>(input).ok()
    };
    let Some(declaration) = read else {
        return;
    };

    let frame = recipher_frame::serde::to_vec(&declaration)
        .expect("a declaration that is read is written to a frame");
    assert_eq!(
        recipher_frame::serde::from_slice::<DynamicDeclaration>(frame.risky_ref()).ok(),
        Some(declaration.clone()),
        "a declaration is not read back from its frame as itself"
    );

    match serde_json::to_vec(&declaration) {
        Ok(json) => match serde_json::from_slice::<DynamicDeclaration>(&json) {
            Err(refused) if !from_json => assert!(
                refused.to_string().contains("recursion limit exceeded"),
                "a declaration is not read back from its JSON: {refused}"
            ),
            read_back => assert_eq!(
                read_back.ok(),
                Some(declaration),
                "a declaration is not read back from its JSON as itself"
            ),
        },
        Err(_) => assert!(
            !from_json,
            "a declaration read from JSON is not written to JSON"
        ),
    }
});
