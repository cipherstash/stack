use std::collections::BTreeMap;

use vitaminc_prf::PrfKeyInit;
use vitaminc_protected::Protected;

use super::*;

#[test]
fn equality_is_defined_for_one_scalar_with_a_domain() {
    let prf = HmacSha256Prf::new(Protected::new([7; 32]));
    let derive = |value| equality(&prf, value, Context::empty());
    assert!(equality(&prf, 34u32, Context::empty()).is_ok());
    // A null has one term, whatever type it stands in for and whether
    // it is typed (a fixed-width type's) or plain (text's), and no value
    // has it (#1298).
    let null = equality(&prf, None::<u32>, Context::empty()).expect("a null has a term");
    for other in [
        equality(&prf, None::<i64>, Context::empty()),
        equality(&prf, None::<String>, Context::empty()),
        equality(&prf, None::<f64>, Context::empty()),
    ] {
        assert_eq!(other.expect("a null has a term"), null);
    }
    for value in [
        equality(&prf, 0u32, Context::empty()),
        equality(&prf, String::new(), Context::empty()),
    ] {
        assert_ne!(value.expect("a value has a term"), null);
    }
    for (what, refused) in [
        ("a boolean", equality(&prf, true, Context::empty())),
        (
            "a sequence of one",
            equality(&prf, vec![34u32], Context::empty()),
        ),
        (
            "a map of one",
            equality(&prf, BTreeMap::from([("a", 34u32)]), Context::empty()),
        ),
        (
            "a map of two",
            equality(
                &prf,
                BTreeMap::from([("a", 34u32), ("b", 35u32)]),
                Context::empty(),
            ),
        ),
    ] {
        assert!(
            matches!(refused, Err(TermError::NoEqualityTerm)),
            "{what}: {refused:?}"
        );
    }
    assert!(matches!(
        derive("a\u{378}b"),
        Err(TermError::Normalize(NormalizeError::UnassignedCodePoint))
    ));
}
