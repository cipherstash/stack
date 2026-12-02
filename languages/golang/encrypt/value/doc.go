// Package value declares the values that the Stack Encrypt Go SDK reads and
// writes, beside Go's own types:
//
//   - The value types [Date], [Decimal], [Int128], [Uint128], [UUID], and
//     [Timestamp], with their parse functions.
//   - [Tagged], for a value of a logical type that this version does not
//     know.
//   - [Object] and [Field], for a decoded map. The fields are in the order
//     they were encoded.
//   - [Plain], for a passthrough value. A passthrough value is neither
//     encrypted nor authenticated.
//
// Package encrypt names the value types too: encrypt.Date is the same type
// as value.Date. Package frame, the codec, reads and writes these types.
//
// The package imports nothing outside the standard library. It was vitaminc's
// Go package vcvalue (github.com/cipherstash/vitaminc/bindings/go/vcvalue),
// and keeps its MIT licence.
package value
