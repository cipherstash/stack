// Package value is a stand-in for the SDK's package value: the value types
// that a field can have, in addition to Go's own types. Package encrypt names
// them with aliases, as the SDK does.
package value

import "time"

type (
	Date struct {
		Year  int
		Month time.Month
		Day   int
	}
	Int128  [16]byte
	Uint128 [16]byte
	Decimal struct {
		Coefficient [12]byte
		Scale       uint8
		Negative    bool
	}
)
