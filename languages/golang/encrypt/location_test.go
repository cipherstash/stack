package encrypt_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// Seal refuses three things itself, before it sends a row to the engine:
//
//   - a key that is no field of the plan;
//   - a field with no value;
//   - a nil Encryptable on a field with no declared type.
//
// Each refusal names its location as the engine does for a record: one step,
// the field.
func TestSealNamesTheLocationOfARefusalItMakes(t *testing.T) {
	c := deterministicClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()
	plan := &record.Plan{Context: []string{"place"}, Fields: []record.Field{
		{Name: "email", Kind: record.String, Outputs: []record.Output{record.Ciphertext}},
		{Name: "v", Outputs: []record.Output{record.Ciphertext}},
	}}
	for _, tc := range []struct {
		reason, field string
		row           record.Source
	}{
		{"unknown_field", "nickname", record.Source{"email": "a@example.com", "v": cents(1), "nickname": "ada"}},
		{"field_missing", "email", record.Source{"v": cents(1)}},
		{"field_type", "v", record.Source{"email": "a@example.com", "v": (*cents)(nil)}},
	} {
		_, err := cipher.Seal(ctx, plan, []record.Source{tc.row})
		var d *encrypt.Diagnostic
		if !errors.Is(err, encrypt.ErrEncoding) || !errors.As(err, &d) || d.Reason() != tc.reason || d.Field() != tc.field {
			t.Fatalf("%s: Seal returned %v; want ErrEncoding with reason %s naming %q", tc.reason, err, tc.reason, tc.field)
		}
		if got, want := d.Location(), []encrypt.Step{encrypt.FieldStep(tc.field)}; !slices.Equal(got, want) {
			t.Errorf("%s: Location() = %v; want %v, the field alone", tc.reason, got, want)
		}
	}
}
