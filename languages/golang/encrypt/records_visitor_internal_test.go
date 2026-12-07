package encrypt

import (
	"errors"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// When a field's outputs come back as some other shape than a map, the
// error names the field, and holds none of the bytes.
func TestSealNamesAFieldWhoseOutputsAreNotAMap(t *testing.T) {
	p := &record.Plan{
		Context: []string{"users"},
		Fields:  []record.Field{{Name: "email", Identity: "email", Outputs: []record.Output{record.Ciphertext}}},
	}
	for _, tc := range []struct {
		name    string
		outputs any
	}{
		{"a leaf", Ciphertext{0xAB, 0xCD}},
		{"a sequence", []any{Ciphertext{0xAB, 0xCD}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, err := marshalCipherText([]any{map[string]any{"email": tc.outputs}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = frame.DecodeCipherText(answer, sealedRows{p: p, rows: 1})
			if !errors.Is(err, frame.ErrUnsupportedShape) {
				t.Fatalf("got %v, want ErrUnsupportedShape", err)
			}
			if !strings.Contains(err.Error(), `field "email"`) {
				t.Fatalf("the error does not name the field: %v", err)
			}
			if strings.Contains(strings.ToLower(err.Error()), "abcd") {
				t.Fatalf("the error holds the bytes: %v", err)
			}
		})
	}
}
