package frame

import (
	"encoding/hex"
	"encoding/json"
	"testing"
)

// checkWhole runs checkValue over buf as Unmarshal reads it: one value,
// and no bytes after it.
func checkWhole(buf []byte) error {
	r := &reader{buf: buf}
	if err := checkValue(r, 0); err != nil {
		return err
	}
	if !r.finished() {
		return ErrMalformed
	}
	return nil
}

// checkValue skips a passthrough that no visitor reads. It must refuse
// exactly what Unmarshal refuses: each value of the shared corpus, each
// malformed value, and each value cut short at any byte.
func TestCheckValueRefusesWhatUnmarshalRefuses(t *testing.T) {
	data, ok := readCorpus(t, valueCorpus)
	if !ok {
		t.Skip("no value corpus")
	}
	var corpus struct {
		Vectors    []struct{ Name, Transport string }
		Normalized []struct{ Name, Transport string }
		Malformed  []struct{ Name, Transport string }
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Name, Transport string }
	rows = append(rows, corpus.Vectors...)
	rows = append(rows, corpus.Normalized...)
	rows = append(rows, corpus.Malformed...)
	if len(rows) == 0 {
		t.Fatal("the corpus has no values")
	}
	for _, row := range rows {
		raw, err := hex.DecodeString(row.Transport)
		if err != nil {
			t.Fatal(err)
		}
		for end := 0; end <= len(raw); end++ {
			_, errDecode := Unmarshal(raw[:end])
			errCheck := checkWhole(raw[:end])
			if (errDecode == nil) != (errCheck == nil) {
				t.Fatalf("%s, cut at %d: checkValue %v, Unmarshal %v", row.Name, end, errCheck, errDecode)
			}
			if errCheck != nil && errCheck != ErrMalformed {
				t.Fatalf("%s, cut at %d: a refusal is ErrMalformed, got %v", row.Name, end, errCheck)
			}
		}
	}
}
