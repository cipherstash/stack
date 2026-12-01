package encrypt_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cipherstash/stack/languages/golang/encrypt/eql"
	"github.com/cipherstash/stack/languages/golang/encrypt/internal/testusers"
	"github.com/cipherstash/stack/languages/golang/encrypt/transcode"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// A spike, not for merging. It asks one question: can a Go type build an
// EQL value from the ciphertext tree, with no EQL code in the guest?
//
// testusers.Contact stores its email as the EQL type TextEq. The guest
// with the EQL types builds that value in Rust and returns finished JSON.
// plainContactPlan asks for the same field's ciphertext and equality term
// and names no EQL type. The Go TextEq builds the value from the tree.

// plainContactPlan is Contact's plan with no EQL type in it.
func plainContactPlan() *record.Plan {
	return &record.Plan{
		Context: []string{"users"},
		Fields: []record.Field{
			{Name: "email", Kind: record.String, Outputs: []record.Output{record.Ciphertext, record.Equality}},
			{Name: "notes", Kind: record.String, Outputs: []record.Output{record.Ciphertext}},
		},
	}
}

// encryptedContact is Contact as Go stores it: what stashgen would write.
type encryptedContact struct {
	Email transcode.TextEq
	Notes []byte
}

// contactVisitor builds an encryptedContact from one record of the tree:
// what stashgen would write beside the type.
type contactVisitor struct {
	transcode.Refuse[encryptedContact]
}

func (contactVisitor) Map(fields *transcode.MapAccess) (encryptedContact, error) {
	var out encryptedContact
	for {
		name, ok, err := fields.NextKey()
		if err != nil {
			return encryptedContact{}, err
		}
		if !ok {
			return out, nil
		}
		switch name {
		case "email":
			out.Email, err = transcode.NextValue(fields, transcode.TextEqOf("users", "email"))
		case "notes":
			out.Notes, err = transcode.NextValue(fields, transcode.SealedField())
		default:
			err = transcode.ErrUnsupportedShape
		}
		if err != nil {
			return encryptedContact{}, err
		}
	}
}

func contactSources() []record.Source {
	rows := make([]record.Source, len(contacts))
	for i, c := range contacts {
		rows[i] = record.Source{"email": c.Email, "notes": c.Notes}
	}
	return rows
}

func TestAGoTypeBuildsTheEQLValueRustBuilds(t *testing.T) {
	c := deterministicEQLClient(t)
	ctx := context.Background()
	cipher := c.DefaultKeyset()

	// Rust builds the EQL value: the guest runs TextEq's own plan.
	fromRust, err := testusers.EncryptContact(ctx, cipher, contacts)
	if err != nil {
		t.Fatal(err)
	}

	// Go builds it: the guest returns a tree, and the Go types read it.
	tree, err := cipher.SealTree(ctx, plainContactPlan(), contactSources())
	if err != nil {
		t.Fatal(err)
	}
	fromGo, err := transcode.Decode(tree, transcode.Seq[encryptedContact](contactVisitor{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(fromGo) != len(contacts) {
		t.Fatalf("%d rows for %d values", len(fromGo), len(contacts))
	}

	for i := range contacts {
		rust := decodeEnvelope(t, fromRust[i].Email)
		// The ciphertext is sealed under a fresh key each time, so the
		// two values differ in "c" and nowhere else. With Rust's "c" in
		// place of Go's, the two are the same bytes.
		withRustC := fromGo[i].Email
		withRustC.C = rust.C
		same, err := json.Marshal(withRustC)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(same, fromRust[i].Email) {
			t.Errorf("row %d: Go's value is not Rust's bytes:\n go   %s\n rust %s", i, same, fromRust[i].Email)
		}
		if fromGo[i].Email.HM != rust.HM {
			t.Errorf("row %d: hm differs: go %s, rust %s", i, fromGo[i].Email.HM, rust.HM)
		}
		if len(fromGo[i].Email.C) != len(rust.C) || !strings.HasPrefix(fromGo[i].Email.C, "stack-encrypt:1:") {
			t.Errorf("row %d: c is not the form Rust writes: %q", i, fromGo[i].Email.C)
		}
	}

	// Rust opens the value Go built, with TextEq's own decryption.
	asStored := make([]testusers.EncryptedContact, len(contacts))
	for i := range contacts {
		goJSON, err := json.Marshal(fromGo[i].Email)
		if err != nil {
			t.Fatal(err)
		}
		asStored[i] = testusers.EncryptedContact{
			ID:    contacts[i].ID,
			Email: eql.TextEq(goJSON),
			Notes: testusers.EncryptedContactNotes{Ciphertext: fromGo[i].Notes},
		}
	}
	opened, err := testusers.DecryptContact(ctx, cipher, asStored)
	if err != nil {
		t.Fatalf("Rust's TextEq does not open the value Go built: %v", err)
	}
	for i := range contacts {
		if opened[i] != contacts[i] {
			t.Errorf("row %d: opened %+v, want %+v", i, opened[i], contacts[i])
		}
	}

	// A control. Rust refuses a value whose "i" names another column, so
	// the open above did read what Go wrote.
	wrong := fromGo[0].Email
	wrong.I.C = "notes"
	wrongJSON, err := json.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	other := asStored[0]
	other.Email = eql.TextEq(wrongJSON)
	if _, err := testusers.DecryptContact(ctx, cipher, []testusers.EncryptedContact{other}); err == nil {
		t.Fatal("Rust opened a value stored under another column")
	}

	// The plan with no EQL type opens the value Rust built: the Go type
	// hands back the leaf inside "c".
	sealed := make([]record.Sealed, len(contacts))
	for i := range contacts {
		var rust transcode.TextEq
		if err := json.Unmarshal(fromRust[i].Email, &rust); err != nil {
			t.Fatal(err)
		}
		leaf, err := rust.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		sealed[i] = record.Sealed{
			"email": {Ciphertext: leaf},
			"notes": {Ciphertext: fromRust[i].Notes.Ciphertext},
		}
	}
	sources, err := cipher.Open(ctx, plainContactPlan(), sealed)
	if err != nil {
		t.Fatalf("the plain plan does not open the value Rust built: %v", err)
	}
	for i := range contacts {
		if sources[i]["email"] != contacts[i].Email || sources[i]["notes"] != contacts[i].Notes {
			t.Errorf("row %d: opened %v", i, sources[i])
		}
	}

	writeVector(t, tree, fromGo)
}

// transcodeVector is one recorded tree and the values a binding must build
// from it. The TypeScript spike reads the same file, so the two bindings
// are held to the same bytes.
type transcodeVector struct {
	Comment string            `json:"comment"`
	Table   string            `json:"table"`
	Tree    string            `json:"tree_hex"`
	Rows    []transcodeVecRow `json:"rows"`
}

type transcodeVecRow struct {
	Email string `json:"email_json"`
	Notes string `json:"notes_leaf_hex"`
}

const vectorPath = "transcode/testdata/contact_tree.json"

// writeVector records the tree when SPIKE_UPDATE_VECTOR=1.
func writeVector(t *testing.T, tree []byte, rows []encryptedContact) {
	t.Helper()
	if os.Getenv("SPIKE_UPDATE_VECTOR") != "1" {
		return
	}
	v := transcodeVector{
		Comment: "A spike's test vector. One batch of Contact rows as the guest returned it, and what a binding builds from it.",
		Table:   "users",
		Tree:    hex.EncodeToString(tree),
	}
	for _, row := range rows {
		email, err := json.Marshal(row.Email)
		if err != nil {
			t.Fatal(err)
		}
		v.Rows = append(v.Rows, transcodeVecRow{Email: string(email), Notes: hex.EncodeToString(row.Notes)})
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(vectorPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
