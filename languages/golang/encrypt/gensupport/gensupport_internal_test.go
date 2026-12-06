package gensupport

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/encrypt/value"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

func TestDeclarationLowersToTheEnginesPlan(t *testing.T) {
	d := Declare("users").
		Passthrough("id").
		EncryptIndex("age", Uint32, encrypt.Equality, encrypt.Ore).
		EncryptIndex("email", String, encrypt.Equality, encrypt.Match()).
		Encrypt("notes", String).
		Index("score", Int64, encrypt.Ope).
		Omit("internal")
	plan, err := d.plan()
	if err != nil {
		t.Fatal(err)
	}
	want := &record.Plan{Context: []string{"users"}, Fields: []record.Field{
		{Name: "age", Kind: record.Uint32, Outputs: []record.Output{record.Ciphertext, record.Equality, record.Ore}},
		{Name: "email", Kind: record.String, Outputs: []record.Output{record.Ciphertext, record.Equality, record.Match}},
		{Name: "notes", Kind: record.String, Outputs: []record.Output{record.Ciphertext}},
		{Name: "score", Kind: record.Int64, Outputs: []record.Output{record.Ope}},
	}}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v", plan)
	}
	// Passthrough and omitted fields stay on the host; the engine never
	// hears of them.
	if plan.Field("id") != nil || plan.Field("internal") != nil {
		t.Fatal("a passthrough or omitted field reached the plan")
	}
	// An opaque declaration is one untyped field.
	op, err := DeclareOpaque("documents/v2/body").plan()
	if err != nil {
		t.Fatal(err)
	}
	if len(op.Fields) != 1 || op.Fields[0].Name != OpaqueField || op.Fields[0].Kind != record.Bytes || op.Descriptor(op.Fields[0]) != "documents/v2/body/value" {
		t.Fatalf("opaque plan = %+v", op)
	}
	// Identity pins the context part.
	id, err := Declare("individuals").Encrypt("medicare_number", String).Identity("medicare_number", "medicare_no").plan()
	if err != nil {
		t.Fatal(err)
	}
	if id.Descriptor(id.Fields[0]) != "individuals/medicare_no" {
		t.Fatalf("identity: %q", id.Descriptor(id.Fields[0]))
	}
}

func TestDeclarationRefusals(t *testing.T) {
	cases := map[string]Declaration{
		"empty context":             Declare(""),
		"context not a label":       Declare("users/1x"),
		"field twice":               Declare("u").Encrypt("a", String).Encrypt("a", String),
		"no name":                   Declare("u").Encrypt("", String),
		"indexed with no index":     Declare("u").EncryptIndex("a", String),
		"opaque with another field": DeclareOpaque("u").Encrypt("a", String),
		"identity of no field":      Declare("u").Encrypt("a", String).Identity("b", "x"),
		"seals nothing":             Declare("u").Passthrough("id"),
		"EQL type unnamed":          Declare("u").EncryptInto("email", String, ""),
		"json index":                Declare("u").EncryptIndex("a", String, encrypt.JSON()), //nolint:staticcheck // the deprecated index is still refused
		"name not a label":          Declare("u").Encrypt("1a", String),
	}
	for name, d := range cases {
		if _, err := d.plan(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// encrypt_into lowers to the plan's target form: the EQL type's name,
	// no outputs. Whether the engine holds the type is the engine's answer,
	// at the first call.
	p, err := Declare("u").EncryptInto("email", String, "TextEq").plan()
	if err != nil {
		t.Fatalf("encrypt_into: %v", err)
	}
	if f := p.Field("email"); f == nil || f.Target != "TextEq" || len(f.Outputs) != 0 || f.Kind != record.String {
		t.Fatalf("encrypt_into lowered to %+v", p.Fields)
	}
}

func TestConvertStaysWithinAFamily(t *testing.T) {
	var u8 uint8
	if err := convert(uint32(7), &u8); err != nil || u8 != 7 {
		t.Fatalf("uint32 -> uint8: %v %d", err, u8)
	}
	if err := convert(uint32(300), &u8); err == nil {
		t.Fatal("300 fit a uint8")
	}
	var i int
	if err := convert(int64(-5), &i); err != nil || i != -5 {
		t.Fatalf("int64 -> int: %v %d", err, i)
	}
	if err := convert(uint64(1<<63), &i); err == nil {
		t.Fatal("2^63 fit an int")
	}
	var u uint
	if err := convert(int32(-1), &u); err == nil {
		t.Fatal("-1 fit a uint")
	}
	var s string
	if err := convert(int32(1), &s); err == nil {
		t.Fatal("an integer became a string")
	}
	var f32 float32
	if err := convert(float64(1.5), &f32); err != nil || f32 != 1.5 {
		t.Fatalf("float64 -> float32: %v %v", err, f32)
	}
	var b []byte
	src := []byte{1, 2}
	if err := convert(src, &b); err != nil {
		t.Fatal(err)
	}
	src[0] = 9
	if b[0] != 1 {
		t.Fatal("convert aliased the decoded slice")
	}
	var tags []string
	if err := convert([]any{"a", "b"}, &tags); err != nil || !reflect.DeepEqual(tags, []string{"a", "b"}) {
		t.Fatalf("[]string: %v %v", err, tags)
	}
	if err := convert([]any{"a", 1}, &tags); err == nil {
		t.Fatal("a mixed array became []string")
	}
	var vals Values
	obj := value.Object{{Key: "title", Value: "x"}, {Key: "inner", Value: value.Object{{Key: "n", Value: int64(1)}}}}
	if err := convert(obj, &vals); err != nil {
		t.Fatal(err)
	}
	if vals["title"] != "x" || vals["inner"].(Values)["n"] != int64(1) {
		t.Fatalf("Values = %#v", vals)
	}
	type unsupported struct{ A int }
	var x unsupported
	if err := convert(obj, &x); err == nil {
		t.Fatal("a struct target was accepted")
	}
	// An opaque value is a storage blob of the generated shape type, and
	// decodes straight into it.
	type shape struct {
		Title string            `vc:"title" json:"title"`
		N     int32             `vc:"n" json:"n"`
		Tags  []string          `vc:"tags" json:"tags"`
		Inner map[string]string `vc:"inner" json:"inner"`
	}
	encoded, err := opaqueBytes(shape{Title: "x", N: 4, Tags: []string{"a"}, Inner: map[string]string{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(encoded, frame.StorageHeader[:]) {
		t.Fatalf("opaqueBytes wrote % x, not a version 1 storage blob", encoded[:4])
	}
	var back shape
	if err := Opaque(Values{OpaqueField: encoded}, &back); err != nil || back.Title != "x" || back.N != 4 || back.Inner["k"] != "v" {
		t.Fatalf("Opaque: %v %+v", err, back)
	}
	// A value an earlier release sealed is the JSON document it wrote, and
	// still opens.
	var legacy shape
	if err := Opaque(Values{OpaqueField: []byte(`{"title":"x","n":4,"tags":["a"],"inner":{"k":"v"}}`)}, &legacy); err != nil || !reflect.DeepEqual(legacy, back) {
		t.Fatalf("Opaque of a JSON document: %v %+v", err, legacy)
	}
	// A blob of a storage version this release does not read is refused as
	// such, not misread as JSON.
	future := append([]byte(nil), encoded...)
	future[3] = frame.StorageVersion + 1
	if err := Opaque(Values{OpaqueField: future}, &back); !errors.Is(err, encrypt.ErrEncoding) || !errors.Is(err, frame.ErrUnsupportedVersion) {
		t.Fatalf("Opaque of a version %d blob: %v", frame.StorageVersion+1, err)
	}
	// A value that is neither a storage blob nor a JSON object (a JSON
	// array, a header cut short of its "S", nothing at all) is refused as
	// such, by neither reader.
	for _, neither := range [][]byte{[]byte("[]"), []byte("VC"), []byte("VC\x01"), {}, []byte("null")} {
		err := Opaque(Values{OpaqueField: neither}, &back)
		if !errors.Is(err, encrypt.ErrEncoding) || !strings.Contains(err.Error(), "neither a storage blob nor a JSON document") {
			t.Fatalf("Opaque of %q: %v", neither, err)
		}
	}
	if err := Opaque(Values{OpaqueField: "not bytes"}, &back); err == nil {
		t.Fatal("Opaque accepted a string")
	}
	if err := Opaque(Values{}, &back); err == nil {
		t.Fatal("Opaque found a missing field")
	}
	// A passthrough value of any type comes back as it is.
	when := time.Date(2026, 10, 6, 1, 2, 3, 0, time.UTC)
	gotTime, err := Get[time.Time](Values{"at": when}, "at")
	if err != nil || !gotTime.Equal(when) {
		t.Fatalf("Get[time.Time] = %v %v", gotTime, err)
	}
	type defined string
	gotDefined, err := Get[defined](Values{"d": defined("x")}, "d")
	if err != nil || gotDefined != "x" {
		t.Fatalf("Get[defined] = %v %v", gotDefined, err)
	}
	// A defined type is read at its underlying type when the value is the
	// engine's wire value.
	if got, err := Get[defined](Values{"d": "x"}, "d"); err != nil || got != "x" {
		t.Fatalf("Get[defined] from the wire = %v %v", got, err)
	}
	got, err := Get[uint8](Values{"age": uint32(3)}, "age")
	if err != nil || got != 3 {
		t.Fatalf("Get = %v %v", got, err)
	}
	if _, err := Get[uint8](Values{}, "age"); err == nil {
		t.Fatal("Get found a missing field")
	}
	p, err := Passthrough[int64](Record{"id": {Value: int64(4)}}, "id")
	if err != nil || p != 4 {
		t.Fatalf("Passthrough = %v %v", p, err)
	}
	if _, err := Passthrough[int64](Record{"id": {Value: "4"}}, "id"); err == nil {
		t.Fatal("Passthrough converted a string")
	}
}

type user struct {
	ID    int64
	Email string
	Note  string
}

type encryptedUser struct {
	ID    int64
	Email Output
	Note  encrypt.Ciphertext
}

func userCodec() *Codec[user, encryptedUser] {
	return New(Generated[user, encryptedUser]{
		TypeName:    "User",
		Declaration: Declare("users").Passthrough("id").EncryptIndex("email", String, encrypt.Equality).Encrypt("note", String).Omit("internal"),
		Source:      func(u user) Values { return Values{"id": u.ID, "email": u.Email, "note": u.Note} },
		Seal: func(rec Record) (encryptedUser, error) {
			id, err := Passthrough[int64](rec, "id")
			return encryptedUser{ID: id, Email: rec["email"], Note: rec["note"].Ciphertext}, err
		},
		Open: func(e encryptedUser) Record {
			return Record{"id": {Value: e.ID}, "email": {Ciphertext: e.Email.Ciphertext}, "note": {Ciphertext: e.Note}}
		},
		Value: func(e encryptedUser, vals Values) (user, error) {
			var u user
			var err error
			if u.ID, err = Get[int64](vals, "id"); err != nil {
				return user{}, err
			}
			if u.Email, err = Get[string](vals, "email"); err != nil {
				return user{}, err
			}
			if u.Note, err = Get[string](vals, "note"); err != nil {
				return user{}, err
			}
			return u, nil
		},
	})
}

// A value that does not fit its Go type is decrypted plaintext: the error
// names the types and wraps ErrEncoding, and never holds the value.
func TestDecryptErrorsHoldNoPlaintext(t *testing.T) {
	cases := []struct {
		name  string
		value any
		read  func(Values) error
		leak  string
	}{
		{"uint8 range", uint32(300), func(v Values) error { _, err := Get[uint8](v, "f"); return err }, "300"},
		{"int range", uint64(1<<63 + 4242), func(v Values) error { _, err := Get[int](v, "f"); return err }, "4242"},
		{"negative uint", int64(-4242), func(v Values) error { _, err := Get[uint](v, "f"); return err }, "4242"},
		{"float32 range", float64(4.242e300), func(v Values) error { _, err := Get[float32](v, "f"); return err }, "4.242"},
		{"json int", json.Number("4242.5"), func(v Values) error { _, err := Get[int64](v, "f"); return err }, "4242"},
		{"json uint", json.Number("-4242"), func(v Values) error { _, err := Get[uint64](v, "f"); return err }, "4242"},
		{"json float", json.Number("4242e999"), func(v Values) error { _, err := Get[float64](v, "f"); return err }, "4242"},
		{"map key", Values{"secret-key-4242": "x"}, func(v Values) error { _, err := Get[map[string]int](v, "f"); return err }, "4242"},
		{"opaque JSON bytes", []byte(`{"n":4242}`), func(v Values) error {
			var out struct{ N uint8 }
			return Opaque(Values{OpaqueField: v["f"]}, &out)
		}, "4242"},
		{"opaque storage bytes", mustStorage(t, struct {
			N uint32 `vc:"n"`
		}{4242}), func(v Values) error {
			var out struct {
				N uint8 `vc:"n"`
			}
			return Opaque(Values{OpaqueField: v["f"]}, &out)
		}, "4242"},
	}
	for _, tc := range cases {
		err := tc.read(Values{"f": tc.value})
		if err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
		if !errors.Is(err, encrypt.ErrEncoding) {
			t.Errorf("%s: %v does not wrap ErrEncoding", tc.name, err)
		}
		if strings.Contains(err.Error(), tc.leak) {
			t.Errorf("%s: the error holds the value: %v", tc.name, err)
		}
	}
	// A value the storage profile has no form for is ErrEncoding, and the
	// error names the class, not the value.
	if _, err := opaqueBytes(struct{ C chan int }{make(chan int)}); !errors.Is(err, encrypt.ErrEncoding) {
		t.Errorf("opaqueBytes chan: %v", err)
	}
	// A field a blob lacks (one added to the struct since the row was
	// sealed) reads as its zero value, as the generated `vc:",default"`
	// tags say; a field the struct no longer has is skipped.
	old := mustStorage(t, struct {
		N    uint32 `vc:"n,default"`
		Gone string `vc:"gone,default"`
	}{N: 7, Gone: "x"})
	var grown struct {
		N   uint32 `vc:"n,default"`
		New string `vc:"new,default"`
	}
	if err := Opaque(Values{OpaqueField: old}, &grown); err != nil || grown.N != 7 || grown.New != "" {
		t.Fatalf("a grown struct read %+v, %v", grown, err)
	}
	// A blob of a later storage version fails with
	// encrypt.ErrStorageVersion. A program checks for that error with
	// errors.Is.
	later := append([]byte(nil), old...)
	later[3]++
	if err := Opaque(Values{OpaqueField: later}, &grown); !errors.Is(err, encrypt.ErrStorageVersion) || !errors.Is(err, encrypt.ErrEncoding) {
		t.Fatalf("a later version: %v", err)
	}
	// The storage profile writes a float by its bits: NaN and the
	// infinities, which encoding/json refused, are values like any other.
	blob, err := opaqueBytes(struct{ F float64 }{math.NaN()})
	if err != nil {
		t.Fatalf("opaqueBytes NaN: %v", err)
	}
	var nan struct{ F float64 }
	if err := Opaque(Values{OpaqueField: blob}, &nan); err != nil || !math.IsNaN(nan.F) {
		t.Fatalf("NaN came back as %v, %v", nan.F, err)
	}
}

// A pointer to a type with MarshalText and UnmarshalText (*time.Time) is
// written as its element's text, nil as null, and read back into a new
// element: what stashgen accepts such a field on the strength of.
func TestAnOpaqueStructCarriesAPointerToATextType(t *testing.T) {
	at := time.Date(2026, 10, 26, 5, 3, 16, 0, time.UTC)
	type stamped struct {
		At  *time.Time   `vc:"at,default"`
		Ats []*time.Time `vc:"ats,default"`
	}
	blob, err := opaqueBytes(stamped{At: &at, Ats: []*time.Time{&at, nil}})
	if err != nil {
		t.Fatal(err)
	}
	var got stamped
	if err := Opaque(Values{OpaqueField: blob}, &got); err != nil {
		t.Fatal(err)
	}
	if got.At == nil || !got.At.Equal(at) || len(got.Ats) != 2 || got.Ats[0] == nil || !got.Ats[0].Equal(at) || got.Ats[1] != nil {
		t.Fatalf("*time.Time came back as %+v", got)
	}
}

// mustStorage is v as a storage blob.
func mustStorage(t *testing.T, v any) []byte {
	t.Helper()
	b, err := frame.MarshalStorage(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSplitFailsClosedInBothDirections(t *testing.T) {
	c := userCodec()
	if c.err != nil {
		t.Fatal(c.err)
	}
	row, keep, err := c.split(Values{"id": int64(1), "email": "a", "note": "b"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(row, record.Source{"email": "a", "note": "b"}) || !reflect.DeepEqual(keep, map[string]any{"id": int64(1)}) {
		t.Fatalf("split = %v %v", row, keep)
	}
	if _, _, err := c.split(Values{"id": int64(1), "email": "a"}); err == nil || !strings.Contains(err.Error(), `no field "note"`) {
		t.Fatalf("missing field: %v", err)
	}
	if _, _, err := c.split(Values{"id": int64(1), "email": "a", "note": "b", "stray": 1}); err == nil || !strings.Contains(err.Error(), `"stray"`) {
		t.Fatalf("extra field: %v", err)
	}
}

func TestNewReportsAnIncompleteFileAndABadDeclarationOnFirstUse(t *testing.T) {
	c := New(Generated[user, encryptedUser]{TypeName: "User", Declaration: Declare("users").Encrypt("a", String)})
	if _, err := c.Encrypt(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("incomplete: %v", err)
	}
	bad := userCodec()
	bad.g.Declaration = Declare("")
	bad.plan, bad.err = bad.g.Declaration.plan()
	if _, err := bad.Decrypt(t.Context(), nil, nil); err == nil {
		t.Fatal("a bad declaration was not reported")
	}
	// No cipher: a programming error, reported, not a nil dereference.
	if _, err := userCodec().Encrypt(t.Context(), nil, []user{{}}); err == nil {
		t.Fatal("a nil cipher was accepted")
	}
	if _, err := userCodec().Decrypt(t.Context(), nil, []encryptedUser{{}}); err == nil {
		t.Fatal("a nil decrypter was accepted")
	}
}

type status string

// Every type the generator accepts on a sealed field, and every type JSON
// hands back for an opaque one, reads through Get. The reviewer's cases.
func TestGetReadsEveryTypeTheGeneratorAccepts(t *testing.T) {
	type labels map[string]string
	cases := map[string]func() error{
		"named string": func() error { v, err := Get[status](Values{"v": "active"}, "v"); return check(err, v == "active") },
		"named int64":  func() error { v, err := Get[time.Duration](Values{"v": int64(5)}, "v"); return check(err, v == 5) },
		"named int16":  func() error { v, err := Get[Score](Values{"v": int32(-3)}, "v"); return check(err, v == -3) },
		"named []byte": func() error { v, err := Get[Blob](Values{"v": []byte{1}}, "v"); return check(err, len(v) == 1) },
		"[]int": func() error {
			v, err := Get[[]int](Values{"v": []any{json.Number("1")}}, "v")
			return check(err, len(v) == 1 && v[0] == 1)
		},
		"[]int from wire": func() error { v, err := Get[[]int](Values{"v": []any{int64(2)}}, "v"); return check(err, v[0] == 2) },
		"[]float32": func() error {
			v, err := Get[[]float32](Values{"v": []any{json.Number("1.5")}}, "v")
			return check(err, v[0] == 1.5)
		},
		"[]status": func() error { v, err := Get[[]status](Values{"v": []any{"a"}}, "v"); return check(err, v[0] == "a") },
		"[2]uint8": func() error {
			v, err := Get[[2]uint8](Values{"v": []any{json.Number("9"), json.Number("8")}}, "v")
			return check(err, v == [2]uint8{9, 8})
		},
		"map[string]string": func() error {
			v, err := Get[map[string]string](Values{"v": map[string]any{"a": "b"}}, "v")
			return check(err, v["a"] == "b")
		},
		"named map": func() error {
			v, err := Get[labels](Values{"v": map[string]any{"a": "b"}}, "v")
			return check(err, v["a"] == "b")
		},
		"map[string]int": func() error {
			v, err := Get[map[string]int](Values{"v": value.Object{{Key: "a", Value: int64(3)}}}, "v")
			return check(err, v["a"] == 3)
		},
		"exact passthrough": func() error {
			v, err := Get[time.Time](Values{"v": time.Unix(1, 0)}, "v")
			return check(err, v.Unix() == 1)
		},
	}
	for name, get := range cases {
		if err := get(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// And the refusals stay refusals.
	if _, err := Get[status](Values{"v": int64(1)}, "v"); err == nil {
		t.Error("an integer became a named string")
	}
	if _, err := Get[[]int8](Values{"v": []any{int64(300)}}, "v"); err == nil {
		t.Error("300 fit an int8 element")
	}
	if _, err := Get[map[int]string](Values{"v": map[string]any{"a": "b"}}, "v"); err == nil {
		t.Error("a map with integer keys was read from a wire object")
	}
}

type (
	Score int16
	Blob  []byte
)

func check(err error, ok bool) error {
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("wrong value")
	}
	return nil
}

// A value sealed at an EQL integer type's kind is converted to it on the
// host: any Go integer of a value that fits, from a narrower type or a wider
// one, and a value that does not fit is refused with ErrEncoding, naming the
// kind and not the value (ADR-0002).
func TestAsKindConvertsAnIntegerThatFitsAndRefusesOneThatDoesNot(t *testing.T) {
	for _, c := range []struct {
		kind Kind
		in   any
		want any
	}{
		{Int32, int8(-7), int32(-7)},
		{Int32, uint16(65535), int32(65535)},
		{Int32, int64(math.MaxInt32), int32(math.MaxInt32)},
		{Int32, int(math.MinInt32), int32(math.MinInt32)},
		{Int64, uint32(math.MaxUint32), int64(math.MaxUint32)},
		{Int64, uint64(math.MaxInt64), int64(math.MaxInt64)},
		{Int8, int8(3), int8(3)},
		{String, "s", "s"},
	} {
		got, err := asKind(c.kind, c.in)
		if err != nil || got != c.want {
			t.Errorf("asKind(%s, %T) = %v (%T), %v; want %v (%T)", c.kind, c.in, got, got, err, c.want, c.want)
		}
	}
	for _, c := range []struct {
		kind Kind
		in   any
	}{
		{Int32, int64(math.MaxInt32) + 1},
		{Int32, int64(math.MinInt32) - 1},
		{Int32, uint32(math.MaxUint32)},
		{Int64, uint64(math.MaxInt64) + 1},
		{Uint8, int8(-1)},
	} {
		_, err := asKind(c.kind, c.in)
		if !errors.Is(err, encrypt.ErrEncoding) {
			t.Errorf("asKind(%s, %T out of range) = %v, want ErrEncoding", c.kind, c.in, err)
		}
		if err != nil && strings.Contains(err.Error(), fmt.Sprint(c.in)) {
			t.Errorf("asKind's error names the value: %v", err)
		}
	}
}

// encodedInt is an integer type that writes itself, as an int32 of its value
// plus 100.
type encodedInt int16

func (v encodedInt) EncryptValue(enc encrypt.Encoder) error {
	enc.Int32(int32(v) + 100)
	return nil
}

// A value whose type writes itself crosses as it is, whatever the kind: a
// conversion to a built-in integer would drop its EncryptValue, so a write
// would store one value and a query, which keeps it, ask for another.
func TestAsKindLeavesAValueThatWritesItself(t *testing.T) {
	for _, kind := range []Kind{Int16, Int32, Int64} {
		got, err := asKind(kind, encodedInt(7))
		if err != nil || got != encodedInt(7) {
			t.Errorf("asKind(%s, encodedInt(7)) = %v (%T), %v; want encodedInt(7)", kind, got, got, err)
		}
	}
}

// googleUUID stands for a UUID type of another package, github.com/google/uuid.UUID
// say: sixteen bytes and no EncryptValue.
type googleUUID [16]byte

// The value of a UUID field crosses to the engine as an encrypt.UUID. The
// codec writes an encrypt.UUID with the logical type uuid. A value of any
// other type whose underlying type is [16]byte is converted first. Without
// the conversion, the codec would write such a value as plain bytes. The
// engine would refuse those bytes.
//
// A value of any other kind is not converted, and the engine refuses it.
func TestAsKindMakesASixteenByteArrayAUUID(t *testing.T) {
	id := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	for _, in := range []any{id, googleUUID(id), encrypt.UUID(id)} {
		got, err := asKind(UUID, in)
		if err != nil || got != encrypt.UUID(id) {
			t.Errorf("asKind(UUID, %T) = %v (%T), %v; want an encrypt.UUID", in, got, got, err)
		}
	}
	for _, in := range []any{id[:], [15]byte{}, "0102", encodedInt(7), encrypt.Int128(id)} {
		got, err := asKind(UUID, in)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(in) {
			t.Errorf("asKind(UUID, %T) = %v (%T), %v; want it unchanged", in, got, got, err)
		}
	}
	// A sixteen-byte array is a UUID only in a UUID field.
	if got, err := asKind(Bytes, id); err != nil || got != id {
		t.Errorf("asKind(Bytes, [16]byte) = %v (%T), %v; want it unchanged", got, got, err)
	}
}

// EncryptNull seals nil only for a field that stores it as a sealed null.
// Under null=sql nil is SQL NULL, and a field of no null mode has no nil,
// so both are refused before any cipher is used.
func TestEncryptNullOnlyForASealedNull(t *testing.T) {
	d := Declare("people").
		EncryptIndex("age", Int32, encrypt.Equality).Null("age", NullSealed).
		Encrypt("nick", String).Null("nick", NullSQL).
		Encrypt("score", Int64)
	for _, name := range []string{"nick", "score"} {
		_, err := NewField[int64](d, name).EncryptNull(context.Background(), nil)
		if !errors.Is(err, encrypt.ErrEncoding) || !strings.Contains(err.Error(), "null=sealed") {
			t.Fatalf("%s: EncryptNull = %v", name, err)
		}
	}
	// A sealed null passes the check and reaches the cipher.
	_, err := NewField[int32](d, "age").EncryptNull(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "EncryptNull needs a cipher") {
		t.Fatalf("age: EncryptNull = %v", err)
	}
}

// TestOpaqueReadsARustWrittenBlob is the Go half of the storage exchange
// with Rust's stack-encrypt: the blob its OpaqueBlob<Profile> writes
// (pinned as RUST_BLOB in packages/stack-encrypt/tests/opaque_blob.rs,
// where this struct's Go-written bytes are read in turn) opens into the
// Go shape, Rust's Some marker included. The two SDKs share the storage
// profile, so an opaque column is one format whichever wrote it.
func TestOpaqueReadsARustWrittenBlob(t *testing.T) {
	type profile struct {
		Name     string   `vc:"name"`
		Age      uint32   `vc:"age"`
		Tags     []string `vc:"tags"`
		Nickname *string  `vc:"nickname"`
	}
	rust, err := hex.DecodeString("56435301f104000000040000006e616d650a0c000000416461204c6f76656c6163650300000061676506240000000400000074616773f0020000000a050000006d617468730a07000000656e67696e6573080000006e69636b6e616d65f50a03000000616461")
	if err != nil {
		t.Fatal(err)
	}
	var got profile
	if err := Opaque(Values{OpaqueField: rust}, &got); err != nil {
		t.Fatalf("Opaque of a Rust-written blob: %v", err)
	}
	if got.Name != "Ada Lovelace" || got.Age != 36 || !reflect.DeepEqual(got.Tags, []string{"maths", "engines"}) || got.Nickname == nil || *got.Nickname != "ada" {
		t.Fatalf("Opaque of a Rust-written blob = %+v", got)
	}
	// Rust writes every Some with the storage profile's marker; Go writes
	// a non-nil pointer as the bare value. The bytes differ in that one
	// byte, and both read as the same value here.
	nick := "ada"
	ours, err := frame.MarshalStorage(profile{Name: "Ada Lovelace", Age: 36, Tags: []string{"maths", "engines"}, Nickname: &nick})
	if err != nil {
		t.Fatal(err)
	}
	// Pin Go's own bytes as well, so a change in the Go writer fails here
	// and not only in the Rust suite (GO_BLOB_SOME in tests/opaque_blob.rs).
	if goHex := hex.EncodeToString(ours); goHex != "56435301f104000000040000006e616d650a0c000000416461204c6f76656c6163650300000061676506240000000400000074616773f0020000000a050000006d617468730a07000000656e67696e6573080000006e69636b6e616d650a03000000616461" {
		t.Fatalf("Go wrote %s; it no longer matches GO_BLOB_SOME", goHex)
	}
	if len(ours)+1 != len(rust) {
		t.Fatalf("Go wrote %d bytes, Rust %d; expected to differ by the one Some marker", len(ours), len(rust))
	}
	var back profile
	if err := Opaque(Values{OpaqueField: ours}, &back); err != nil || !reflect.DeepEqual(back, got) {
		t.Fatalf("Opaque of the Go-written blob: %v %+v", err, back)
	}
}

// A field of map type can have a stored value that decrypts to something
// that is not an object. An example is a row written by another SDK, or by
// an older struct. Decrypt refuses that value as malformed input. The error
// names the field and the Go type that needs an object.
//
// The error never names the kind that the value decrypted to. That kind was
// inside the ciphertext, so it is part of the plaintext.
func TestAMapFieldThatOpensAsAnotherKindNamesNoKind(t *testing.T) {
	asAny := func(vals Values, name string) error { _, err := Get[map[string]any](vals, name); return err }
	asValues := func(vals Values, name string) error { _, err := Get[Values](vals, name); return err }
	asInts := func(vals Values, name string) error { _, err := Get[map[string]int64](vals, name); return err }
	for _, tc := range []struct {
		read  func(Values, string) error
		value any
		want  string
	}{
		{asAny, []any{"secret"}, "map[string]any"},
		{asAny, "secret", "map[string]any"},
		{asValues, int64(7), "gensupport.Values"},
		{asInts, []any{"secret"}, "map[string]int64"},
	} {
		err := tc.read(Values{"tags": tc.value}, "tags")
		if !errors.Is(err, encrypt.ErrEncoding) {
			t.Fatalf("%T for %s: %v, want ErrEncoding", tc.value, tc.want, err)
		}
		want := fmt.Sprintf(`gensupport: decrypt: field "tags": cipherstash: malformed input: the decrypted value is not an object, and %s needs an object`, tc.want)
		if err.Error() != want {
			t.Errorf("message:\n got %q\nwant %q", err.Error(), want)
		}
		assertNamesNoKind(t, err)
	}
}

// assertNamesNoKind fails the test if a decrypt error names the kind that
// the value decrypted to, or contains the value.
func assertNamesNoKind(t *testing.T, err error) {
	t.Helper()
	for _, kind := range []string{"a list", "a string", "a number", "bytes", "null", "nothing", "interface", "elements", "secret", "7"} {
		if strings.Contains(err.Error(), kind) {
			t.Errorf("%q in %v", kind, err)
		}
	}
}

// When a document field decrypts to something that is not its JSON text,
// the decrypt error names the field. The error never names the kind that
// the value decrypted to.
func TestADocumentFieldThatOpensAsAnotherKindNamesNoKind(t *testing.T) {
	for _, v := range []any{"secret", int64(7), []any{"secret"}} {
		_, err := GetDocument[map[string]any](Values{"doc": v}, "doc")
		want := `gensupport: decrypt: field "doc": cipherstash: malformed input: the decrypted value is not JSON text`
		if !errors.Is(err, encrypt.ErrEncoding) || err.Error() != want {
			t.Errorf("%T: message:\n got %v\nwant %q", v, err, want)
		}
		assertNamesNoKind(t, err)
	}
	_, err := GetDocument[map[string]any](Values{"doc": []byte("{")}, "doc")
	if err == nil || !strings.HasPrefix(err.Error(), `gensupport: decrypt: field "doc": `) {
		t.Errorf("JSON that does not decode: %v", err)
	}
}

// Every other error about a decrypted value names the type that the field
// needs. The error never names the kind that the value decrypted to, or the
// number of elements in the value. The cases are:
//
//   - a null for a type that does not take a null
//   - a list or an array of another kind or length
//   - a value of another type
//   - an opaque value that is not bytes
func TestAnOpenedValueOfAnotherTypeNamesNoKind(t *testing.T) {
	read := func(get func(Values) error, v any) error {
		return get(Values{"f": v})
	}
	type flag bool
	for _, tc := range []struct {
		name string
		get  func(Values) error
		v    any
		want string
	}{
		{"a null for an integer", func(vals Values) error { _, err := Get[int32](vals, "f"); return err }, nil, "the decrypted value is not of type int32"},
		{"a value for a list", func(vals Values) error { _, err := Get[[]flag](vals, "f"); return err }, "secret", "the decrypted value is not of type []gensupport.flag"},
		{"a longer list for an array", func(vals Values) error { _, err := Get[[2]flag](vals, "f"); return err }, []any{true, true, true, true, true, true, true}, "the decrypted value is not of type [2]gensupport.flag"},
		{"a list for an array", func(vals Values) error { _, err := Get[[2]flag](vals, "f"); return err }, "secret", "the decrypted value is not of type [2]gensupport.flag"},
		{"a value for a struct", func(vals Values) error { _, err := Get[struct{ A int32 }](vals, "f"); return err }, "secret", "the decrypted value is not of type struct { A int32 }"},
		{"a list for a bool", func(vals Values) error { _, err := Get[bool](vals, "f"); return err }, []any{"secret"}, "the decrypted value is not of type bool"},
	} {
		err := read(tc.get, tc.v)
		if !errors.Is(err, encrypt.ErrEncoding) {
			t.Fatalf("%s: %v, want ErrEncoding", tc.name, err)
		}
		want := `gensupport: decrypt: field "f": cipherstash: malformed input: ` + tc.want
		if err.Error() != want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, err.Error(), want)
		}
		assertNamesNoKind(t, err)
	}
	var out struct{ A int32 }
	err := Opaque(Values{OpaqueField: "secret"}, &out)
	want := "gensupport: cipherstash: malformed input: the decrypted opaque value is not bytes"
	if !errors.Is(err, encrypt.ErrEncoding) || err == nil || err.Error() != want {
		t.Errorf("opaque:\n got %v\nwant %q", err, want)
	}
	if err != nil && (strings.Contains(err.Error(), "string") || strings.Contains(err.Error(), "secret")) {
		t.Errorf("the opaque refusal names what it opened as: %v", err)
	}
}

// A match index's options reach the field's plan, and a match index with
// none leaves the plan's field without them.
func TestDeclarationLowersMatchOptions(t *testing.T) {
	plan, err := Declare("profiles").
		EncryptIndex("name", String, encrypt.Match(encrypt.MatchNgram(4), encrypt.MatchK(6))).
		EncryptIndex("email", String, encrypt.Equality, encrypt.Match()).
		plan()
	if err != nil {
		t.Fatal(err)
	}
	name := plan.Field("name").Match
	if name == nil || name.Tokenizer == nil || name.Tokenizer.Ngram != 4 || name.K == nil || *name.K != 6 || name.M != nil || name.Downcase != nil || name.ShortWords != nil {
		t.Fatalf("name's match options = %+v", name)
	}
	if plan.Field("email").Match != nil {
		t.Fatalf("a bare match index has options: %+v", plan.Field("email").Match)
	}
	// Each option's value is Stack Encrypt's to check: the host lowers it
	// as given.
	plan, err = Declare("profiles").EncryptIndex("name", String, encrypt.Match(encrypt.MatchM(100))).plan()
	if err != nil || *plan.Field("name").Match.M != 100 {
		t.Fatalf("a value Stack Encrypt refuses was not lowered as given: %v", err)
	}
	// An option given twice is the host's to see, when the declaration is
	// built.
	d := Declare("profiles").EncryptIndex("name", String, encrypt.Match(encrypt.MatchM(64), encrypt.MatchM(64)))
	if err := d.Err(); err == nil || !strings.Contains(err.Error(), `field "name"`) || !strings.Contains(err.Error(), "match option m is given twice") {
		t.Fatalf("an option given twice: %v", err)
	}
}
