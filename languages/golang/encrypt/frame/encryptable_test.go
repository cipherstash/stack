package frame

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cipherstash/stack/languages/golang/encrypt/value"
)

// cents is a caller's type that writes itself: a money amount in whole
// units, written as its cents.
type cents int64

func (c cents) EncryptValue(enc Encoder) error {
	enc.Int64(int64(c) * 100)
	return nil
}

func TestAnEncryptableWritesItself(t *testing.T) {
	got := mustMarshal(t, cents(3))
	if want := mustMarshal(t, int64(300)); !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
	// A nil pointer to one is written as the plain null. The encoder does
	// not call its method.
	if got := mustMarshal(t, (*cents)(nil)); !bytes.Equal(got, []byte{tagNull}) {
		t.Fatalf("a nil pointer writes %x", got)
	}
	// The type has no storage form, because no Encryptable has one.
	if _, err := MarshalStorage(struct{ C cents }{}); !errors.Is(err, ErrUnwritable) {
		t.Fatalf("storage: %v", err)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checksEncoder records what the Encoder it is handed reports, and writes a
// value only when that Encoder is usable.
type checksEncoder struct{ usable *bool }

func (c checksEncoder) EncryptValue(enc Encoder) error {
	*c.usable = enc.Usable()
	if enc.Err() != nil {
		return enc.Err()
	}
	enc.Bool(true)
	return nil
}

func TestTheZeroEncoderIsNotUsable(t *testing.T) {
	var zero Encoder
	if zero.Usable() || zero.Err() == nil {
		t.Fatalf("the zero Encoder: usable %v, err %v", zero.Usable(), zero.Err())
	}
	var usable bool
	if _, err := Marshal(checksEncoder{usable: &usable}); err != nil || !usable {
		t.Fatalf("the Encoder the codec hands out: usable %v, %v", usable, err)
	}
	// Err reports the first error of the encode so far.
	enc := func(e Encoder) error {
		e.String(string([]byte{0xff}))
		if e.Err() == nil {
			return errors.New("Err reported nothing after a refused string")
		}
		return nil
	}
	if _, err := Marshal(encryptableFunc(enc)); err == nil || strings.Contains(err.Error(), "reported nothing") {
		t.Fatalf("got %v", err)
	}
}

// Every method of the zero Encoder does nothing and does not panic, the
// containers and passthrough included.
func TestTheZeroEncoderDoesNotPanic(t *testing.T) {
	var zero Encoder
	zero.Null()
	zero.Undefined()
	zero.Bool(true)
	zero.Int8(1)
	zero.Int16(1)
	zero.Int32(1)
	zero.Int64(1)
	zero.Int128(value.Int128{})
	zero.Uint8(1)
	zero.Uint16(1)
	zero.Uint32(1)
	zero.Uint64(1)
	zero.Uint128(value.Uint128{})
	zero.Float32(1)
	zero.Float64(1)
	zero.String("s")
	zero.Bytes(nil)
	zero.Date(value.Date{Year: 2000, Month: 1, Day: 1})
	zero.Timestamp(time.Now())
	zero.TimestampParts(value.Timestamp{})
	zero.Decimal(value.Decimal{})
	zero.UUID(value.UUID{})
	zero.Tagged(value.Tagged{ID: 200, V: int64(1)})
	zero.Passthrough().Int64(1)
	s := zero.Seq()
	s.Elem().Int64(1)
	_ = s.End()
	m := zero.Map()
	m.Field("k").Int64(1)
	_ = m.End()
	if zero.Usable() || zero.Err() == nil {
		t.Fatalf("the zero Encoder: usable %v, err %v", zero.Usable(), zero.Err())
	}
}
