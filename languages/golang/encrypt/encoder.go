package encrypt

import "github.com/cipherstash/stack/languages/golang/encrypt/frame"

// Encryptable is the interface of a type that writes its own value. Without
// it, the SDK writes a field by its Go type. With it, the field is sealed as
// the one value that EncryptValue writes. An example is a money type that
// writes its cents with Int64.
//
// The value must be of the kind that the field declares. The engine refuses
// a value of any other kind.
//
// The SDK writes a nil pointer to an Encryptable as a null. EncryptValue is
// not called for a nil pointer. On a field with no declared type, the SDK
// refuses a nil pointer to an Encryptable with ErrEncoding.
//
// Encryptable is frame.Encryptable under another name.
type Encryptable = frame.Encryptable

// Encoder receives the one value that an Encryptable writes. Use only the
// Encoder that EncryptValue is given. The zero Encoder records nothing, and
// its Err method returns an error that says so.
//
// Encoder is frame.Encoder under another name.
type Encoder = frame.Encoder
