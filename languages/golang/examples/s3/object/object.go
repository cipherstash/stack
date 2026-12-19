// Package object declares how an S3 object's body is encrypted.
//
// stashgen reads the stash tags and writes object_stash.go beside this file:
// the EncryptedObject type and the Encrypt and Decrypt functions. Run
// `go generate ./...` after any change to the struct, and commit the result.
package object

//go:generate go run github.com/cipherstash/stack/languages/golang/cmd/stashgen -type Object -redact

// Object is one S3 object's body.
//
// `encrypt` seals the field with no index: the body is stored and read back
// whole, and is never searched, so it needs no EQL type and no database.
//
// The context ("objects") and the field name ("body") are part of every
// ciphertext. Do not change either once objects are stored: objects written
// before the change would no longer decrypt.
type Object struct {
	_    struct{} `stash:"context=objects"`
	Body []byte   `stash:"body,encrypt"`
}
