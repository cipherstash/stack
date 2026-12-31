package encrypt

import (
	"errors"

	"github.com/cipherstash/stack/languages/golang/encrypt/frame"
	"github.com/cipherstash/stack/languages/golang/internal/guest"
)

// Failure kinds surfaced across the boundary: the guest reports a status
// code, and these are what the codes decode to. They separate a tampered
// ciphertext from a bad token from a malformed input, and reveal nothing
// about plaintext or key material. Check one with errors.Is; the detail
// behind it is a [Diagnostic].
//
// They are the sentinels every guest package shares (one status table for
// every guest, decoded once), exposed here under this package's names: an
// error from auth is the same value, so errors.Is holds across the
// two.
var (
	// ErrAuthentication is an AEAD open failure: a tampered ciphertext, a
	// wrong element derivation, or a wrong AAD that reached the AEAD. Against
	// ZeroKMS a wrong AAD is usually refused earlier as ErrForbidden, because
	// every data key is bound to its context.
	ErrAuthentication = guest.ErrAuthentication
	// ErrEncoding is a malformed input: a value, ciphertext, plan, context,
	// selector or config the guest refused before any cryptography.
	ErrEncoding = guest.ErrEncoding
	// ErrState is a call on a client that has been closed.
	ErrState = guest.ErrState
	// ErrInternal is a guest panic or any other unexpected guest failure.
	ErrInternal = guest.ErrInternal
	// ErrUnauthorized is ZeroKMS refusing the bearer token (HTTP 401): the
	// token is invalid, expired, or for another workspace.
	ErrUnauthorized = guest.ErrUnauthorized
	// ErrForbidden is ZeroKMS refusing the request (HTTP 403): the token is
	// valid but not permitted, or a data key's bound context did not match
	// the one presented — the production form of a wrong-AAD open.
	ErrForbidden = guest.ErrForbidden
	// ErrNotFound is ZeroKMS reporting a missing resource (HTTP 404): an
	// unknown keyset name or id, or a data key that does not exist.
	ErrNotFound = guest.ErrNotFound
	// ErrConflict is ZeroKMS reporting a resource conflict (HTTP 409).
	ErrConflict = guest.ErrConflict
	// ErrTransport is a failure to reach ZeroKMS or to read its response:
	// the transport returned an error, or the endpoint could not be resolved.
	ErrTransport = guest.ErrTransport
	// ErrKMS is any other ZeroKMS failure: an unparseable response, invalid
	// key material, or an unclassified server error.
	ErrKMS = guest.ErrKMS
	// ErrTerm is a term derivation the scheme could not perform for the
	// given input, such as match text that yields no tokens.
	ErrTerm = guest.ErrTerm
	// ErrForeignKeyset is a keyset-bound Cipher refusing a ciphertext sealed
	// under another keyset, before any key is retrieved. Open it through the
	// Client, which is not bound to one keyset.
	ErrForeignKeyset = guest.ErrForeignKeyset
	// ErrContextMismatch is a row whose context field, stored in the clear
	// beside its sealed fields, is not the context named with
	// [Cipher.Context]. Refused before any key is retrieved; a row stored
	// under another tenant is a mismatch, never a decrypted value.
	ErrContextMismatch = guest.ErrContextMismatch
	// ErrMemoryLock is guest memory that could not be locked in RAM (or,
	// on Linux, excluded from core dumps). NewClient returns it when
	// WithRequireLockedMemory is given, and so does any later call under
	// that setting whose growth of the guest's memory could not be locked;
	// otherwise Client.MemoryLockError reports it and the client works on
	// with unlocked memory. The wrapped error names the limit that refused
	// the lock and the size the guest holds: on Linux, RLIMIT_MEMLOCK
	// (ulimit -l, a systemd LimitMEMLOCK=, or a pod's securityContext).
	ErrMemoryLock = guest.ErrMemoryLock
)

// ErrConfig is a client configuration that NewClient refuses before it
// asks ZeroKMS for anything. Today that is a malformed client key: one
// that is not hex or padded base64, or one whose bytes are not a valid
// keyset. A single wrong character in CS_CLIENT_KEY is enough. The error's
// [Diagnostic] has the code "stack_encrypt::client_key" and a Help that
// names CS_CLIENT_KEY. It never includes the key.
//
// The error also matches [ErrEncoding]. NewClient returned ErrEncoding for
// a malformed key before ErrConfig existed.
//
// ErrConfig is not the same value as auth.ErrConfig. auth.ErrConfig is
// auth's credential guest refusing auth configuration or token data, such
// as a malformed access key or workspace CRN. NewClient can return either.
// errors.Is with one does not match the other, so a caller that wants to
// catch both checks both.
var ErrConfig = errors.New("encrypt: invalid configuration")

// codeClientKey is the Diagnostic code of a malformed client key.
const codeClientKey = "stack_encrypt::client_key"

// clientKeyHelp is the Help of a malformed client key.
const clientKeyHelp = "Check CS_CLIENT_KEY, or the client key you passed: " +
	"it must be the key exactly as it was issued, with no character changed, added or removed."

// clientKeyError is a malformed client key: it matches ErrConfig, its
// Diagnostic, and cause, which is ErrEncoding or the guest's refusal. Its
// text is ErrConfig's and the Diagnostic's message. None of it includes
// the key.
type clientKeyError struct {
	diag  *Diagnostic
	cause error
}

func newClientKeyError(message string, cause error) error {
	if cause == nil {
		cause = ErrEncoding
	}
	return &clientKeyError{
		diag:  &Diagnostic{Code: codeClientKey, Message: message, Help: clientKeyHelp, Severity: "error"},
		cause: cause,
	}
}

func (e *clientKeyError) Error() string { return ErrConfig.Error() + ": " + e.diag.Message }

func (e *clientKeyError) Unwrap() []error { return []error{ErrConfig, e.diag, e.cause} }

// ErrStorageVersion means that an opaque struct was sealed as a storage blob
// of a version that this release does not read. A later release wrote the
// blob. The error that the SDK returns wraps [ErrEncoding] too.
// ErrStorageVersion is an error value of the SDK's codec. The value is
// exported here so that a program can check for it with errors.Is.
var ErrStorageVersion = frame.ErrUnsupportedVersion

// Diagnostic is the full error behind a failure the guest reports, beside
// the kind: every such failure is a *Diagnostic wrapping one of the
// sentinels above, so errors.Is matches the kind and errors.As reads the
// rest:
//
//	var d *encrypt.Diagnostic
//	if errors.As(err, &d) {
//		log.Printf("%s: %s (%s)", d.Code, d.Message, d.Help)
//	}
//
// Its fields are Code ("stack_encrypt::foreign_keyset",
// "stack_kms::keyset_not_found", ...; stable), Message (what Error
// returns after the sentinel's text), Help, URL, Severity, Fields (the
// structured fields, by name) and Causes (the errors behind it, outermost
// first). Accessors read the fields a caller branches on:
//
//   - ExpectedKeyset and FoundKeyset, on an [ErrForeignKeyset]. Each is the
//     bytes of a [KeysetID].
//   - Field and Reason, on a refused plan, record, or value.
//   - Location, on a refused record or value: the steps from the root to the
//     refused value. Each [Step] is a field or an element.
//   - Row and Found, on a plan, a record, or a row that is not an object.
//     Row is the position of the row in a batch, counted from 0. Found is
//     the kind of value that was there, such as "null", "array", or
//     "string".
//   - Construct and At, on a refused Match predicate. Construct is the
//     construct in the grammar's words. At is the byte offset in the
//     predicate where the construct starts.
//
// A Diagnostic contains only these details:
//
//   - keyset ids and names, field names, and counts
//   - the positions of rows and of elements, and the kinds of values
//   - index kinds, ZeroKMS request kinds, and HTTP statuses
//   - the construct and the offset of a refused predicate
//
// A Diagnostic never contains plaintext, key material, tokens, ciphertext
// bytes, term bytes, or the values of an encryption context.
//
// Errors the client raises itself carry none: a closed client ([ErrState]),
// a guest that did not return, [ErrMemoryLock], and an argument refused
// before it reached the guest. A guest built before the detail existed
// returns the bare sentinel too.
//
// It is the same type as auth.Diagnostic, by identity.
type Diagnostic = guest.Diagnostic

// Step is one step of a [Diagnostic]'s location: a field, by its name, or an
// element, by its position counted from 0. [Diagnostic.Location] returns the
// steps. Read a step with its Field and Element methods. The zero Step is
// neither a field nor an element.
type Step = guest.Step

// FieldStep returns the [Step] to the field called name. A test uses it to
// compare a location: []encrypt.Step{encrypt.FieldStep("email")}.
func FieldStep(name string) Step { return guest.FieldStep(name) }

// ElementStep returns the [Step] to the element at position, counted
// from 0.
func ElementStep(position int) Step { return guest.ElementStep(position) }

// Cause is one error in a [Diagnostic]'s cause chain: a Code and a Message.
// A cause from a library outside the stack crates has no Code, and its
// Message is a description the guest vouches for, never that library's own
// text.
type Cause = guest.Cause
