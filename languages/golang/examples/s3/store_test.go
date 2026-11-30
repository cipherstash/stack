package s3example_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/cipherstash/stack/languages/golang/encrypt"
	"github.com/cipherstash/stack/languages/golang/encrypt/encrypttest"

	s3example "github.com/cipherstash/stack/languages/golang/examples/s3"
	"github.com/cipherstash/stack/languages/golang/examples/s3/object"
)

// These tests run end to end through the AWS SDK, against the bucket that
// S3_EXAMPLE_BUCKET names, and skip when it is unset. Point them at a local
// S3-compatible server with AWS_ENDPOINT_URL_S3; `mise run go:example:s3`
// starts S3Mock and does that. They clean up the objects they write.
//
// Encryption uses encrypttest's offline client, which needs no CipherStash
// credentials. Set S3_EXAMPLE_ZEROKMS=1 to use real ZeroKMS instead, with
// the credentials encrypt.NewClient finds: the CS_* environment variables,
// else the profile `npx stash auth login` writes.

type env struct {
	s3     *s3.Client
	bucket string
	client *encrypt.Client
}

func setup(t *testing.T) env {
	t.Helper()
	bucket := os.Getenv("S3_EXAMPLE_BUCKET")
	if bucket == "" {
		t.Skip("set S3_EXAMPLE_BUCKET (and AWS_ENDPOINT_URL_S3 for a local server), or run `mise run go:example:s3`")
	}
	s3Client, err := s3example.NewS3Client(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	var client *encrypt.Client
	if os.Getenv("S3_EXAMPLE_ZEROKMS") == "1" {
		client, err = encrypt.NewClient(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
	} else {
		client = encrypttest.NewClient(t)
	}
	return env{s3: s3Client, bucket: bucket, client: client}
}

// objectKey is a key no other test run uses, deleted when the test ends.
func (e env) objectKey(t *testing.T, name string) string {
	t.Helper()
	key := "s3example-test/" + rand.Text() + "/" + name
	t.Cleanup(func() {
		_, _ = e.s3.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: aws.String(e.bucket), Key: aws.String(key)})
	})
	return key
}

// raw is the bytes S3 stores at objectKey.
func (e env) raw(t *testing.T, objectKey string) []byte {
	t.Helper()
	out, err := e.s3.GetObject(t.Context(), &s3.GetObjectInput{Bucket: aws.String(e.bucket), Key: aws.String(objectKey)})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	key := e.objectKey(t, "invoice.pdf")

	body := []byte("%PDF-1.7 invoice for ACME Pty Ltd, total $1,234.56")
	if err := store.Put(t.Context(), key, body); err != nil {
		t.Fatal(err)
	}
	if stored := e.raw(t, key); bytes.Contains(stored, []byte("ACME")) {
		t.Fatal("the bucket holds plaintext")
	}

	got, err := store.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q", got)
	}
}

func TestLargeObject(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	key := e.objectKey(t, "large.bin")

	body := make([]byte, 8<<20)
	_, _ = rand.Read(body)
	if err := store.Put(t.Context(), key, body); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("the large object came back different")
	}
}

func TestEmptyBody(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	key := e.objectKey(t, "empty")

	if err := store.Put(t.Context(), key, nil); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(t.Context(), key)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A key of S3's maximum length, 1024 bytes, with '/' in it, round trips.
// The key itself would not fit in the encryption context; its digest does.
func TestLongObjectKey(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	// objectKey adds a 42-byte prefix: "s3example-test/", 26 random
	// characters and "/".
	key := e.objectKey(t, strings.Repeat("a/", 491))
	if len(key) != 1024 {
		t.Fatalf("the key is %d bytes, not 1024", len(key))
	}

	body := []byte("a long key")
	if err := store.Put(t.Context(), key, body); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q", got)
	}
}

// An object copied to another key with S3 CopyObject does not decrypt
// there: the ciphertext is bound to the key it was written to.
func TestCopiedObjectDoesNotOpen(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	alice := e.objectKey(t, "alice-salary.csv")
	bob := e.objectKey(t, "bob-salary.csv")

	if err := store.Put(t.Context(), alice, []byte("alice,250000")); err != nil {
		t.Fatal(err)
	}
	_, err := e.s3.CopyObject(t.Context(), &s3.CopyObjectInput{
		Bucket:     aws.String(e.bucket),
		Key:        aws.String(bob),
		CopySource: aws.String(e.bucket + "/" + alice),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.Get(t.Context(), bob); !errors.Is(err, encrypt.ErrForbidden) {
		t.Fatalf("got %v, want ErrForbidden", err)
	}
}

// A changed byte is caught.
func TestTamperedObjectDoesNotOpen(t *testing.T) {
	e := setup(t)
	store := s3example.New(e.s3, e.bucket, e.client.DefaultKeyset())
	key := e.objectKey(t, "hello.txt")

	if err := store.Put(t.Context(), key, []byte("hello world")); err != nil {
		t.Fatal(err)
	}
	stored := e.raw(t, key)
	stored[len(stored)-1] ^= 1
	_, err := e.s3.PutObject(t.Context(), &s3.PutObjectInput{
		Bucket: aws.String(e.bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(stored),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.Get(t.Context(), key); !errors.Is(err, encrypt.ErrAuthentication) {
		t.Fatalf("got %v, want ErrAuthentication", err)
	}
}

// A Store on one tenant's keyset cannot read another tenant's objects.
func TestOtherKeysetDoesNotOpen(t *testing.T) {
	if os.Getenv("S3_EXAMPLE_ZEROKMS") == "1" {
		t.Skip("needs two keysets granted to this client; the offline client accepts any keyset name")
	}
	e := setup(t)
	a := s3example.New(e.s3, e.bucket, e.client.Keyset(encrypt.KeysetName("tenant-a")))
	b := s3example.New(e.s3, e.bucket, e.client.Keyset(encrypt.KeysetName("tenant-b")))
	key := e.objectKey(t, "tenant-a.txt")

	if err := a.Put(t.Context(), key, []byte("tenant a's data")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(t.Context(), key); !errors.Is(err, encrypt.ErrForeignKeyset) {
		t.Fatalf("got %v, want ErrForeignKeyset", err)
	}
}

// Get refuses a stored object larger than Put would have written: one whose
// bytes are too long to be a ciphertext of a body within MaxObjectSize, and
// one that opens to a body over MaxObjectSize.
func TestGetRefusesTooLarge(t *testing.T) {
	e := setup(t)
	cipher := e.client.DefaultKeyset()
	store := s3example.New(e.s3, e.bucket, cipher)

	put := func(key string, b []byte) {
		t.Helper()
		_, err := e.s3.PutObject(t.Context(), &s3.PutObjectInput{
			Bucket: aws.String(e.bucket),
			Key:    aws.String(key),
			Body:   bytes.NewReader(b),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	long := e.objectKey(t, "long.bin")
	put(long, make([]byte, s3example.MaxObjectSize+4<<10+1))
	if _, err := store.Get(t.Context(), long); !errors.Is(err, s3example.ErrTooLarge) {
		t.Fatalf("an over-long object: got %v, want ErrTooLarge", err)
	}

	// Sealed as Put seals it, under the digest of the object key, but with
	// a body Put would refuse.
	big := e.objectKey(t, "big.bin")
	digest := sha256.Sum256([]byte(big))
	sealed, err := object.Encrypt(t.Context(), cipher.Bind(digest[:]), []object.Object{{Body: make([]byte, s3example.MaxObjectSize+1)}})
	if err != nil {
		t.Fatal(err)
	}
	put(big, sealed[0].Body.Ciphertext)
	if _, err := store.Get(t.Context(), big); !errors.Is(err, s3example.ErrTooLarge) {
		t.Fatalf("a body one byte over the limit: got %v, want ErrTooLarge", err)
	}
}

// Put refuses a body over MaxObjectSize before it encrypts or uploads
// anything. It needs no bucket.
func TestTooLarge(t *testing.T) {
	client := encrypttest.NewClient(t)
	store := s3example.New(nil, "unused", client.DefaultKeyset())
	err := store.Put(t.Context(), "k", make([]byte, s3example.MaxObjectSize+1))
	if !errors.Is(err, s3example.ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}
