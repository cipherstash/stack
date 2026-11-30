// Package s3example stores S3 objects encrypted with CipherStash Stack
// Encrypt. Each object body is sealed under its own ZeroKMS data key before
// it leaves the process, and opened after it is downloaded. S3 only ever
// holds ciphertext.
package s3example

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/cipherstash/stack/languages/golang/encrypt"

	"github.com/cipherstash/stack/languages/golang/examples/s3/object"
)

// MaxObjectSize is the largest body Put accepts and Get reads, in bytes.
// The SDK seals a value in memory, in one piece, so the whole body and its
// ciphertext are held in memory at once. Choose a limit that suits your
// service.
const MaxObjectSize = 64 << 20 // 64 MiB

// ErrTooLarge is returned by Put for a body larger than MaxObjectSize, and by
// Get for a stored object that is larger than Put would have written.
var ErrTooLarge = errors.New("s3example: object larger than MaxObjectSize")

// Store puts and gets encrypted objects in one bucket.
type Store struct {
	s3     *s3.Client
	bucket string
	cipher *encrypt.Cipher
}

// New returns a Store for bucket. The cipher chooses the keyset, and any
// scope, that every object is sealed under: for example
// client.Keyset(encrypt.KeysetName("tenant-42")).
func New(client *s3.Client, bucket string, cipher *encrypt.Cipher) *Store {
	return &Store{s3: client, bucket: bucket, cipher: cipher}
}

// Put encrypts body and uploads the ciphertext to objectKey.
//
// The ciphertext is bound to objectKey: a digest of the key is part of its
// encryption context, so it opens only when it is read from objectKey.
// Bytes copied to another key, by mistake or by someone with write access
// to the bucket, do not decrypt there.
//
// The bucket name is deliberately left out, so replication and backups to
// another bucket still decrypt. Bind it too
// (Bind(s.bucket, objectKeyDigest(objectKey))) if an object must only ever
// open in this bucket.
func (s *Store) Put(ctx context.Context, objectKey string, body []byte) error {
	if len(body) > MaxObjectSize {
		return ErrTooLarge
	}
	sealed, err := object.Encrypt(ctx, s.cipher.Bind(objectKeyDigest(objectKey)), []object.Object{{Body: body}})
	if err != nil {
		return fmt.Errorf("encrypt %s: %w", objectKey, err)
	}
	ciphertext := sealed[0].Body.Ciphertext

	_, err = s.s3.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(objectKey),
		Body:          bytes.NewReader(ciphertext),
		ContentLength: aws.Int64(int64(len(ciphertext))),
		// The stored bytes are ciphertext, whatever the plaintext was.
		ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return fmt.Errorf("put %s: %w", objectKey, err)
	}
	return nil
}

// Get downloads objectKey and decrypts it.
//
// It fails with an error matching encrypt.ErrForbidden or
// encrypt.ErrAuthentication when the object does not open: for example,
// when its bytes were copied from another key, or changed in the bucket.
func (s *Store) Get(ctx context.Context, objectKey string) ([]byte, error) {
	out, err := s.s3.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(objectKey),
	})
	if err != nil {
		return nil, fmt.Errorf("get %s: %w", objectKey, err)
	}
	defer out.Body.Close()

	// The ciphertext is about 100 bytes longer than the body it holds. Read
	// one byte past the allowance, so a larger object is refused rather than
	// cut short and reported as tampered with.
	const maxCiphertext = MaxObjectSize + 4<<10
	ciphertext, err := io.ReadAll(io.LimitReader(out.Body, maxCiphertext+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", objectKey, err)
	}
	if len(ciphertext) > maxCiphertext {
		return nil, fmt.Errorf("get %s: %w", objectKey, ErrTooLarge)
	}

	opened, err := object.Decrypt(ctx, s.cipher.Bind(objectKeyDigest(objectKey)), []object.EncryptedObject{
		{Body: object.EncryptedObjectBody{Ciphertext: ciphertext}},
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", objectKey, err)
	}
	body := opened[0].Body
	if len(body) > MaxObjectSize {
		return nil, fmt.Errorf("get %s: %w", objectKey, ErrTooLarge)
	}
	return body, nil
}

// objectKeyDigest is what Put and Get bind a ciphertext to: the SHA-256
// digest of the object key, which differs for every key. The key itself
// does not always fit. S3 allows keys of up to 1024 bytes, and ZeroKMS
// allows 512 bytes for a ciphertext's whole encryption context, in which a
// key containing '/' is also written out in base64. The digest is always
// 32 bytes.
func objectKeyDigest(objectKey string) []byte {
	digest := sha256.Sum256([]byte(objectKey))
	return digest[:]
}
