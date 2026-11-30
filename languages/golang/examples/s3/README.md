# Encrypting S3 objects with the Go SDK

This example encrypts objects before they are uploaded to Amazon S3, and
decrypts them after they are downloaded. S3 only ever holds ciphertext.

It uses the AWS SDK for Go v2, and runs end to end against a real S3 bucket or
a local S3-compatible server.

## You do not need an EQL type

EQL types (`TextEq`, `JsonSearch` and the rest) are for values you store in
PostgreSQL and query there. Each one carries search terms that the database
reads.

An S3 object is different. You store it whole, read it back whole, and never
search inside it. So seal it with the plain `encrypt` tag on a `[]byte` field
(`object/object.go`):

```go
type Object struct {
	_    struct{} `stash:"context=objects"`
	Body []byte   `stash:"body,encrypt"`
}
```

`encrypt` means "seal this field, with no index". The generated
`EncryptedObject` (`object/object_stash.go`) holds the result as an
`encrypt.Ciphertext`, which is a `[]byte`. That is what you upload as the
object body. No database and no EQL install are involved.

## How it works

`store.go` has a small `Store` with two methods:

- `Put(ctx, objectKey, body)` encrypts `body`, then uploads the ciphertext to
  `objectKey`.
- `Get(ctx, objectKey)` downloads `objectKey`, then decrypts it.

```go
s3Client, err := s3example.NewS3Client(ctx)
client, err := encrypt.NewClient(ctx) // one per process
defer client.Close()

store := s3example.New(s3Client, "my-bucket", client.DefaultKeyset())

err = store.Put(ctx, "invoices/0001.pdf", pdfBytes)
pdfBytes, err = store.Get(ctx, "invoices/0001.pdf")
```

What you get:

- **Each object has its own data key.** ZeroKMS issues a new data key for every
  object. A `Put` or a `Get` makes one ZeroKMS request, plus one the first time
  the process uses a keyset.
- **An object only decrypts under its own object key.** `Put` and `Get` bind
  the ciphertext to the S3 object key with `cipher.Bind(objectKey)`. If the
  bytes of `invoices/0001.pdf` are copied to `invoices/0002.pdf`, reading
  `0002.pdf` fails with `encrypt.ErrForbidden`. It does not return the wrong
  invoice.
- **Changed bytes are caught.** If an object is changed in the bucket, `Get`
  fails with `encrypt.ErrAuthentication`.
- **Tenants are kept apart.** Use one keyset per tenant:
  `client.Keyset(encrypt.KeysetName("tenant-42"))`. A store for one tenant
  cannot read another tenant's objects. It fails with
  `encrypt.ErrForeignKeyset` before it asks ZeroKMS for any key.

Check errors with `errors.Is`. No error or log line contains plaintext.

## Decisions to make

### What to bind each object to

The example binds to the object key only, so an object still decrypts after S3
replication or a backup copies it to another bucket under the same object key.

- To tie an object to one bucket as well, use `Bind(s.bucket, objectKey)`.
- To rename an object, decrypt it and encrypt it again under the new object
  key. An S3 `CopyObject` to a new key gives an object that does not decrypt.
- If your object keys can change, bind to a stable ID of your own instead,
  such as a document ID from your database.

### Object key length

The object key is bound as it is, so ZeroKMS's audit log of each decryption
shows which object was read.

For now, ZeroKMS allows 512 bytes for a ciphertext's whole encryption context,
and the object key is part of it. S3 itself allows keys of up to 1024 bytes.
With this example's context and no scope on the cipher:

| Object key | Longest that fits |
|---|---|
| Containing `/` (written out in base64) | 368 bytes |
| With no `/` | 496 bytes |

A scope on the cipher, such as a tenant ID, takes some of that room. A key
that does not fit is refused: `Put` returns an error matching
`encrypt.ErrEncoding`, and nothing is uploaded.

This limit will be lifted when the SDK sends bindings to ZeroKMS as separate
request items. Do not bind a hash of the key to get around it. A hash would
hide the key from the audit log, and changing what you bind later stops the
objects already stored from decrypting.

### Object size

The SDK seals a value in one piece and in memory. There is no streaming API.
The whole body and its ciphertext are in memory at once, and the ciphertext is
about 100 bytes longer than the body.

We measured these times on an Apple silicon laptop, with the offline test
client and no network:

| Body size | Put (encrypt) | Get (decrypt) |
|---|---|---|
| 1 MiB | 47 ms | 36 ms |
| 16 MiB | 0.8 s | 0.6 s |
| 64 MiB | 3.2 s | 2.4 s |

The example refuses bodies over 64 MiB (`MaxObjectSize`). Change the limit to
suit your service. Also note:

- One `encrypt.Client` runs one call at a time. To encrypt several large
  objects in parallel, use more than one client.
- A client's memory grows to fit the largest object it has handled, and stays
  that size until you call `Close`.

If you need to store objects much larger than this, please talk to us before
you split them into parts yourself. Each part would need to be bound to its
position and to the number of parts. Otherwise, someone could drop or reorder
parts without being noticed.

### What stays in the clear

Stack Encrypt encrypts the object body. These are not encrypted:

- **Object keys.** Do not put personal or secret data in key names. For
  example, use `docs/7f3c…` rather than `alice-smith/medical-report.pdf`.
- **Object metadata and tags.** This includes `Content-Type`. The example
  stores every object as `application/octet-stream`. If the real content type
  is sensitive, add it as a second `encrypt` field. You could store it in a
  database row beside the object key.
- **Object size.** The ciphertext is the body's length plus about 100 bytes.

### Other points

- **Keep S3 server-side encryption on** (SSE-S3 or SSE-KMS). Stack Encrypt
  adds to it. It does not replace it.
- **Do not give clients pre-signed URLs to download objects.** They would
  download ciphertext. Decrypt in your service, then send the plaintext.
- **ETags and checksums are of the ciphertext.** Encrypting the same body twice
  gives different ciphertexts. So you cannot use ETags to find duplicate files.
- **Do not change the context or the field name** (`objects` and `body`) once
  objects are stored. Both are part of every ciphertext, so objects written
  before the change would no longer decrypt.

## Files

| File | What it is |
|---|---|
| `object/object.go` | The `Object` struct and its stash tags. |
| `object/object_stash.go` | Written by `go generate`. CI fails when it is out of date. |
| `store.go` | The `Store`: `Put` and `Get`. |
| `s3client.go` | `NewS3Client`: an S3 client from the usual AWS SDK configuration. |
| `store_test.go` | End-to-end tests through the AWS SDK. |
| `cmd/s3example/main.go` | A command that puts and gets objects. |

## Run it

The guests must be built first. They are gitignored, so a fresh checkout has
none:

```sh
mise run wasm:guest:build
mise run wasm:auth-guest:build
mise run wasm:guest:build:deterministic
```

### The tests, against a local S3 server

This needs Docker. The task starts [S3Mock](https://github.com/adobe/S3Mock),
runs the tests against it through the AWS SDK, and stops it:

```sh
mise run go:example:s3
```

The tests use the offline test client from `encrypttest`, so they need no
CipherStash credentials. To encrypt with real ZeroKMS instead, log in first:

```sh
npx stash auth login          # or set the CS_* environment variables
S3_EXAMPLE_ZEROKMS=1 mise run go:example:s3
```

They check the round trip, an 8 MiB object, an empty body, a key too long to
bind, an object copied to another key with `CopyObject`, a changed byte,
another tenant's keyset, and objects over the size limit.
Without `S3_EXAMPLE_BUCKET` set, `go test` skips every test that needs a
bucket.

### The command, against Amazon S3

Set up AWS credentials in any way the AWS SDK reads them, and log in to
CipherStash. Then, from this directory:

```sh
go run ./cmd/s3example put my-bucket reports/q3.pdf ./q3.pdf
go run ./cmd/s3example get my-bucket reports/q3.pdf > q3-decrypted.pdf
```

To use another S3-compatible server, set `AWS_ENDPOINT_URL_S3`. The client
then addresses buckets by path.

## In your own module

This example is a Go module of its own, as an application is. Its `go.mod`
replaces the SDK with the directories in this checkout. In your own module,
require a released version instead, and run the generator as a tool:

```sh
go get github.com/cipherstash/stack/languages/golang@latest
go get -tool github.com/cipherstash/stack/languages/golang/cmd/stashgen@latest
```

```go
//go:generate go tool stashgen -type Object -redact
```

Run `go generate ./...` after any change to the struct, and commit the result.
