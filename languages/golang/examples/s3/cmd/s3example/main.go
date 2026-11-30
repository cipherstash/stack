// Command s3example uploads a file to S3 encrypted, or downloads and
// decrypts one.
//
//	s3example put <bucket> <object key> <file>
//	s3example get <bucket> <object key> > file
//
// AWS credentials and region come from the usual AWS SDK sources. The
// CipherStash credentials come from the CS_* environment variables, else the
// profile `npx stash auth login` writes.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/cipherstash/stack/languages/golang/encrypt"

	s3example "github.com/cipherstash/stack/languages/golang/examples/s3"
)

func main() {
	if len(os.Args) < 4 {
		log.Fatal("usage: s3example put <bucket> <object key> <file> | get <bucket> <object key>")
	}
	cmd, bucket, objectKey := os.Args[1], os.Args[2], os.Args[3]
	ctx := context.Background()

	s3Client, err := s3example.NewS3Client(ctx)
	if err != nil {
		log.Fatal(err)
	}

	// One Client per process. It holds the ZeroKMS client key and a cache
	// of keysets, and is shared by every goroutine.
	client, err := encrypt.NewClient(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// The workspace's default keyset. For one keyset per tenant, use
	// client.Keyset(encrypt.KeysetName(tenant)) instead.
	store := s3example.New(s3Client, bucket, client.DefaultKeyset())

	switch cmd {
	case "put":
		if len(os.Args) != 5 {
			log.Fatal("usage: s3example put <bucket> <object key> <file>")
		}
		body, err := readFile(os.Args[4])
		if err != nil {
			log.Fatal(err)
		}
		if err := store.Put(ctx, objectKey, body); err != nil {
			log.Fatal(err)
		}
		fmt.Fprintf(os.Stderr, "encrypted %d bytes to s3://%s/%s\n", len(body), bucket, objectKey)
	case "get":
		body, err := store.Get(ctx, objectKey)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := os.Stdout.Write(body); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatalf("unknown command %q", cmd) //nolint:gosec // %q quotes the argument, so it cannot forge a log line
	}
}

// readFile reads the file at path. It refuses a file larger than
// s3example.MaxObjectSize without reading the rest of it into memory.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the user names the file to upload
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, s3example.MaxObjectSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > s3example.MaxObjectSize {
		return nil, fmt.Errorf("%s: %w", path, s3example.ErrTooLarge)
	}
	return body, nil
}
