package s3example

import (
	"context"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// NewS3Client returns an S3 client configured as the AWS SDK configures
// itself: credentials and region from the environment, the shared config
// files, or an instance role.
//
// When AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL names an S3-compatible
// server, such as S3Mock for local testing, the SDK sends its requests
// there, and the client addresses buckets by path
// (http://localhost:9090/bucket/key) rather than by host name.
func NewS3Client(ctx context.Context) (*s3.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	pathStyle := os.Getenv("AWS_ENDPOINT_URL_S3") != "" || os.Getenv("AWS_ENDPOINT_URL") != ""
	return s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = pathStyle }), nil
}
