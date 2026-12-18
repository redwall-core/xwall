package xdrop

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type stubNetErr struct{ timeout bool }

func (e stubNetErr) Error() string   { return "stub net error" }
func (e stubNetErr) Timeout() bool   { return e.timeout }
func (e stubNetErr) Temporary() bool { return true }

var _ net.Error = stubNetErr{}

func TestNewBackendFactory(t *testing.T) {
	// Unsupported backend name.
	if _, err := NewBackend(BackendConfig{Backend: "azure-blob"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewBackend(invalid) = %v, want ErrInvalidConfig", err)
	}

	// S3 backend (default empty and explicit "s3").
	s3Cfg := S3Config{
		Endpoint:  "https://s3.example.invalid",
		Region:    "us-east-1",
		Bucket:    "test-bucket",
		AccessKey: "AKIAEXAMPLE",
		SecretKey: "SECRETEXAMPLE",
	}
	b1, err := NewBackend(BackendConfig{Backend: "", S3: s3Cfg})
	if err != nil {
		t.Fatalf("NewBackend(default s3): %v", err)
	}
	if _, ok := b1.(*S3Backend); !ok {
		t.Fatalf("expected *S3Backend, got %T", b1)
	}
	b2, err := NewBackend(BackendConfig{Backend: "S3", S3: s3Cfg})
	if err != nil {
		t.Fatalf("NewBackend(s3): %v", err)
	}
	if _, ok := b2.(*S3Backend); !ok {
		t.Fatalf("expected *S3Backend, got %T", b2)
	}

	// GDrive backend.
	gdCfg := GDriveConfig{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		FolderID:     "folder-123",
	}
	b3, err := NewBackend(BackendConfig{Backend: "gdrive", GDrive: gdCfg})
	if err != nil {
		t.Fatalf("NewBackend(gdrive): %v", err)
	}
	if _, ok := b3.(*GDriveBackend); !ok {
		t.Fatalf("expected *GDriveBackend, got %T", b3)
	}
}

func TestGDriveInvalidateTokenAndRateLimitBody(t *testing.T) {
	b, err := NewGDriveBackend(GDriveConfig{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rtok",
		FolderID:     "folder-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	b.tokenMu.Lock()
	b.accessToken = "tok-1"
	b.tokenExpiry = time.Now().Add(time.Hour)
	b.tokenMu.Unlock()

	// Mismatched token must not clear current token.
	b.invalidateToken("tok-other")
	b.tokenMu.Lock()
	if b.accessToken != "tok-1" {
		b.tokenMu.Unlock()
		t.Fatalf("mismatched invalidateToken cleared active token")
	}
	b.tokenMu.Unlock()

	// Matching token clears both token and expiry.
	b.invalidateToken("tok-1")
	b.tokenMu.Lock()
	if b.accessToken != "" || !b.tokenExpiry.IsZero() {
		b.tokenMu.Unlock()
		t.Fatalf("matching invalidateToken did not clear token/expiry")
	}
	b.tokenMu.Unlock()

	// isDriveRateLimitBody checks.
	if !isDriveRateLimitBody([]byte(`{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}`)) {
		t.Fatal("expected rateLimitExceeded to be detected")
	}
	if !isDriveRateLimitBody([]byte(`{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}`)) {
		t.Fatal("expected userRateLimitExceeded to be detected")
	}
	if isDriveRateLimitBody([]byte(`{"error":{"errors":[{"reason":"notFound"}]}}`)) {
		t.Fatal("notFound should not be treated as rate limit")
	}
}

func TestS3IsTransientNetErr(t *testing.T) {
	if isTransientNetErr(nil) {
		t.Fatal("nil should not be transient")
	}
	if isTransientNetErr(context.Canceled) {
		t.Fatal("context.Canceled should not be transient")
	}
	if isTransientNetErr(context.DeadlineExceeded) {
		t.Fatal("context.DeadlineExceeded should not be transient")
	}
	if !isTransientNetErr(io.EOF) {
		t.Fatal("io.EOF should be transient")
	}
	if !isTransientNetErr(io.ErrUnexpectedEOF) {
		t.Fatal("io.ErrUnexpectedEOF should be transient")
	}
	if !isTransientNetErr(stubNetErr{timeout: true}) {
		t.Fatal("net.Error should be transient")
	}
	if isTransientNetErr(errors.New("plain error")) {
		t.Fatal("plain error should not be transient")
	}
}
