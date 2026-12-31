//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsandas/cert-finder/scanner"
)

func waitForServer(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	const attemptTimeout = 2 * time.Second

	for time.Now().Before(deadline) {
		dialTimeout := attemptTimeout
		if remaining := time.Until(deadline); remaining < dialTimeout {
			dialTimeout = remaining
		}

		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		dialer := &net.Dialer{}

		conn, err := dialer.DialContext(ctx, "tcp", addr)
		cancel()

		if err == nil {
			if closeErr := conn.Close(); closeErr != nil {
				return fmt.Errorf("failed to close probe connection to %s: %w", addr, closeErr)
			}

			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("server at %s not ready after %v", addr, timeout)
}

func assertValidEntityCert(t *testing.T, s *scanner.Scanner) {
	t.Helper()

	if s.EntityCertificate.Certificate == nil {
		t.Fatal("EntityCertificate.Certificate is nil")
	}

	if s.EntityCertificate.Subject == "" {
		t.Error("EntityCertificate.Subject is empty")
	}

	if s.EntityCertificate.Fingerprint == "" {
		t.Error("EntityCertificate.Fingerprint is empty")
	}

	if s.EntityCertificate.SerialNumber == "" {
		t.Error("EntityCertificate.SerialNumber is empty")
	}

	if s.Version == "" {
		t.Error("Scanner.Version is empty")
	}

	if s.Cipher == "" {
		t.Error("Scanner.Cipher is empty")
	}
}

func loadRootCAPool(t *testing.T, path string) *x509.CertPool {
	t.Helper()

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("Failed to read root CA file %s: %v", path, err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("Failed to parse root CA certificates from %s", path)
	}

	return pool
}
