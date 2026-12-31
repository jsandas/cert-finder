//go:build integration

package integrationtests

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/cert-finder/scanner"
)

func integrationTestDir() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("failed to determine integration test directory")
	}

	return filepath.Dir(file), nil
}

func waitForProbe(addr string, timeout time.Duration, probe func(conn net.Conn) error) error {
	deadline := time.Now().Add(timeout)
	const attemptTimeout = 2 * time.Second

	var lastErr error

	for time.Now().Before(deadline) {
		dialTimeout := attemptTimeout
		if remaining := time.Until(deadline); remaining < dialTimeout {
			dialTimeout = remaining
		}

		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		dialer := &net.Dialer{}

		conn, err := dialer.DialContext(ctx, "tcp", addr)
		cancel()

		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)

			continue
		}

		_ = conn.SetDeadline(time.Now().Add(dialTimeout))

		probeErr := probe(conn)
		closeErr := conn.Close()

		if probeErr == nil {
			if closeErr != nil {
				return fmt.Errorf("failed to close probe connection to %s: %w", addr, closeErr)
			}

			return nil
		}

		lastErr = probeErr
		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("server at %s not ready after %v: %w", addr, timeout, lastErr)
}

func waitForTCP(addr string, timeout time.Duration) error {
	return waitForProbe(addr, timeout, func(net.Conn) error {
		return nil
	})
}

func waitForSMTPBanner(addr string, timeout time.Duration) error {
	return waitForProbe(addr, timeout, func(conn net.Conn) error {
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return fmt.Errorf("failed to read SMTP banner: %w", err)
		}

		if !strings.HasPrefix(line, "220 ") {
			return fmt.Errorf("unexpected SMTP banner: %q", strings.TrimSpace(line))
		}

		return nil
	})
}

func waitForMySQLGreeting(addr string, timeout time.Duration) error {
	return waitForProbe(addr, timeout, func(conn net.Conn) error {
		var hdr [5]byte

		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return fmt.Errorf("failed to read MySQL greeting header: %w", err)
		}

		payloadLen := uint32(hdr[0]) | uint32(hdr[1])<<8 | uint32(hdr[2])<<16
		if payloadLen == 0 || hdr[3] != 0x00 || hdr[4] != 0x0a {
			return fmt.Errorf("unexpected MySQL greeting header: %x", hdr)
		}

		return nil
	})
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

	resolvedPath := path
	if !filepath.IsAbs(resolvedPath) {
		dir, err := integrationTestDir()
		if err != nil {
			t.Fatalf("Failed to resolve integration test directory: %v", err)
		}

		resolvedPath = filepath.Join(dir, path)
	}

	data, err := os.ReadFile(filepath.Clean(resolvedPath))
	if err != nil {
		t.Fatalf("Failed to read root CA file %s: %v", resolvedPath, err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("Failed to parse root CA certificates from %s", resolvedPath)
	}

	return pool
}
