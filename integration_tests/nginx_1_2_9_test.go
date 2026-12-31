//go:build integration

package integrationtests

import (
	"context"
	"strings"
	"testing"

	"github.com/jsandas/cert-finder/scanner"
)

func TestNginx129_DHEOnly_TLS12(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx129TLS12DHEPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on nginx 1.2.9 DHE TLS 1.2: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.2" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.2")
	}

	if !strings.Contains(s.Cipher, "DHE_") {
		t.Errorf("Cipher = %q, expected DHE cipher suite", s.Cipher)
	}
}

func TestNginx129_TLS11Only_StepDown(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx129TLS11DHEPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on nginx 1.2.9 DHE TLS 1.1: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.1" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.1")
	}

	if !strings.Contains(s.Cipher, "DHE_") {
		t.Errorf("Cipher = %q, expected DHE cipher suite", s.Cipher)
	}
}

func TestNginx129_TLS10Only_StepDown(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx129TLS10DHEPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on nginx 1.2.9 DHE TLS 1.0: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.0" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.0")
	}

	if !strings.Contains(s.Cipher, "DHE_") {
		t.Errorf("Cipher = %q, expected DHE cipher suite", s.Cipher)
	}
}
