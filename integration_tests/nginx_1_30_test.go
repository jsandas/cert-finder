//go:build integration

package integrationtests

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/jsandas/cert-finder/scanner"
)

func TestNginx130_ModernTLS13(t *testing.T) {
	ipScanner := scanner.NewTestScanner("127.0.0.1", nginx130ModernPort)
	if err := ipScanner.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost(127.0.0.1:%s) failed: %v", nginx130ModernPort, err)
	}

	assertValidEntityCert(t, ipScanner)

	if ipScanner.Version != "TLS 1.3" {
		t.Errorf("IP scan Version = %q, want %q", ipScanner.Version, "TLS 1.3")
	}

	if ipScanner.EntityCertificate.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("IP scan PublicKeyAlgorithm = %v, want ECDSA",
			ipScanner.EntityCertificate.Certificate.PublicKeyAlgorithm)
	}

	sniScanner := scanner.NewTestScanner("localhost", nginx130ModernPort)
	if err := sniScanner.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost(localhost:%s) failed: %v", nginx130ModernPort, err)
	}

	assertValidEntityCert(t, sniScanner)

	if sniScanner.Version != "TLS 1.3" {
		t.Errorf("SNI scan Version = %q, want %q", sniScanner.Version, "TLS 1.3")
	}

	if sniScanner.EntityCertificate.Certificate.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("SNI scan PublicKeyAlgorithm = %v, want RSA",
			sniScanner.EntityCertificate.Certificate.PublicKeyAlgorithm)
	}

	if ipScanner.EntityCertificate.Fingerprint == sniScanner.EntityCertificate.Fingerprint {
		t.Error("Expected distinct certificates for IP literal (default_server) vs SNI localhost")
	}
}

func TestNginx130_ExplicitCurvePreferences(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx130ModernPort)
	s.CurvePreferences = []tls.CurveID{tls.X25519}

	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed with explicit CurvePreferences: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.3" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.3")
	}
}

func TestNginx130_HybridPQC(t *testing.T) {
	// Port 2443 is configured with hybrid PQC groups only (X25519MLKEM768:SecP384r1MLKEM1024),
	// so a successful TLS 1.3 handshake confirms hybrid post-quantum key exchange.
	s := scanner.NewTestScanner("127.0.0.1", nginx130PQCPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed against hybrid PQC endpoint: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.3" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.3")
	}
}

func TestNginx130_PlaintextHTTP(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx130HTTPPort)

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error when scanning plaintext HTTP port, got nil")
	}

	var recErr tls.RecordHeaderError
	if !errors.As(err, &recErr) {
		t.Errorf("Expected tls.RecordHeaderError, got %v", err)
	}
}

func TestNginx130_DHEOnly(t *testing.T) {
	ipScanner := scanner.NewTestScanner("127.0.0.1", nginx130DHEPort)
	if err := ipScanner.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost(127.0.0.1:%s) failed: %v", nginx130DHEPort, err)
	}

	assertValidEntityCert(t, ipScanner)

	if ipScanner.Version != "TLS 1.2" {
		t.Errorf("IP scan Version = %q, want %q", ipScanner.Version, "TLS 1.2")
	}

	if !strings.Contains(ipScanner.Cipher, "DHE_") {
		t.Errorf("IP scan Cipher = %q, expected DHE cipher suite", ipScanner.Cipher)
	}

	if ipScanner.EntityCertificate.Subject != "www.example.com" {
		t.Errorf("IP scan Subject = %q, want %q", ipScanner.EntityCertificate.Subject, "www.example.com")
	}

	sniScanner := scanner.NewTestScanner("localhost", nginx130DHEPort)
	if err := sniScanner.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost(localhost:%s) failed: %v", nginx130DHEPort, err)
	}

	assertValidEntityCert(t, sniScanner)

	if sniScanner.Version != "TLS 1.2" {
		t.Errorf("SNI scan Version = %q, want %q", sniScanner.Version, "TLS 1.2")
	}

	if !strings.Contains(sniScanner.Cipher, "DHE_") {
		t.Errorf("SNI scan Cipher = %q, expected DHE cipher suite", sniScanner.Cipher)
	}

	if sniScanner.EntityCertificate.Subject != "dhe-chain.integration.test" {
		t.Errorf("SNI scan Subject = %q, want %q", sniScanner.EntityCertificate.Subject, "dhe-chain.integration.test")
	}
}

func TestNginx130_DHEOnly_FragmentedMultiCertChain(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx130DHEChainPort)
	s.RootCAs = loadRootCAPool(t, "certs/root-ca.pem")

	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on fragmented DHE chain: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.Version != "TLS 1.2" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.2")
	}

	if !strings.Contains(s.Cipher, "DHE_") {
		t.Errorf("Cipher = %q, expected DHE cipher suite", s.Cipher)
	}

	if s.EntityCertificate.Subject != "dhe-chain.integration.test" {
		t.Errorf("EntityCertificate.Subject = %q, want %q",
			s.EntityCertificate.Subject, "dhe-chain.integration.test")
	}

	if len(s.ChainCertificates) != 2 {
		t.Fatalf("len(ChainCertificates) = %d, want 2", len(s.ChainCertificates))
	}

	for i, cert := range s.ChainCertificates {
		if cert.Certificate == nil {
			t.Errorf("ChainCertificates[%d].Certificate is nil", i)
		}

		if cert.Fingerprint == "" {
			t.Errorf("ChainCertificates[%d].Fingerprint is empty", i)
		}
	}
}

func TestNginx130_DHEOnly_ExpiredCert(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx130ExpiredPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on expired DHE cert: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.EntityCertificate.Subject != "expired.integration.test" {
		t.Errorf("EntityCertificate.Subject = %q, want %q",
			s.EntityCertificate.Subject, "expired.integration.test")
	}

	if s.EntityCertificate.Status == nil {
		t.Fatal("EntityCertificate.Status is nil")
	}

	if s.EntityCertificate.Status.IsValid {
		t.Error("Expected Status.IsValid = false for expired certificate")
	}

	foundExpired := false
	for _, errMsg := range s.EntityCertificate.Status.Errors {
		if strings.Contains(errMsg, "Certificate is expired") {
			foundExpired = true
			break
		}
	}

	if !foundExpired {
		t.Errorf("Expected 'Certificate is expired' in Status.Errors, got %v",
			s.EntityCertificate.Status.Errors)
	}
}

func TestNginx130_DHEOnly_PrivateAIABlocked(t *testing.T) {
	s := scanner.NewTestScanner("127.0.0.1", nginx130AIAPort)
	if err := s.CheckHost(context.Background()); err != nil {
		t.Fatalf("CheckHost failed on private-AIA DHE cert: %v", err)
	}

	assertValidEntityCert(t, s)

	if s.EntityCertificate.Subject != "private-aia.integration.test" {
		t.Errorf("EntityCertificate.Subject = %q, want %q",
			s.EntityCertificate.Subject, "private-aia.integration.test")
	}

	if s.EntityCertificate.Status == nil {
		t.Fatal("EntityCertificate.Status is nil")
	}

	if s.EntityCertificate.Status.IsValid {
		t.Error("Expected Status.IsValid = false when private AIA/OCSP/CRL endpoints are blocked")
	}

	foundBlocked := false
	for _, errMsg := range s.EntityCertificate.Status.Errors {
		if strings.Contains(errMsg, "refusing to connect to non-public address") {
			foundBlocked = true
			break
		}
	}

	if !foundBlocked {
		t.Errorf("Expected SSRF block error in Status.Errors, got %v",
			s.EntityCertificate.Status.Errors)
	}
}
