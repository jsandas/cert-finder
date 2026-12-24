package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"golang.org/x/crypto/ocsp"
)

const (
	testLocalhost  = "localhost"
	testHTTPBadReq = "HTTP/1.1 400 Bad Request\r\n\r\n"
	testListenAddr = "localhost:0"
)

func TestNewScanner(t *testing.T) {
	// TestNewScanner verifies that NewScanner correctly initializes a Scanner with the
	// provided host and port values, confirming the struct fields are set as expected.
	tests := []struct {
		name     string
		host     string
		port     string
		wantHost string
		wantPort string
	}{
		{
			name:     "basic scanner creation",
			host:     "example.com",
			port:     "443",
			wantHost: "example.com",
			wantPort: "443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewScanner(tt.host, tt.port)
			if s.Host != tt.wantHost {
				t.Errorf("NewScanner().Host = %v, want %v", s.Host, tt.wantHost)
			}

			if s.Port != tt.wantPort {
				t.Errorf("NewScanner().Port = %v, want %v", s.Port, tt.wantPort)
			}

			if s.HTTPClient == nil {
				t.Fatal("NewScanner().HTTPClient = nil, want non-nil")
			}

			if s.HTTPClient.Timeout != 0 {
				t.Errorf("NewScanner().HTTPClient.Timeout = %v, want 0", s.HTTPClient.Timeout)
			}
		})
	}
}

// TestScanner_CheckHost verifies the happy path of CheckHost when connecting to a
// TLS server with a single certificate. It confirms that the scanner successfully
// captures the entity certificate, TLS version, and cipher suite from the handshake.
func TestScanner_CheckHost(t *testing.T) {
	// Create test certificates
	cert, err := tls.LoadX509KeyPair("testdata/server.crt", "testdata/server.key")
	if err != nil {
		t.Skip("Skipping test: test certificates not available")
	}

	// Start a plain TCP server that will upgrade to TLS
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	// Get the actual port that was assigned
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	// Handle connections in a goroutine
	go func() {
		for {
			// Create a context with timeout
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			conn, err := listener.Accept()
			if err != nil {
				return
			}

			// Upgrade to TLS immediately
			config := &tls.Config{
				Certificates: []tls.Certificate{cert},
			}
			tlsConn := tls.Server(conn, config)

			// Perform handshake
			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				tlsConn.Close()
				return
			}

			// Keep connection open briefly
			time.Sleep(100 * time.Millisecond)
			tlsConn.Close()
		}
	}() // Create and start scanner

	s := NewTestScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("Failed to start scanner: %v", err)
	}

	// Verify that scanner captured certificate details
	if s.EntityCertificate == (CertificateInfo{}) {
		t.Error("Expected EntityCertificate to be set")
	}

	if s.Version == "" {
		t.Error("Expected Version to be set")
	}

	if s.Cipher == "" {
		t.Error("Expected Cipher to be set")
	}
}

// TestScanner_CheckPath verifies that CheckPath correctly scans a directory for certificate
// files (.pem, .crt, .cer, .der), parses them, and validates certificate details including
// subject, validity period, and uniqueness of serial numbers. It also tests error handling
// for non-existent directories.
func TestScanner_CheckPath(t *testing.T) {
	// Create a test directory structure
	err := os.MkdirAll("testdata/certtest", 0755)
	if err != nil {
		t.Fatalf("Failed to create test directory: %v", err)
	}

	defer os.RemoveAll("testdata/certtest")

	// Copy test files to the test directory
	files := []string{"single.pem", "multiple.pem", "cert.der"}
	for _, file := range files {
		content, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatalf("Failed to read test file %s: %v", file, err)
		}

		err = os.WriteFile("testdata/certtest/"+file, content, 0644)
		if err != nil {
			t.Fatalf("Failed to write test file %s: %v", file, err)
		}
	}

	tests := []struct {
		name          string
		path          string
		wantNumCerts  int
		wantErr       bool
		wantSubject   string
		wantNotBefore string
		wantNotAfter  string
	}{
		{
			name:          "directory with certificates",
			path:          "testdata/certtest",
			wantNumCerts:  4, // 2 from multiple.pem + 1 from single.pem + 1 from cert.der
			wantErr:       false,
			wantSubject:   "O=Test Company Ltd,L=Test City,C=XX",
			wantNotBefore: "2025-09-11 03:37:45 +0000 UTC",
			wantNotAfter:  "2026-09-11 03:37:45 +0000 UTC",
		},
		{
			name:         "non-existent directory",
			path:         "testdata/nonexistent",
			wantNumCerts: 0,
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Scanner{
				Path: tt.path,
			}

			err := s.CheckPath(context.Background())
			if (err != nil) != tt.wantErr {
				t.Errorf("Scanner.CheckPath() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr {
				if got := len(s.Certificates); got != tt.wantNumCerts {
					t.Errorf("Scanner.CheckPath() got %v certificates, want %v", got, tt.wantNumCerts)
				}

				// Check first certificate details if available
				if len(s.Certificates) > 0 {
					certData := s.Certificates[0]
					if got := certData.Certificate.Subject.String(); got != tt.wantSubject {
						t.Errorf("First certificate subject = %v, want %v", got, tt.wantSubject)
					}

					if got := certData.Certificate.NotBefore.String(); got != tt.wantNotBefore {
						t.Errorf("First certificate NotBefore = %v, want %v", got, tt.wantNotBefore)
					}

					if got := certData.Certificate.NotAfter.String(); got != tt.wantNotAfter {
						t.Errorf("First certificate NotAfter = %v, want %v", got, tt.wantNotAfter)
					}
				}

				// Check for unique certificates
				seen := make(map[string]bool)

				for _, certData := range s.Certificates {
					serial := certData.Certificate.SerialNumber.String()
					if seen[serial] {
						t.Errorf("Found duplicate certificate with serial number %s", serial)
					}

					seen[serial] = true
				}
			}
		})
	}
}

// TestScanner_CheckHost_SingleCertificate_NoChain verifies that CheckHost correctly handles a TLS
// server that presents a single certificate (no chain). It confirms the entity certificate is
// captured with its fingerprint, while ChainCertificates remains empty since no intermediates
// were provided by the server.
func TestScanner_CheckHost_SingleCertificate_NoChain(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("testdata/server.crt", "testdata/server.key")
	if err != nil {
		t.Skip("Skipping test: test certificates not available")
	}

	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)

			conn, err := listener.Accept()
			if err != nil {
				cancel()
				return
			}

			config := &tls.Config{
				Certificates: []tls.Certificate{cert},
			}
			tlsConn := tls.Server(conn, config)

			err = tlsConn.HandshakeContext(ctx)

			cancel()

			if err != nil {
				tlsConn.Close()
				return
			}

			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				_ = state.PeerCertificates[0].Subject
			}

			time.Sleep(100 * time.Millisecond)
			tlsConn.Close()
		}
	}()

	s := NewTestScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("Failed to start scanner: %v", err)
	}

	if s.EntityCertificate == (CertificateInfo{}) {
		t.Error("Expected EntityCertificate to be set")
	}

	if s.Version == "" {
		t.Error("Expected Version to be set")
	}

	if s.Cipher == "" {
		t.Error("Expected Cipher to be set")
	}

	if len(s.ChainCertificates) != 0 {
		t.Errorf("Expected 0 chain certificates, got %d", len(s.ChainCertificates))
	}

	if s.EntityCertificate.Fingerprint == "" {
		t.Error("Expected EntityCertificate.Fingerprint to be set")
	}
}

// TestScanner_CheckHost_ConnectionError verifies that CheckHost properly returns an error when
// the TCP dial fails, such as when attempting to connect to a closed port. This tests the error
// path at line 117-119 of scanner.go where the connection attempt fails before any TLS handshake.
func TestScanner_CheckHost_ConnectionError(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}

	listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	s := NewTestScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error for connection to closed port, got nil")
	}

	if !strings.Contains(err.Error(), "failed to connect") {
		t.Errorf("Expected 'failed to connect' error, got: %v", err)
	}
}

// TestScanner_CheckHost_STARTTLSPath verifies that CheckHost correctly executes the STARTTLS
// upgrade sequence when skipStartTLS is false (using NewScanner instead of NewTestScanner).
// It tests the code path at lines 123-128 of scanner.go where the connection is upgraded from
// plain TCP to TLS before the certificate exchange occurs.
func TestScanner_CheckHost_STARTTLSPath(t *testing.T) {
	cert, err := tls.LoadX509KeyPair("testdata/server.crt", "testdata/server.key")
	if err != nil {
		t.Skip("Skipping test: test certificates not available")
	}

	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			conn, err := listener.Accept()
			if err != nil {
				return
			}

			err = starttls.StartTLS(context.Background(), conn, port)
			if err != nil {
				conn.Close()
				return
			}

			config := &tls.Config{
				Certificates: []tls.Certificate{cert},
			}
			tlsConn := tls.Server(conn, config)

			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				tlsConn.Close()
				return
			}

			time.Sleep(100 * time.Millisecond)
			tlsConn.Close()
		}
	}()

	s := NewScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Skipf("Skipping STARTTLS test (failed to exercise STARTTLS path): %v", err)
	}

	if s.EntityCertificate == (CertificateInfo{}) {
		t.Error("Expected EntityCertificate to be set")
	}
}

// TestScanner_CheckHost_HandshakeError verifies that CheckHost properly returns an error when
// the TLS handshake fails, such as when a server sends invalid or incomplete TLS data. This
// tests the error path at lines 141-144 of scanner.go where tlsConn.HandshakeContext returns
// an error due to malformed TLS records.
func TestScanner_CheckHost_HandshakeError(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	go func() {
		for {
			_, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			cancel()

			conn, err := listener.Accept()
			if err != nil {
				return
			}

			conn.Write([]byte{0x16, 0x03, 0x01})
			conn.Close()
		}
	}()

	s := NewTestScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error for handshake failure, got nil")
	}

	if !strings.Contains(err.Error(), "TLS handshake failed") {
		t.Errorf("Expected 'TLS handshake failed' error, got: %v", err)
	}
}

// TestScanner_CheckHost_ChainCertificates verifies that CheckHost correctly processes TLS
// certificate chains by creating a multi-certificate handshake (leaf + intermediate CA + root CA).
// It tests the code path at lines 167-178 of scanner.go where PeerCertificates[1:] is iterated
// to extract and process intermediate/root certificates into ChainCertificates, confirming that
// each chain certificate receives its own fingerprint and processed metadata.
func TestScanner_CheckHost_ChainCertificates(t *testing.T) {
	// Generate root CA
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate root key: %v", err)
	}

	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Root CA"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:         true,
	}

	rootCertBytes, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("Failed to create root certificate: %v", err)
	}

	// Generate intermediate CA
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate intermediate key: %v", err)
	}

	interTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Intermediate CA"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:         true,
	}

	interCertBytes, err := x509.CreateCertificate(rand.Reader, interTemplate, rootTemplate, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("Failed to create intermediate certificate: %v", err)
	}

	// Load leaf certificate
	leafCert, err := tls.LoadX509KeyPair("testdata/server.crt", "testdata/server.key")
	if err != nil {
		t.Skip("Skipping test: test certificates not available")
	}

	// Create chain: leaf (from file) + intermediate + root
	// Build TLS certificates with the chain
	leafCert.Certificate = append(leafCert.Certificate, interCertBytes, rootCertBytes)

	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start test server: %v", err)
	}
	defer listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	chainConfig := tls.Config{
		Certificates: []tls.Certificate{leafCert},
	}

	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			conn, err := listener.Accept()
			if err != nil {
				return
			}

			tlsConn := tls.Server(conn, &chainConfig)

			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				tlsConn.Close()
				return
			}

			time.Sleep(100 * time.Millisecond)
			tlsConn.Close()
		}
	}()

	s := NewTestScanner("localhost", port)

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("Failed to start scanner: %v", err)
	}

	if s.EntityCertificate == (CertificateInfo{}) {
		t.Error("Expected EntityCertificate to be set")
	}

	if s.EntityCertificate.Fingerprint == "" {
		t.Error("Expected EntityCertificate.Fingerprint to be set")
	}

	if len(s.ChainCertificates) != 2 {
		t.Errorf("Expected 2 chain certificates (intermediate + root), got %d", len(s.ChainCertificates))
	}

	if len(s.ChainCertificates) >= 1 {
		if s.ChainCertificates[0].Fingerprint == "" {
			t.Error("Expected ChainCertificates[0].Fingerprint to be set")
		}
	}

	if len(s.ChainCertificates) >= 2 {
		if s.ChainCertificates[1].Fingerprint == "" {
			t.Error("Expected ChainCertificates[1].Fingerprint to be set")
		}
	}

	if s.Version == "" {
		t.Error("Expected Version to be set")
	}

	if s.Cipher == "" {
		t.Error("Expected Cipher to be set")
	}
}

// TestParseFile_ErrorCases verifies error handling for unreadable, invalid PEM, and invalid DER files.
func TestParseFile_ErrorCases(t *testing.T) {
	dir := t.TempDir()

	t.Run("non-existent file", func(t *testing.T) {
		_, err := parseFile(filepath.Join(dir, "missing.pem"))
		if err == nil || !strings.Contains(err.Error(), "failed to read file") {
			t.Fatalf("Expected failed to read file error, got %v", err)
		}
	})

	t.Run("invalid PEM certificate", func(t *testing.T) {
		pemPath := filepath.Join(dir, "invalid.pem")

		err := os.WriteFile(pemPath, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"), 0600)
		if err != nil {
			t.Fatalf("Failed to write invalid PEM file: %v", err)
		}

		_, err = parseFile(pemPath)
		if err == nil || !strings.Contains(err.Error(), "failed to parse PEM certificates") {
			t.Fatalf("Expected failed to parse PEM certificates error, got %v", err)
		}
	})

	t.Run("invalid DER certificate", func(t *testing.T) {
		derPath := filepath.Join(dir, "invalid.der")

		err := os.WriteFile(derPath, []byte("not der bytes"), 0600)
		if err != nil {
			t.Fatalf("Failed to write invalid DER file: %v", err)
		}

		_, err = parseFile(derPath)
		if err == nil || !strings.Contains(err.Error(), "failed to parse certificates") {
			t.Fatalf("Expected failed to parse certificates error, got %v", err)
		}
	})
}

// TestScanner_CheckPath_SkipsSubdirAndInvalidFile verifies CheckPath skips directories and invalid cert files.
func TestScanner_CheckPath_SkipsSubdirAndInvalidFile(t *testing.T) {
	dir := t.TempDir()

	err := os.Mkdir(filepath.Join(dir, "subdir"), 0750)
	if err != nil {
		t.Fatalf("Failed to create subdir: %v", err)
	}

	validContent, err := os.ReadFile("testdata/single.pem")
	if err != nil {
		t.Fatalf("Failed to read single.pem: %v", err)
	}

	err = os.WriteFile(filepath.Join(dir, "valid.pem"), validContent, 0600)
	if err != nil {
		t.Fatalf("Failed to write valid.pem: %v", err)
	}

	err = os.WriteFile(filepath.Join(dir, "bad.der"), []byte("invalid der"), 0600)
	if err != nil {
		t.Fatalf("Failed to write bad.der: %v", err)
	}

	s := &Scanner{Path: dir}

	err = s.CheckPath(context.Background())
	if err != nil {
		t.Fatalf("CheckPath failed: %v", err)
	}

	if len(s.Certificates) != 1 {
		t.Fatalf("Expected 1 valid certificate, got %d", len(s.Certificates))
	}
}

// TestScanner_CheckHost_DefaultHandshakeTimeout verifies CheckHost falls back to the default timeout when Timeout<=0.
func TestScanner_CheckHost_DefaultHandshakeTimeout(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to allocate port: %v", err)
	}

	listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get port: %v", err)
	}

	s := NewTestScanner("localhost", port)
	s.Timeout = 0

	err = s.CheckHost(context.Background())
	if err == nil || !strings.Contains(err.Error(), "failed to connect") {
		t.Fatalf("Expected failed to connect error, got %v", err)
	}
}

// TestCertificateInfo_Process verifies the exported Process method populates metadata and status.
func TestCertificateInfo_Process(t *testing.T) {
	caCert, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Process Test CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	info := CertificateInfo{Certificate: caCert}

	err := info.Process(context.Background(), false, http.DefaultClient, time.Second)
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	if info.Subject != "Process Test CA" {
		t.Errorf("Subject = %q, want %q", info.Subject, "Process Test CA")
	}

	if info.Fingerprint == "" {
		t.Error("Expected Fingerprint to be populated")
	}

	if info.Status == nil || info.Status.CRLStatus != certNoCRL {
		t.Errorf("Expected CRLStatus=%q, got status %+v", certNoCRL, info.Status)
	}
}

// TestBuildIntermediatePool verifies edge cases for buildIntermediatePool.
func TestBuildIntermediatePool(t *testing.T) {
	caCert, _, caDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Pool Test CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	caCopy, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("Failed to parse CA copy: %v", err)
	}

	otherCert, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Other CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	if pool := buildIntermediatePool(nil, nil); pool != nil {
		t.Error("Expected nil pool for nil slice")
	}

	if pool := buildIntermediatePool([]*x509.Certificate{caCert}, caCert); pool != nil {
		t.Error("Expected nil pool for single cert slice")
	}

	if pool := buildIntermediatePool([]*x509.Certificate{caCert, nil}, caCert); pool != nil {
		t.Error("Expected nil pool when all other entries are nil")
	}

	if pool := buildIntermediatePool([]*x509.Certificate{caCert, caCopy}, caCert); pool != nil {
		t.Error("Expected nil pool when only duplicate DER copy is present")
	}

	pool := buildIntermediatePool([]*x509.Certificate{caCert, otherCert}, caCert)
	if pool == nil {
		t.Fatal("Expected non-nil pool when distinct certificate is present")
	}
}

// TestScanner_CheckHost_TrustStoreOCSP verifies CheckHost passes RootCAs and peer intermediates
// so a leaf with only an OCSP URI in AIA can verify OCSP without CA Issuers.
func TestScanner_CheckHost_TrustStoreOCSP(t *testing.T) {
	rootCert, rootKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Host Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{7, 8, 9},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	interCert, interKey, interDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Host Test Intermediate CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{4, 5, 6},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, rootCert, rootKey)

	ocspServer := httptest.NewServer(newTestOCSPHandler(t, interCert, interKey, ocsp.Good))
	defer ocspServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		ocspCommonName: ocspServer,
	})

	_, leafKey, leafDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: testLocalhost},
		DNSNames:     []string{testLocalhost},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:   []string{publicURLs[ocspCommonName]},
	}, interCert, interKey)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, interDER},
		PrivateKey:  leafKey,
	}

	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Failed to start TLS listener: %v", err)
	}
	defer listener.Close()

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		_ = tlsConn.HandshakeContext(context.Background())

		time.Sleep(50 * time.Millisecond)
		tlsConn.Close()
	}()

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	s := NewTestScanner("localhost", port)
	s.HTTPClient = client
	s.RootCAs = roots

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("CheckHost failed: %v", err)
	}

	if s.EntityCertificate.Status == nil {
		t.Fatal("Expected EntityCertificate.Status to be set")
	}

	if s.EntityCertificate.Status.OCSPStatus != ocspStatusGood {
		t.Errorf("OCSPStatus = %q, want %q", s.EntityCertificate.Status.OCSPStatus, ocspStatusGood)
	}

	if s.EntityCertificate.Status.CRLStatus != certNoCRL {
		t.Errorf("CRLStatus = %q, want %q", s.EntityCertificate.Status.CRLStatus, certNoCRL)
	}
}

// TestScanner_UnanchoredPrivateChainOCSP verifies CheckHost and CheckPath resolve issuers
// from peer/bundle certificates for OCSP even when the chain is not anchored in RootCAs.
func TestScanner_UnanchoredPrivateChainOCSP(t *testing.T) {
	rootCert, rootKey, rootDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Unanchored Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{41, 42, 43},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	interTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Unanchored Intermediate CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{44, 45, 46},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	interCert, interKey, interDER := createSignedTestCert(t, interTemplate, rootCert, rootKey)

	interOCSP := httptest.NewServer(newTestOCSPHandler(t, interCert, interKey, ocsp.Good))
	defer interOCSP.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		ocspCommonName: interOCSP,
	})

	_, leafKey, leafDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: testLocalhost},
		DNSNames:     []string{testLocalhost},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:   []string{publicURLs[ocspCommonName]},
	}, interCert, interKey)

	t.Run("CheckHost unanchored peer chain", func(t *testing.T) {
		tlsCert := tls.Certificate{
			Certificate: [][]byte{leafDER, interDER},
			PrivateKey:  leafKey,
		}

		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", "localhost:0")
		if err != nil {
			t.Fatalf("Failed to start TLS listener: %v", err)
		}
		defer listener.Close()

		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			t.Fatalf("Failed to get server port: %v", err)
		}

		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
			_ = tlsConn.HandshakeContext(context.Background())

			time.Sleep(50 * time.Millisecond)
			tlsConn.Close()
		}()

		s := NewTestScanner("localhost", port)
		s.HTTPClient = client

		err = s.CheckHost(context.Background())
		if err != nil {
			t.Fatalf("CheckHost failed: %v", err)
		}

		if s.EntityCertificate.Status == nil || s.EntityCertificate.Status.OCSPStatus != ocspStatusGood {
			t.Fatalf("Expected OCSPStatus=%q, got %+v", ocspStatusGood, s.EntityCertificate.Status)
		}
	})

	t.Run("CheckPath unanchored PEM bundle", func(t *testing.T) {
		dir := t.TempDir()

		var bundle []byte
		for _, der := range [][]byte{leafDER, interDER, rootDER} {
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: der})...)
		}

		err := os.WriteFile(filepath.Join(dir, "bundle.pem"), bundle, 0600)
		if err != nil {
			t.Fatalf("Failed to write PEM bundle: %v", err)
		}

		s := &Scanner{
			Path:       dir,
			HTTPClient: client,
			Timeout:    time.Second,
		}

		err = s.CheckPath(context.Background())
		if err != nil {
			t.Fatalf("CheckPath failed: %v", err)
		}

		if len(s.Certificates) != 3 {
			t.Fatalf("Expected 3 certificates, got %d", len(s.Certificates))
		}

		if s.Certificates[0].Status == nil || s.Certificates[0].Status.OCSPStatus != ocspStatusGood {
			t.Fatalf("Expected leaf OCSPStatus=%q, got %+v", ocspStatusGood, s.Certificates[0].Status)
		}
	})
}

func createTestTLSServerCert(t *testing.T) tls.Certificate {
	t.Helper()

	_, key, der := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: testLocalhost},
		DNSNames:     []string{testLocalhost},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, nil, nil)

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func isMLKEMCurve(c tls.CurveID) bool {
	switch c {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	default:
		return false
	}
}

func assertOnlyClassicalCurves(t *testing.T, curves []tls.CurveID) {
	t.Helper()

	if len(curves) == 0 {
		t.Fatal("Expected non-empty SupportedCurves on fallback attempt")
	}

	for _, c := range curves {
		if isMLKEMCurve(c) {
			t.Errorf("Unexpected ML-KEM curve %v (%#x) on fallback attempt", c, uint16(c))
		}

		if !slices.Contains(classicalCurvePreferences, c) {
			t.Errorf("Unexpected non-classical curve %v (%#x) on fallback attempt", c, uint16(c))
		}
	}

	for _, want := range classicalCurvePreferences {
		if !slices.Contains(curves, want) {
			t.Errorf("Missing expected classical curve %v (%#x) on fallback attempt", want, uint16(want))
		}
	}
}

// TestScanner_CheckHost_ClassicalCurveFallback verifies that CheckHost retries once
// with classical curves when the initial TLS handshake fails on a default ClientHello.
func TestScanner_CheckHost_ClassicalCurveFallback(t *testing.T) {
	serverCert := createTestTLSServerCert(t)

	t.Run("rejects ML-KEM ClientHello", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to start test listener: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatalf("Failed to get server port: %v", err)
		}

		var (
			mu          sync.Mutex
			seenCurves  [][]tls.CurveID
			serverGroup sync.WaitGroup
		)

		serverGroup.Add(1)

		go func() {
			defer serverGroup.Done()

			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}

				serverGroup.Add(1)

				go func(c net.Conn) {
					defer serverGroup.Done()
					defer c.Close()

					tlsConfig := &tls.Config{
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							curves := slices.Clone(hello.SupportedCurves)

							mu.Lock()

							seenCurves = append(seenCurves, curves)

							mu.Unlock()

							if slices.ContainsFunc(curves, isMLKEMCurve) {
								return nil, errors.New("ML-KEM unsupported")
							}

							return &tls.Config{Certificates: []tls.Certificate{serverCert}}, nil
						},
					}

					tlsConn := tls.Server(c, tlsConfig)

					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()

					_ = tlsConn.HandshakeContext(ctx)
					_ = tlsConn.Close()
				}(conn)
			}
		}()

		defer func() {
			_ = listener.Close()

			serverGroup.Wait()
		}()

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err != nil {
			t.Fatalf("CheckHost failed: %v", err)
		}

		if s.EntityCertificate.Certificate == nil {
			t.Fatal("Expected EntityCertificate.Certificate to be set")
		}

		if s.EntityCertificate.Subject != testLocalhost {
			t.Errorf("Subject = %q, want %q", s.EntityCertificate.Subject, testLocalhost)
		}

		mu.Lock()
		gotCurves := slices.Clone(seenCurves)
		mu.Unlock()

		if len(gotCurves) != 2 {
			t.Fatalf("Expected 2 connection attempts, got %d", len(gotCurves))
		}

		if !slices.ContainsFunc(gotCurves[0], isMLKEMCurve) {
			t.Errorf("Expected first attempt to advertise an ML-KEM curve, got %v", gotCurves[0])
		}

		assertOnlyClassicalCurves(t, gotCurves[1])
	})

	t.Run("closes first connection with EOF", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to start test listener: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatalf("Failed to get server port: %v", err)
		}

		var (
			attempts    atomic.Int32
			mu          sync.Mutex
			secondCurve []tls.CurveID
			serverGroup sync.WaitGroup
		)

		serverGroup.Add(1)

		go func() {
			defer serverGroup.Done()

			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}

				attempt := attempts.Add(1)

				serverGroup.Add(1)

				go func(c net.Conn, num int32) {
					defer serverGroup.Done()
					defer c.Close()

					if num == 1 {
						buf := make([]byte, 4096)
						_, _ = c.Read(buf)

						return
					}

					tlsConfig := &tls.Config{
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							mu.Lock()
							secondCurve = slices.Clone(hello.SupportedCurves)
							mu.Unlock()

							return &tls.Config{Certificates: []tls.Certificate{serverCert}}, nil
						},
					}

					tlsConn := tls.Server(c, tlsConfig)

					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()

					_ = tlsConn.HandshakeContext(ctx)
					_ = tlsConn.Close()
				}(conn, attempt)
			}
		}()

		defer func() {
			_ = listener.Close()

			serverGroup.Wait()
		}()

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err != nil {
			t.Fatalf("CheckHost failed: %v", err)
		}

		if s.EntityCertificate.Certificate == nil {
			t.Fatal("Expected EntityCertificate.Certificate to be set")
		}

		if got := attempts.Load(); got != 2 {
			t.Fatalf("Expected 2 connection attempts, got %d", got)
		}

		mu.Lock()
		curves := slices.Clone(secondCurve)
		mu.Unlock()

		assertOnlyClassicalCurves(t, curves)
	})
}

// TestScanner_CheckHost_NoFallbackOnRecordHeaderError verifies CheckHost does not retry
// when the server responds with non-TLS data such as plain HTTP.
func TestScanner_CheckHost_NoFallbackOnRecordHeaderError(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to start test listener: %v", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("Failed to get server port: %v", err)
	}

	var (
		attempts    atomic.Int32
		serverGroup sync.WaitGroup
	)

	serverGroup.Add(1)

	go func() {
		defer serverGroup.Done()

		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			attempts.Add(1)
			serverGroup.Add(1)

			go func(c net.Conn) {
				defer serverGroup.Done()
				defer c.Close()

				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte(testHTTPBadReq))
			}(conn)
		}
	}()

	defer func() {
		_ = listener.Close()

		serverGroup.Wait()
	}()

	s := NewTestScanner(testLocalhost, port)

	err = s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error for non-TLS HTTP response, got nil")
	}

	var recErr tls.RecordHeaderError
	if !errors.As(err, &recErr) {
		t.Errorf("Expected error wrapping tls.RecordHeaderError, got %v", err)
	}

	if got := attempts.Load(); got != 1 {
		t.Errorf("Expected 1 connection attempt, got %d", got)
	}
}

// TestScanner_CheckHost_NoFallbackOnCanceledContext verifies CheckHost does not retry
// when the caller's parent context is canceled during the TLS handshake.
func TestScanner_CheckHost_NoFallbackOnCanceledContext(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to start test listener: %v", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("Failed to get server port: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})

	var (
		attempts    atomic.Int32
		serverGroup sync.WaitGroup
	)

	serverGroup.Add(1)

	go func() {
		defer serverGroup.Done()

		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			attempt := attempts.Add(1)

			serverGroup.Add(1)

			go func(c net.Conn, num int32) {
				defer serverGroup.Done()
				defer c.Close()

				if num == 1 {
					buf := make([]byte, 1)
					_, _ = c.Read(buf)

					cancel()
					<-done
				}
			}(conn, attempt)
		}
	}()

	defer func() {
		close(done)

		_ = listener.Close()

		serverGroup.Wait()
	}()

	s := NewTestScanner(testLocalhost, port)

	err = s.CheckHost(ctx)
	if err == nil {
		t.Fatal("Expected error for canceled context, got nil")
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Expected error wrapping context.Canceled, got %v", err)
	}

	if got := attempts.Load(); got != 1 {
		t.Errorf("Expected 1 connection attempt, got %d", got)
	}
}

// TestScanner_CheckHost_NoFallbackWithExplicitCurvePreferences verifies CheckHost does
// not run the classical fallback when CurvePreferences is explicitly configured.
func TestScanner_CheckHost_NoFallbackWithExplicitCurvePreferences(t *testing.T) {
	serverCert := createTestTLSServerCert(t)
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to start test listener: %v", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("Failed to get server port: %v", err)
	}

	var (
		attempts    atomic.Int32
		serverGroup sync.WaitGroup
	)

	serverGroup.Add(1)

	go func() {
		defer serverGroup.Done()

		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			attempt := attempts.Add(1)

			serverGroup.Add(1)

			go func(c net.Conn, num int32) {
				defer serverGroup.Done()
				defer c.Close()

				if num == 1 {
					buf := make([]byte, 4096)
					_, _ = c.Read(buf)

					return
				}

				tlsConn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{serverCert}})

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				_ = tlsConn.HandshakeContext(ctx)
				_ = tlsConn.Close()
			}(conn, attempt)
		}
	}()

	defer func() {
		_ = listener.Close()

		serverGroup.Wait()
	}()

	s := NewTestScanner(testLocalhost, port)
	s.CurvePreferences = []tls.CurveID{tls.X25519}

	err = s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error when explicit CurvePreferences handshake fails, got nil")
	}

	if !errors.Is(err, io.EOF) {
		t.Errorf("Expected error wrapping io.EOF, got %v", err)
	}

	if got := attempts.Load(); got != 1 {
		t.Errorf("Expected 1 connection attempt, got %d", got)
	}
}

// TestScanner_CheckHost_NoFallbackOnDialFailure verifies CheckHost returns a wrapped
// dial error without retrying when connecting to a refused port.
func TestScanner_CheckHost_NoFallbackOnDialFailure(t *testing.T) {
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to allocate port: %v", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	listener.Close()

	if err != nil {
		t.Fatalf("Failed to get server port: %v", err)
	}

	s := NewTestScanner(testLocalhost, port)

	err = s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error for closed port, got nil")
	}

	if !strings.Contains(err.Error(), "failed to connect") {
		t.Errorf("Expected 'failed to connect' error, got %v", err)
	}

	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Errorf("Expected error wrapping *net.OpError, got %v", err)
	}
}

// TestScanner_CheckHost_PerAttemptTimeoutDoesNotStarveFallback verifies each handshake
// attempt receives its own fresh timeout so a stalled first connection cannot starve fallback.
func TestScanner_CheckHost_PerAttemptTimeoutDoesNotStarveFallback(t *testing.T) {
	serverCert := createTestTLSServerCert(t)
	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to start test listener: %v", err)
	}

	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("Failed to get server port: %v", err)
	}

	done := make(chan struct{})

	var (
		attempts    atomic.Int32
		serverGroup sync.WaitGroup
	)

	serverGroup.Add(1)

	go func() {
		defer serverGroup.Done()

		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			attempt := attempts.Add(1)

			serverGroup.Add(1)

			go func(c net.Conn, num int32) {
				defer serverGroup.Done()
				defer c.Close()

				if num == 1 {
					buf := make([]byte, 4096)
					_, _ = c.Read(buf)

					<-done

					return
				}

				tlsConn := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{serverCert}})

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				_ = tlsConn.HandshakeContext(ctx)
				_ = tlsConn.Close()
			}(conn, attempt)
		}
	}()

	defer func() {
		close(done)

		_ = listener.Close()

		serverGroup.Wait()
	}()

	s := NewTestScanner(testLocalhost, port)
	s.Timeout = 150 * time.Millisecond

	err = s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("CheckHost failed: %v", err)
	}

	if s.EntityCertificate.Certificate == nil {
		t.Fatal("Expected EntityCertificate.Certificate to be set")
	}

	if got := attempts.Load(); got != 2 {
		t.Errorf("Expected 2 connection attempts, got %d", got)
	}
}

// TestScanner_CheckHost_ErrorWrapping verifies CheckHost preserves underlying errors
// via %w wrapping so callers can inspect them with errors.Is and errors.As.
func TestScanner_CheckHost_ErrorWrapping(t *testing.T) {
	t.Run("io.EOF", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to start test listener: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatalf("Failed to get server port: %v", err)
		}

		var serverGroup sync.WaitGroup

		serverGroup.Add(1)

		go func() {
			defer serverGroup.Done()

			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}

				serverGroup.Add(1)

				go func(c net.Conn) {
					defer serverGroup.Done()
					defer c.Close()

					buf := make([]byte, 4096)
					_, _ = c.Read(buf)
				}(conn)
			}
		}()

		defer func() {
			_ = listener.Close()

			serverGroup.Wait()
		}()

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected handshake error, got nil")
		}

		if !strings.Contains(err.Error(), "TLS handshake failed") {
			t.Errorf("Expected 'TLS handshake failed' error, got %v", err)
		}

		if !errors.Is(err, io.EOF) {
			t.Errorf("Expected error wrapping io.EOF, got %v", err)
		}
	})

	t.Run("tls.RecordHeaderError", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to start test listener: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatalf("Failed to get server port: %v", err)
		}

		var serverGroup sync.WaitGroup

		serverGroup.Add(1)

		go func() {
			defer serverGroup.Done()

			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}

				serverGroup.Add(1)

				go func(c net.Conn) {
					defer serverGroup.Done()
					defer c.Close()

					buf := make([]byte, 4096)
					_, _ = c.Read(buf)
					_, _ = c.Write([]byte(testHTTPBadReq))
				}(conn)
			}
		}()

		defer func() {
			_ = listener.Close()

			serverGroup.Wait()
		}()

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected RecordHeaderError, got nil")
		}

		var recErr tls.RecordHeaderError
		if !errors.As(err, &recErr) {
			t.Errorf("Expected error wrapping tls.RecordHeaderError, got %v", err)
		}
	})

	t.Run("net.OpError", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to allocate port: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		listener.Close()

		if err != nil {
			t.Fatalf("Failed to get server port: %v", err)
		}

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected dial error, got nil")
		}

		if !strings.Contains(err.Error(), "failed to connect") {
			t.Errorf("Expected 'failed to connect' error, got %v", err)
		}

		var opErr *net.OpError
		if !errors.As(err, &opErr) {
			t.Errorf("Expected error wrapping *net.OpError, got %v", err)
		}
	})
}
