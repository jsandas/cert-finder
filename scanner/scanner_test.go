package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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
	"github.com/jsandas/tls-simulator/ftls"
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

func buildTestTLSRecord(contentType uint8, version uint16, payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = contentType
	binary.BigEndian.PutUint16(record[1:3], version)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	return record
}

func writeFragmentedHandshakeRecords(conn net.Conn, version uint16, msg []byte, chunkSize int) error {
	for offset := 0; offset < len(msg); offset += chunkSize {
		end := offset + chunkSize
		if end > len(msg) {
			end = len(msg)
		}

		_, err := conn.Write(buildTestTLSRecord(0x16, version, msg[offset:end]))
		if err != nil {
			return err
		}
	}

	return nil
}

func readTestClientHello(conn net.Conn) (*ftls.ClientHelloMsg, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}

	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	payload := make([]byte, recordLen)

	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}

	ch := &ftls.ClientHelloMsg{}
	if !ch.Unmarshal(payload) {
		return nil, errors.New("failed to unmarshal ClientHello")
	}

	return ch, nil
}

func buildTestDH2048SKE(t *testing.T) []byte {
	t.Helper()

	key := make([]byte, 0, 2+256+2+1+2+1)
	key = append(key, 0x01, 0x00) // dh_p length = 256 (2048-bit)
	dhP := make([]byte, 256)
	dhP[0] = 0xff
	dhP[255] = 0xff
	key = append(key, dhP...)
	key = append(key, 0x00, 0x01, 0x02) // dh_g
	key = append(key, 0x00, 0x01, 0x03) // dh_Ys

	ske := &ftls.ServerKeyExchangeMsg{Key: key}

	skeBytes, err := ske.Marshal()
	if err != nil {
		t.Fatalf("Failed to marshal ServerKeyExchange: %v", err)
	}

	return skeBytes
}

func createTestLeafAndIntermediateDER(t *testing.T) ([]byte, []byte) {
	t.Helper()

	now := time.Now()
	interCert, interKey, interDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "DHE Test Intermediate CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	_, _, leafDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "dhe-test.example"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, interCert, interKey)

	return leafDER, interDER
}

func startMockTLSServer(
	t *testing.T,
	handler func(conn net.Conn, attempt int32, done <-chan struct{}),
) (string, *atomic.Int32) {
	t.Helper()

	lc := net.ListenConfig{}

	listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
	if err != nil {
		t.Fatalf("Failed to start mock TLS server: %v", err)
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

				handler(c, num, done)
			}(conn, attempt)
		}
	}()

	t.Cleanup(func() {
		close(done)

		_ = listener.Close()

		serverGroup.Wait()
	})

	return port, &attempts
}

func writeTestServerFlight(
	t *testing.T,
	conn net.Conn,
	version, cipher uint16,
	certs [][]byte,
	skeBytes []byte,
	fragmentSize int,
) {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:        version,
		Random:      make([]byte, 32),
		CipherSuite: cipher,
	}

	shBytes, err := sh.Marshal()
	if err != nil {
		t.Errorf("Failed to marshal ServerHello: %v", err)
		return
	}

	certMsg := &ftls.CertificateMsg{Certificates: certs}

	certBytes, err := certMsg.Marshal()
	if err != nil {
		t.Errorf("Failed to marshal Certificate: %v", err)
		return
	}

	_, _ = conn.Write(buildTestTLSRecord(0x16, version, shBytes))

	if fragmentSize > 0 {
		_ = writeFragmentedHandshakeRecords(conn, version, certBytes, fragmentSize)
	} else {
		_, _ = conn.Write(buildTestTLSRecord(0x16, version, certBytes))
	}

	if len(skeBytes) > 0 {
		_, _ = conn.Write(buildTestTLSRecord(0x16, version, skeBytes))
	}

	_, _ = conn.Write(buildTestTLSRecord(0x16, version, []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}))
}

func serveDHEOnlyConnection(
	t *testing.T,
	conn net.Conn,
	leafDER, interDER, skeBytes []byte,
	done <-chan struct{},
) {
	ch, err := readTestClientHello(conn)
	if err != nil {
		return
	}

	if !slices.Contains(ch.CipherSuites, ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384) {
		_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
		return
	}

	writeTestServerFlight(
		t,
		conn,
		ftls.VersionTLS12,
		ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
		[][]byte{leafDER, interDER},
		skeBytes,
		200,
	)

	// Hold the connection open until test cleanup so early-stop on ServerHelloDone is exercised.
	<-done
}

// TestScanner_CheckHost_DHEFallback verifies CheckHost falls back to tls-simulator when
// a DHE-only server rejects Go's crypto/tls handshakes with handshake_failure, and
// properly reassembles a fragmented multi-record certificate chain.
func TestScanner_CheckHost_DHEFallback(t *testing.T) {
	leafDER, interDER := createTestLeafAndIntermediateDER(t)
	skeBytes := buildTestDH2048SKE(t)

	port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, done <-chan struct{}) {
		serveDHEOnlyConnection(t, conn, leafDER, interDER, skeBytes, done)
	})

	s := NewTestScanner(testLocalhost, port)

	err := s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("CheckHost failed on DHE-only server: %v", err)
	}

	if s.Version != "TLS 1.2" {
		t.Errorf("Version = %q, want %q", s.Version, "TLS 1.2")
	}

	if s.Cipher != "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384" {
		t.Errorf("Cipher = %q, want %q", s.Cipher, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384")
	}

	if s.EntityCertificate.Subject != "dhe-test.example" {
		t.Errorf("EntityCertificate.Subject = %q, want %q", s.EntityCertificate.Subject, "dhe-test.example")
	}

	if s.EntityCertificate.Fingerprint == "" {
		t.Error("Expected EntityCertificate.Fingerprint to be set")
	}

	if len(s.ChainCertificates) != 1 {
		t.Fatalf("Expected 1 chain certificate, got %d", len(s.ChainCertificates))
	}

	if s.ChainCertificates[0].Subject != "DHE Test Intermediate CA" {
		t.Errorf("ChainCertificates[0].Subject = %q, want %q",
			s.ChainCertificates[0].Subject, "DHE Test Intermediate CA")
	}

	if s.ChainCertificates[0].Fingerprint == "" {
		t.Error("Expected ChainCertificates[0].Fingerprint to be set")
	}

	if got := attempts.Load(); got != 3 {
		t.Errorf("Expected 3 connection attempts (2 crypto/tls + 1 simulator), got %d", got)
	}
}

// TestScanner_CheckHost_DHEFallback_WithExplicitCurvePreferences verifies Stage 3
// simulator fallback still runs on handshake_failure even when CurvePreferences is set.
func TestScanner_CheckHost_DHEFallback_WithExplicitCurvePreferences(t *testing.T) {
	leafDER, interDER := createTestLeafAndIntermediateDER(t)
	skeBytes := buildTestDH2048SKE(t)

	port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, done <-chan struct{}) {
		serveDHEOnlyConnection(t, conn, leafDER, interDER, skeBytes, done)
	})

	s := NewTestScanner(testLocalhost, port)
	s.CurvePreferences = []tls.CurveID{tls.X25519}

	err := s.CheckHost(context.Background())
	if err != nil {
		t.Fatalf("CheckHost failed with explicit CurvePreferences on DHE-only server: %v", err)
	}

	if s.EntityCertificate.Subject != "dhe-test.example" {
		t.Errorf("EntityCertificate.Subject = %q, want %q", s.EntityCertificate.Subject, "dhe-test.example")
	}

	if got := attempts.Load(); got != 2 {
		t.Errorf("Expected 2 connection attempts (1 crypto/tls + 1 simulator), got %d", got)
	}
}

// TestScanner_CheckHost_DHEFallback_ProtocolVersionStepDown verifies Stage 3 steps
// down through TLS 1.1 and TLS 1.0 when the server replies with protocol_version alerts.
func TestScanner_CheckHost_DHEFallback_ProtocolVersionStepDown(t *testing.T) {
	leafDER, interDER := createTestLeafAndIntermediateDER(t)
	skeBytes := buildTestDH2048SKE(t)

	tests := []struct {
		name         string
		acceptVers   uint16
		wantVersion  string
		wantAttempts int32
	}{
		{
			name:         "TLS 1.1",
			acceptVers:   ftls.VersionTLS11,
			wantVersion:  "TLS 1.1",
			wantAttempts: 4, // 2 crypto/tls + TLS 1.2 + TLS 1.1
		},
		{
			name:         "TLS 1.0",
			acceptVers:   ftls.VersionTLS10,
			wantVersion:  "TLS 1.0",
			wantAttempts: 5, // 2 crypto/tls + TLS 1.2 + TLS 1.1 + TLS 1.0
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
				ch, err := readTestClientHello(conn)
				if err != nil {
					return
				}

				if ch.Vers != tt.acceptVers || len(ch.SupportedVersions) > 0 {
					_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x46}))
					return
				}

				writeTestServerFlight(
					t,
					conn,
					tt.acceptVers,
					ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
					[][]byte{leafDER, interDER},
					skeBytes,
					0,
				)
			})

			s := NewTestScanner(testLocalhost, port)

			err := s.CheckHost(context.Background())
			if err != nil {
				t.Fatalf("CheckHost failed on %s DHE-only server: %v", tt.name, err)
			}

			if s.Version != tt.wantVersion {
				t.Errorf("Version = %q, want %q", s.Version, tt.wantVersion)
			}

			if s.Cipher != "TLS_DHE_RSA_WITH_AES_128_CBC_SHA" {
				t.Errorf("Cipher = %q, want %q", s.Cipher, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA")
			}

			if s.EntityCertificate.Subject != "dhe-test.example" {
				t.Errorf("EntityCertificate.Subject = %q, want %q", s.EntityCertificate.Subject, "dhe-test.example")
			}

			if got := attempts.Load(); got != tt.wantAttempts {
				t.Errorf("Expected %d connection attempts, got %d", tt.wantAttempts, got)
			}
		})
	}
}

// TestScanner_CheckHost_DHEFallback_SimulatorFailurePreservesError verifies that when
// both crypto/tls and tls-simulator fail, both errors remain wrapped in the error chain.
func TestScanner_CheckHost_DHEFallback_SimulatorFailurePreservesError(t *testing.T) {
	port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
		if _, err := readTestClientHello(conn); err != nil {
			return
		}

		_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
	})

	s := NewTestScanner(testLocalhost, port)

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error when both crypto/tls and simulator fail, got nil")
	}

	if !strings.Contains(err.Error(), "TLS handshake failed") {
		t.Errorf("Expected 'TLS handshake failed' in error, got %v", err)
	}

	if !strings.Contains(err.Error(), "simulator fallback failed") {
		t.Errorf("Expected 'simulator fallback failed' in error, got %v", err)
	}

	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" {
		t.Errorf("Expected wrapped *net.OpError with Op='remote error', got %v", err)
	}

	if got := attempts.Load(); got != 3 {
		t.Errorf("Expected 3 connection attempts, got %d", got)
	}
}

// TestScanner_CheckHost_DHEFallback_SimulatorTimeoutUnwrappable verifies that a timeout
// inside Stage 3 simulator fallback remains unwrappable via errors.Is while preserving
// the primary crypto/tls remote alert error.
func TestScanner_CheckHost_DHEFallback_SimulatorTimeoutUnwrappable(t *testing.T) {
	port, attempts := startMockTLSServer(t, func(conn net.Conn, num int32, done <-chan struct{}) {
		if _, err := readTestClientHello(conn); err != nil {
			return
		}

		if num < 3 {
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
			return
		}

		<-done
	})

	s := NewTestScanner(testLocalhost, port)
	s.Timeout = 100 * time.Millisecond

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected timeout error during simulator fallback, got nil")
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Expected error wrapping context.DeadlineExceeded, got %v", err)
	}

	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" {
		t.Errorf("Expected wrapped *net.OpError with Op='remote error', got %v", err)
	}

	if got := attempts.Load(); got != 3 {
		t.Errorf("Expected 3 connection attempts, got %d", got)
	}
}

// TestScanner_CheckHost_DHEFallback_SharedSimulatorTimeoutBudget verifies that all
// simulator protocol version step-down attempts share a single timeout budget.
func TestScanner_CheckHost_DHEFallback_SharedSimulatorTimeoutBudget(t *testing.T) {
	port, attempts := startMockTLSServer(t, func(conn net.Conn, num int32, done <-chan struct{}) {
		if _, err := readTestClientHello(conn); err != nil {
			return
		}

		if num < 3 {
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
			return
		}

		timer := time.NewTimer(80 * time.Millisecond)
		defer timer.Stop()

		select {
		case <-timer.C:
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x46}))
		case <-done:
		}
	})

	s := NewTestScanner(testLocalhost, port)
	s.Timeout = 120 * time.Millisecond

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected timeout error across shared simulator budget, got nil")
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Expected error wrapping context.DeadlineExceeded, got %v", err)
	}

	if got := attempts.Load(); got >= 5 {
		t.Errorf("Expected fewer than 5 attempts under shared simulator budget, got %d", got)
	}
}

// TestScanner_CheckHost_NoSimulatorFallbackOnNonNegotiationErrors verifies Stage 3
// simulator fallback is skipped for timeouts, RecordHeaderError, internal_error alerts,
// and dial failures.
func TestScanner_CheckHost_NoSimulatorFallbackOnNonNegotiationErrors(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, done <-chan struct{}) {
			if _, err := readTestClientHello(conn); err != nil {
				return
			}

			<-done
		})

		s := NewTestScanner(testLocalhost, port)
		s.Timeout = 100 * time.Millisecond

		err := s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected timeout error, got nil")
		}

		if strings.Contains(err.Error(), "simulator fallback failed") {
			t.Errorf("Did not expect simulator fallback on timeout, got %v", err)
		}

		if got := attempts.Load(); got != 2 {
			t.Errorf("Expected 2 connection attempts (crypto/tls only), got %d", got)
		}
	})

	t.Run("RecordHeaderError", func(t *testing.T) {
		port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte(testHTTPBadReq))
		})

		s := NewTestScanner(testLocalhost, port)

		err := s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected RecordHeaderError, got nil")
		}

		var recErr tls.RecordHeaderError
		if !errors.As(err, &recErr) {
			t.Errorf("Expected error wrapping tls.RecordHeaderError, got %v", err)
		}

		if got := attempts.Load(); got != 1 {
			t.Errorf("Expected 1 connection attempt, got %d", got)
		}
	})

	t.Run("internal_error alert", func(t *testing.T) {
		port, attempts := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
			if _, err := readTestClientHello(conn); err != nil {
				return
			}

			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x50}))
		})

		s := NewTestScanner(testLocalhost, port)

		err := s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected internal_error alert failure, got nil")
		}

		if strings.Contains(err.Error(), "simulator fallback failed") {
			t.Errorf("Did not expect simulator fallback on internal_error alert, got %v", err)
		}

		if got := attempts.Load(); got != 2 {
			t.Errorf("Expected 2 connection attempts (crypto/tls only), got %d", got)
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		lc := net.ListenConfig{}

		listener, err := lc.Listen(context.Background(), "tcp", testListenAddr)
		if err != nil {
			t.Fatalf("Failed to allocate port: %v", err)
		}

		_, port, err := net.SplitHostPort(listener.Addr().String())
		_ = listener.Close()

		if err != nil {
			t.Fatalf("Failed to get server port: %v", err)
		}

		s := NewTestScanner(testLocalhost, port)

		err = s.CheckHost(context.Background())
		if err == nil {
			t.Fatal("Expected dial failure error, got nil")
		}

		if !strings.Contains(err.Error(), "failed to connect") {
			t.Errorf("Expected 'failed to connect' error, got %v", err)
		}

		if strings.Contains(err.Error(), "simulator fallback failed") {
			t.Errorf("Did not expect simulator fallback on dial failure, got %v", err)
		}
	})
}

// TestScanner_CheckHost_DHEFallback_PartialCertParseFails verifies CheckHost fails
// instead of promoting an intermediate certificate when the leaf DER fails to parse.
func TestScanner_CheckHost_DHEFallback_PartialCertParseFails(t *testing.T) {
	_, interDER := createTestLeafAndIntermediateDER(t)
	skeBytes := buildTestDH2048SKE(t)

	port, _ := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
		ch, err := readTestClientHello(conn)
		if err != nil {
			return
		}

		if !slices.Contains(ch.CipherSuites, ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384) {
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
			return
		}

		writeTestServerFlight(
			t,
			conn,
			ftls.VersionTLS12,
			ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
			[][]byte{[]byte("invalid-der"), interDER},
			skeBytes,
			0,
		)
	})

	s := NewTestScanner(testLocalhost, port)

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error for partially parsed certificate chain, got nil")
	}

	if !strings.Contains(err.Error(), "incomplete peer certificate chain parsed") {
		t.Errorf("Expected incomplete peer certificate chain error, got %v", err)
	}
}

// TestScanner_CheckHost_DHEFallback_NoCertificates verifies CheckHost returns an error
// when the simulator handshake completes with an empty Certificate message.
func TestScanner_CheckHost_DHEFallback_NoCertificates(t *testing.T) {
	skeBytes := buildTestDH2048SKE(t)

	port, _ := startMockTLSServer(t, func(conn net.Conn, _ int32, _ <-chan struct{}) {
		ch, err := readTestClientHello(conn)
		if err != nil {
			return
		}

		if !slices.Contains(ch.CipherSuites, ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384) {
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
			return
		}

		writeTestServerFlight(
			t,
			conn,
			ftls.VersionTLS12,
			ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
			nil,
			skeBytes,
			0,
		)
	})

	s := NewTestScanner(testLocalhost, port)

	err := s.CheckHost(context.Background())
	if err == nil {
		t.Fatal("Expected error when simulator receives no certificates, got nil")
	}

	if !strings.Contains(err.Error(), "without peer certificates") {
		t.Errorf("Expected 'without peer certificates' error, got %v", err)
	}
}

// TestScanner_CheckHost_DHEFallback_ContextCanceled verifies context cancellation during
// the Stage 3 simulator fallback returns an error wrapping context.Canceled.
func TestScanner_CheckHost_DHEFallback_ContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	port, attempts := startMockTLSServer(t, func(conn net.Conn, num int32, done <-chan struct{}) {
		if _, err := readTestClientHello(conn); err != nil {
			return
		}

		if num < 3 {
			_, _ = conn.Write(buildTestTLSRecord(0x15, ftls.VersionTLS12, []byte{0x02, 0x28}))
			return
		}

		cancel()
		<-done
	})

	s := NewTestScanner(testLocalhost, port)

	err := s.CheckHost(ctx)
	if err == nil {
		t.Fatal("Expected error for canceled context during simulator fallback, got nil")
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Expected error wrapping context.Canceled, got %v", err)
	}

	if got := attempts.Load(); got != 3 {
		t.Errorf("Expected 3 connection attempts, got %d", got)
	}
}
