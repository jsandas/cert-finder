package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"
)

var classicalCurvePreferences = []tls.CurveID{
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

type Scanner struct {
	Path              string
	Host              string
	Port              string
	IncludeStatusData bool
	HTTPClient        *http.Client
	Timeout           time.Duration
	RootCAs           *x509.CertPool
	// CurvePreferences overrides the TLS key exchange curves used during CheckHost.
	// When nil or empty, CheckHost uses Go's default curves (including hybrid ML-KEM)
	// and falls back once to classical curves if the TLS handshake fails.
	CurvePreferences  []tls.CurveID
	Version           string
	Cipher            string
	Certificates      []CertificateInfo // All certificates found in file/folder
	EntityCertificate CertificateInfo   // Leaf certificate
	ChainCertificates []CertificateInfo // Intermediate certificates
	skipStartTLS      bool              // for testing purposes
}

type CertificateInfo struct {
	Certificate  *x509.Certificate
	Issuer       string
	Subject      string
	NotBefore    time.Time
	NotAfter     time.Time
	SerialNumber string
	Fingerprint  string
	Status       *CertStatus
}

func (ci *CertificateInfo) Process(
	ctx context.Context,
	includeStatusData bool,
	client *http.Client,
	timeout time.Duration,
) error {
	opts := CheckOptions{
		IncludeStatusData: includeStatusData,
		HTTPClient:        client,
		Timeout:           timeout,
	}

	return ci.processWithOptions(ctx, opts)
}

func (ci *CertificateInfo) processWithOptions(ctx context.Context, opts CheckOptions) error {
	ci.Issuer = ci.Certificate.Issuer.CommonName
	ci.Subject = ci.Certificate.Subject.CommonName
	ci.NotBefore = ci.Certificate.NotBefore
	ci.NotAfter = ci.Certificate.NotAfter
	ci.SerialNumber = getSerialString(ci.Certificate.SerialNumber)

	hash, err := certificateSha256(ci.Certificate)
	if err != nil {
		return fmt.Errorf("failed to compute fingerprint: %v", err)
	}

	ci.Fingerprint = hash
	ci.Status = CheckCertStatus(ctx, ci.Certificate, opts)

	return nil
}

func NewScanner(host, port string) *Scanner {
	s := &Scanner{
		Host:    host,
		Port:    port,
		Timeout: 10 * time.Second,
	}

	// Per-request timeouts are applied via CheckOptions.Timeout so updating s.Timeout takes effect.
	s.HTTPClient = &http.Client{}

	return s
}

// NewTestScanner creates a scanner that skips STARTTLS for testing.
func NewTestScanner(host, port string) *Scanner {
	s := &Scanner{
		Host:         host,
		Port:         port,
		skipStartTLS: true,
		Timeout:      10 * time.Second,
	}

	// Per-request timeouts are applied via CheckOptions.Timeout so updating s.Timeout takes effect.
	s.HTTPClient = &http.Client{}

	return s
}

// CheckHost scans a host for TLS certificate information.
func (s *Scanner) CheckHost(ctx context.Context) error {
	log.Printf("Starting scanner on port %s", s.Port)

	// Scope the connection timeout to dial, STARTTLS, and TLS handshake so downstream
	// certificate status checks are not starved by a shared deadline.
	handshakeTimeout := s.Timeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 30 * time.Second
	}

	state, err := s.fetchTLSStateWithFallback(ctx, handshakeTimeout)
	if err != nil {
		return err
	}

	if len(state.PeerCertificates) == 0 {
		return errors.New("TLS handshake succeeded without peer certificates")
	}

	s.Version = ftls.ProtocolToName[int(state.Version)]
	s.Cipher = ftls.CipherToName[state.CipherSuite]

	s.EntityCertificate = CertificateInfo{
		Certificate: state.PeerCertificates[0],
	}

	err = s.EntityCertificate.processWithOptions(ctx, CheckOptions{
		IncludeStatusData: s.IncludeStatusData,
		HTTPClient:        s.HTTPClient,
		Timeout:           s.Timeout,
		RootCAs:           s.RootCAs,
		Intermediates:     buildIntermediatePool(state.PeerCertificates, state.PeerCertificates[0]),
	})
	if err != nil {
		return fmt.Errorf("failed to process certificate: %w", err)
	}

	hash, err := certificateSha256(state.PeerCertificates[0])
	if err != nil {
		return fmt.Errorf("failed to compute fingerprint: %w", err)
	}

	s.EntityCertificate.Fingerprint = hash

	for _, cert := range state.PeerCertificates[1:] {
		chainCert := CertificateInfo{
			Certificate: cert,
		}

		err := chainCert.processWithOptions(ctx, CheckOptions{
			IncludeStatusData: s.IncludeStatusData,
			HTTPClient:        s.HTTPClient,
			Timeout:           s.Timeout,
			RootCAs:           s.RootCAs,
			Intermediates:     buildIntermediatePool(state.PeerCertificates, cert),
		})
		if err != nil {
			return fmt.Errorf("failed to process chain certificate: %w", err)
		}

		s.ChainCertificates = append(s.ChainCertificates, chainCert)
	}

	return nil
}

// CheckPath scans a folder for TLS certificate information.
func (s *Scanner) CheckPath(ctx context.Context) error {
	log.Printf("Starting scanner in path %s", s.Path)

	// Use caller-provided context

	// search for .pem, .crt, .cer files and parse certificates in a folder
	files, err := os.ReadDir(s.Path)
	if err != nil {
		return fmt.Errorf("failed to read folder: %v", err)
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}

		if strings.HasSuffix(file.Name(), ".pem") || strings.HasSuffix(file.Name(), ".crt") ||
			strings.HasSuffix(file.Name(), ".cer") || strings.HasSuffix(file.Name(), ".der") {
			filePath := fmt.Sprintf("%s/%s", s.Path, file.Name())

			certs, err := parseFile(filePath)
			if err != nil {
				log.Printf("Failed to read file %s: %v", filePath, err)
				continue
			}

			s.processCertFile(ctx, filePath, certs)
		}
	}

	return nil
}

// fetchTLSStateWithFallback runs a TLS handshake with s.CurvePreferences and,
// when appropriate, retries once on a fresh connection using classical curves.
func (s *Scanner) fetchTLSStateWithFallback(
	ctx context.Context,
	timeout time.Duration,
) (tls.ConnectionState, error) {
	state, handshakeErr, err := s.fetchTLSState(ctx, timeout, s.CurvePreferences)
	if err == nil {
		return state, nil
	}

	if !handshakeErr || len(s.CurvePreferences) > 0 || ctx.Err() != nil {
		return tls.ConnectionState{}, err
	}

	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return tls.ConnectionState{}, err
	}

	state, _, err = s.fetchTLSState(ctx, timeout, classicalCurvePreferences)
	if err != nil {
		return tls.ConnectionState{}, err
	}

	return state, nil
}

// fetchTLSState dials the target host, optionally performs STARTTLS, runs a TLS
// handshake using curvePrefs, and closes the connection before returning.
// The boolean return value reports whether the error occurred during the TLS handshake.
func (s *Scanner) fetchTLSState(
	ctx context.Context,
	timeout time.Duration,
	curvePrefs []tls.CurveID,
) (tls.ConnectionState, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{}

	conn, err := dialer.DialContext(attemptCtx, "tcp", net.JoinHostPort(s.Host, s.Port))
	if err != nil {
		return tls.ConnectionState{}, false, fmt.Errorf("failed to connect: %w", err)
	}
	defer conn.Close()

	if !s.skipStartTLS {
		err = starttls.StartTLS(attemptCtx, conn, s.Port)
		if err != nil {
			return tls.ConnectionState{}, false, fmt.Errorf("STARTTLS failed: %w", err)
		}
	}

	tlsConfig := &tls.Config{
		ServerName:         s.Host,
		InsecureSkipVerify: true, // #nosec G402 We are only interested in fetching certificates
		NextProtos:         []string{"http/1.1", "h2"},
		CipherSuites:       ftls.DefaultCipherSuites, // use all cipher suites supported by Go
		CurvePreferences:   curvePrefs,
	}

	tlsConn := tls.Client(conn, tlsConfig)

	err = tlsConn.HandshakeContext(attemptCtx)
	if err != nil {
		return tls.ConnectionState{}, true, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	return tlsConn.ConnectionState(), false, nil
}

// processCertFile processes parsed certificates from a single file and appends
// them to the scanner's certificate list. Extracted to reduce complexity of
// CheckPath and make per-file error handling clearer.
func (s *Scanner) processCertFile(ctx context.Context, filePath string, certs []*x509.Certificate) {
	for _, cert := range certs {
		certInfo := CertificateInfo{
			Certificate: cert,
		}

		err := certInfo.processWithOptions(ctx, CheckOptions{
			IncludeStatusData: s.IncludeStatusData,
			HTTPClient:        s.HTTPClient,
			Timeout:           s.Timeout,
			RootCAs:           s.RootCAs,
			Intermediates:     buildIntermediatePool(certs, cert),
		})
		if err != nil {
			log.Printf("Failed to process certificate in file %s: %v", filePath, err)
			continue
		}

		s.Certificates = append(s.Certificates, certInfo)
	}

	log.Printf("Parsed certificates from file %s", filePath)
}

func isSameCert(a, b *x509.Certificate) bool {
	if a == b {
		return true
	}

	return a != nil && b != nil && len(a.Raw) > 0 && bytes.Equal(a.Raw, b.Raw)
}

func buildIntermediatePool(certs []*x509.Certificate, exclude *x509.Certificate) *x509.CertPool {
	if len(certs) <= 1 {
		return nil
	}

	pool := x509.NewCertPool()
	added := false

	for _, cert := range certs {
		if cert == nil || isSameCert(cert, exclude) {
			continue
		}

		pool.AddCert(cert)

		added = true
	}

	if !added {
		return nil
	}

	return pool
}

func certificateSha256(cert *x509.Certificate) (string, error) {
	h := sha256.New()

	_, err := h.Write(cert.Raw)
	if err != nil {
		return "", fmt.Errorf("failed to compute fingerprint: %v", err)
	}

	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func getSerialString(s *big.Int) string {
	serial := strings.ToUpper(s.Text(16))
	if len(serial) == 31 || len(serial) == 1 {
		serial = "0" + serial
	}

	return serial
}
