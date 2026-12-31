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
	"github.com/jsandas/tls-simulator/simulator"
)

var (
	classicalCurvePreferences = []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
	simulatorFallbackVersions = []uint16{
		ftls.VersionTLS12,
		ftls.VersionTLS11,
		ftls.VersionTLS10,
	}
)

type tlsHandshakeResult struct {
	version          int
	cipherSuite      uint16
	peerCertificates []*x509.Certificate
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
// Each handshake stage (primary crypto/tls, classical-curve fallback when
// CurvePreferences is unset, and tls-simulator fallback on negotiation failure)
// receives its own Timeout budget, so worst-case handshake duration can be up
// to 3x Timeout (2x when CurvePreferences is set); pass a context with a
// deadline to cap total scan duration.
func (s *Scanner) CheckHost(ctx context.Context) error {
	log.Printf("Starting scanner on port %s", s.Port)

	// Scope the connection timeout to dial, STARTTLS, and TLS handshake so downstream
	// certificate status checks are not starved by a shared deadline.
	handshakeTimeout := s.Timeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 30 * time.Second
	}

	result, err := s.fetchTLSStateWithFallback(ctx, handshakeTimeout)
	if err != nil {
		return err
	}

	if len(result.peerCertificates) == 0 {
		return errors.New("TLS handshake succeeded without peer certificates")
	}

	s.Version = ftls.ProtocolToName[result.version]
	s.Cipher = ftls.CipherToName[result.cipherSuite]

	s.EntityCertificate = CertificateInfo{
		Certificate: result.peerCertificates[0],
	}

	err = s.EntityCertificate.processWithOptions(ctx, CheckOptions{
		IncludeStatusData: s.IncludeStatusData,
		HTTPClient:        s.HTTPClient,
		Timeout:           s.Timeout,
		RootCAs:           s.RootCAs,
		Intermediates:     buildIntermediatePool(result.peerCertificates, result.peerCertificates[0]),
	})
	if err != nil {
		return fmt.Errorf("failed to process certificate: %w", err)
	}

	hash, err := certificateSha256(result.peerCertificates[0])
	if err != nil {
		return fmt.Errorf("failed to compute fingerprint: %w", err)
	}

	s.EntityCertificate.Fingerprint = hash

	for _, cert := range result.peerCertificates[1:] {
		chainCert := CertificateInfo{
			Certificate: cert,
		}

		err := chainCert.processWithOptions(ctx, CheckOptions{
			IncludeStatusData: s.IncludeStatusData,
			HTTPClient:        s.HTTPClient,
			Timeout:           s.Timeout,
			RootCAs:           s.RootCAs,
			Intermediates:     buildIntermediatePool(result.peerCertificates, cert),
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

// fetchTLSStateWithFallback runs a TLS handshake with s.CurvePreferences,
// retries once with classical curves when appropriate, and finally falls back
// to tls-simulator when negotiation fails for ciphers or versions unsupported
// by Go's crypto/tls.
//
// Each stage (crypto/tls primary, crypto/tls classical fallback, and the
// tls-simulator stage) receives its own timeout budget so earlier stages do not
// consume the budget of later stages (worst case 3x timeout, or 2x when
// CurvePreferences is explicitly set). All simulator protocol version
// step-downs share a single timeout budget.
func (s *Scanner) fetchTLSStateWithFallback(
	ctx context.Context,
	timeout time.Duration,
) (tlsHandshakeResult, error) {
	result, handshakeErr, lastErr := s.fetchTLSState(ctx, timeout, s.CurvePreferences)
	if lastErr == nil {
		return result, nil
	}

	var recErr tls.RecordHeaderError
	if !handshakeErr || ctx.Err() != nil || errors.As(lastErr, &recErr) {
		return tlsHandshakeResult{}, lastErr
	}

	if len(s.CurvePreferences) == 0 {
		result, handshakeErr, lastErr = s.fetchTLSState(ctx, timeout, classicalCurvePreferences)
		if lastErr == nil {
			return result, nil
		}

		if !handshakeErr || ctx.Err() != nil || errors.As(lastErr, &recErr) {
			return tlsHandshakeResult{}, lastErr
		}
	}

	if !shouldFallbackToSimulator(lastErr) {
		return tlsHandshakeResult{}, lastErr
	}

	simResult, simErr := s.fetchTLSStateWithSimulator(ctx, timeout)
	if simErr == nil {
		return simResult, nil
	}

	if ctx.Err() != nil {
		return tlsHandshakeResult{}, simErr
	}

	return tlsHandshakeResult{}, fmt.Errorf("%w (simulator fallback failed: %w)", lastErr, simErr)
}

// shouldFallbackToSimulator reports whether a crypto/tls handshake error indicates
// a cipher or protocol version negotiation failure that tls-simulator may handle.
//
// String matching is required because on TCP connections Go's crypto/tls wraps
// remote TLS alerts in *net.OpError{Op: "remote error", Err: alert(code)} where
// alert is unexported; the exported tls.AlertError type is only used for QUIC.
func shouldFallbackToSimulator(err error) bool {
	if err == nil {
		return false
	}

	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return false
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil {
		alertMsg := opErr.Err.Error()

		return strings.Contains(alertMsg, "handshake failure") ||
			strings.Contains(alertMsg, "protocol version") ||
			strings.Contains(alertMsg, "insufficient security")
	}

	msg := err.Error()

	return strings.Contains(msg, "tls: server selected unsupported protocol version") ||
		strings.Contains(msg, "tls: server chose an unconfigured cipher suite")
}

// dialAndStartTLS opens a TCP connection to the target host and optionally
// performs STARTTLS negotiation.
func (s *Scanner) dialAndStartTLS(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, s.Port))
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	if !s.skipStartTLS {
		err = starttls.StartTLS(ctx, conn, s.Port)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("STARTTLS failed: %w", err)
		}
	}

	return conn, nil
}

// fetchTLSState dials the target host, optionally performs STARTTLS, runs a TLS
// handshake using curvePrefs, and closes the connection before returning.
// The boolean return value reports whether the error occurred during the TLS handshake.
func (s *Scanner) fetchTLSState(
	ctx context.Context,
	timeout time.Duration,
	curvePrefs []tls.CurveID,
) (tlsHandshakeResult, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := s.dialAndStartTLS(attemptCtx)
	if err != nil {
		return tlsHandshakeResult{}, false, err
	}
	defer func() { _ = conn.Close() }()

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
		return tlsHandshakeResult{}, true, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer func() { _ = tlsConn.Close() }()

	state := tlsConn.ConnectionState()

	return tlsHandshakeResult{
		version:          int(state.Version),
		cipherSuite:      state.CipherSuite,
		peerCertificates: state.PeerCertificates,
	}, false, nil
}

// fetchTLSStateWithSimulator probes the host using tls-simulator's DHE-capable
// cipher list, stepping down legacy protocol versions on protocol_version alerts
// within a single shared timeout budget.
func (s *Scanner) fetchTLSStateWithSimulator(
	ctx context.Context,
	timeout time.Duration,
) (tlsHandshakeResult, error) {
	simCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error

	for _, version := range simulatorFallbackVersions {
		result, err := s.fetchTLSStateWithSimulatorVersion(simCtx, version)
		if err == nil {
			return result, nil
		}

		lastErr = err

		if simCtx.Err() != nil || !strings.Contains(err.Error(), "TLS alert: protocol_version") {
			return tlsHandshakeResult{}, err
		}
	}

	return tlsHandshakeResult{}, lastErr
}

func (s *Scanner) fetchTLSStateWithSimulatorVersion(
	ctx context.Context,
	protocolVersion uint16,
) (tlsHandshakeResult, error) {
	conn, err := s.dialAndStartTLS(ctx)
	if err != nil {
		return tlsHandshakeResult{}, err
	}
	defer func() { _ = conn.Close() }()

	serverName := s.Host
	if net.ParseIP(serverName) != nil {
		serverName = ""
	}

	res, err := simulator.PerformTLSHandshakeOnConn(ctx, conn, simulator.HandshakeOptions{
		ProtocolVersion: protocolVersion,
		CipherSuites:    ftls.DefaultCipherSuitesForSimulator,
		ServerName:      serverName,
	})
	if err != nil {
		return tlsHandshakeResult{}, err
	}

	if len(res.RawCertificates) > 0 && len(res.Certificates) != len(res.RawCertificates) {
		if res.Error != nil {
			return tlsHandshakeResult{}, fmt.Errorf("incomplete peer certificate chain parsed: %w", res.Error)
		}

		return tlsHandshakeResult{}, errors.New("incomplete peer certificate chain parsed")
	}

	if len(res.Certificates) == 0 {
		if res.Error != nil {
			return tlsHandshakeResult{}, fmt.Errorf("TLS handshake succeeded without peer certificates: %w", res.Error)
		}

		return tlsHandshakeResult{}, errors.New("TLS handshake succeeded without peer certificates")
	}

	return tlsHandshakeResult{
		version:          res.Protocol,
		cipherSuite:      res.Cipher,
		peerCertificates: res.Certificates,
	}, nil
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
