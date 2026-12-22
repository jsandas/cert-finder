package scanner

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Additional certificate validation error constants.
const (
	ocspExpired        = "OCSP response has expired"
	crlExpired         = "CRL has expired"
	ocspStatusUnknown  = "Unknown"
	ocspStatusGood     = "Good"
	crlStatusGood      = "Good"
	maxBERDepth        = 64
	maxIssuerBodyBytes = 1 << 20
	maxOCSPBodyBytes   = 1 << 20
	maxCRLBodyBytes    = 64 << 20
)

var (
	lookupIPAddr              = net.DefaultResolver.LookupIPAddr
	oidPKCS7SignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	isDarwin                  = runtime.GOOS == "darwin"
	fallbackSystemRootsOnce   sync.Once
	cachedFallbackSystemRoots *x509.CertPool
	fallbackSystemRoots       = getFallbackSystemRoots
	systemRootPEMFiles        = []string{
		"/etc/ssl/cert.pem", // macOS system root bundle
	}
)

type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
}

// CertStatus represents the validity status of a certificate.
type CertStatus struct {
	IsValid      bool
	OCSPStatus   string
	CRLStatus    string
	LastChecked  time.Time
	Errors       []string
	OCSPResponse *ocsp.Response
	CRLData      *x509.RevocationList // List of revoked certificate serial numbers
}

// CheckOptions holds optional parameters for status checks.
// Timeout specifies the per-request timeout applied to each individual outbound
// HTTP attempt (including DNS resolution, round-trip, and body read).
// To bound the overall duration of CheckCertStatus, pass a context with a deadline.
// When RootCAs is nil, the host or OS system trust store is used if an issuer
// certificate must be resolved without a usable AIA CA Issuers URL.
// Intermediates should contain only intermediate or issuer certificates and exclude
// the target certificate itself so unanchored issuer lookup does not short-circuit
// to a self-chain.
type CheckOptions struct {
	IncludeStatusData bool
	HTTPClient        *http.Client
	Timeout           time.Duration
	RootCAs           *x509.CertPool
	Intermediates     *x509.CertPool
}

func withRequestTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}

	return ctx, func() {}
}

func readHTTPResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}

	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds maximum size of %d bytes", maxBytes)
	}

	return body, nil
}

func validateOutboundURL(ctx context.Context, urlStr string) (*url.URL, error) {
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %v", urlStr, err)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return nil, fmt.Errorf("invalid URL scheme %q", parsedURL.Scheme)
	}

	if parsedURL.User != nil {
		return nil, fmt.Errorf("URL user info is not allowed")
	}

	hostname := parsedURL.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("missing URL host")
	}

	ip, err := netip.ParseAddr(hostname)
	if err == nil {
		err = validateOutboundIP(ip.Unmap())
		if err != nil {
			return nil, err
		}

		return parsedURL, nil
	}

	err = validateResolvedHost(ctx, hostname)
	if err != nil {
		return nil, err
	}

	return parsedURL, nil
}

func validateResolvedHost(ctx context.Context, hostname string) error {
	resolvedIPs, err := lookupIPAddr(ctx, hostname)
	if err != nil {
		return fmt.Errorf("failed to resolve host %q: %v", hostname, err)
	}

	if len(resolvedIPs) == 0 {
		return fmt.Errorf("host %q did not resolve to any address", hostname)
	}

	return validateResolvedIPs(resolvedIPs)
}

func validateResolvedIPs(resolvedIPs []net.IPAddr) error {
	for _, resolvedIP := range resolvedIPs {
		ip, err := netip.ParseAddr(resolvedIP.IP.String())
		if err != nil {
			return fmt.Errorf("failed to parse resolved IP %q: %v", resolvedIP.IP, err)
		}

		err = validateOutboundIP(ip.Unmap())
		if err != nil {
			return err
		}
	}

	return nil
}

func validateOutboundIP(ip netip.Addr) error {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("refusing to connect to non-public address %q", ip)
	}

	return nil
}

func safeHTTPClient(client *http.Client) *http.Client {
	baseClient := client
	if baseClient == nil {
		baseClient = http.DefaultClient
	}

	safeClient := *baseClient
	baseRedirect := baseClient.CheckRedirect
	safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		_, err := validateOutboundURL(req.Context(), req.URL.String())
		if err != nil {
			return err
		}

		if baseRedirect != nil {
			return baseRedirect(req, via)
		}

		return nil
	}

	return &safeClient
}

// httpGet performs a GET request with URL validation using provided context and client.
func httpGet(ctx context.Context, client *http.Client, urlStr string) (*http.Response, error) {
	parsedURL, err := validateOutboundURL(ctx, urlStr)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	return safeHTTPClient(client).Do(req) // #nosec G704 URL is validated and restricted to public addresses above.
}

// httpPost performs a POST request with URL validation using provided context and client.
func httpPost(
	ctx context.Context,
	client *http.Client,
	urlStr string,
	contentType string,
	body io.Reader,
) (*http.Response, error) {
	parsedURL, err := validateOutboundURL(ctx, urlStr)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsedURL.String(), body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", contentType)

	return safeHTTPClient(client).Do(req) // #nosec G704 URL is validated and restricted to public addresses above.
}

// getIssuerCert retrieves the issuer certificate from the AIA extension.
// When a certificate has no CA issuer URLs (such as a self-signed root CA),
// it returns (nil, nil).
func getIssuerCert(ctx context.Context, client *http.Client, cert *x509.Certificate) (*x509.Certificate, error) {
	return getIssuerCertWithTimeout(ctx, client, cert, 0)
}

func getIssuerCertWithTimeout(
	ctx context.Context,
	client *http.Client,
	cert *x509.Certificate,
	timeout time.Duration,
) (*x509.Certificate, error) {
	if len(cert.IssuingCertificateURL) == 0 {
		return nil, nil
	}

	// Try each CA issuer URL.
	var lastErr error

	for _, issuerURL := range cert.IssuingCertificateURL {
		reqCtx, cancel := withRequestTimeout(ctx, timeout)
		body, err := fetchIssuerURL(reqCtx, client, issuerURL)

		cancel()

		if err != nil {
			lastErr = err
			continue
		}

		candidates, err := parseIssuerCerts(body)
		if err != nil {
			lastErr = err
			continue
		}

		issuer := findIssuerCert(cert, candidates)
		if issuer == nil {
			lastErr = fmt.Errorf("retrieved certificate is not the issuer")
			continue
		}

		return issuer, nil
	}

	return nil, lastErr
}

// fetchIssuerURL downloads the raw body of an AIA CA issuer URL.
func fetchIssuerURL(ctx context.Context, client *http.Client, issuerURL string) ([]byte, error) {
	resp, err := httpGet(ctx, client, issuerURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return readHTTPResponseBody(resp, maxIssuerBodyBytes)
}

// parseIssuerCerts parses issuer certificate candidates from DER, PEM, or PKCS#7 (.p7c) data.
func parseIssuerCerts(body []byte) ([]*x509.Certificate, error) {
	// Try parsing as DER first.
	issuer, derErr := x509.ParseCertificate(body)
	if derErr == nil {
		return []*x509.Certificate{issuer}, nil
	}

	// Try PEM format if DER fails.
	certs, pemErr := parsePEMIssuerCerts(body)
	if pemErr == nil && len(certs) > 0 {
		return certs, nil
	}

	// Try PKCS#7 (.p7c) SignedData envelope as a third fallback.
	certs, p7Err := parsePKCS7Certs(body)
	if p7Err == nil && len(certs) > 0 {
		return certs, nil
	}

	return nil, fmt.Errorf("failed to parse issuer certificate (DER: %v; PEM: %v; PKCS#7: %v)", derErr, pemErr, p7Err)
}

// parsePEMIssuerCerts parses CERTIFICATE and PKCS7 blocks from PEM data.
func parsePEMIssuerCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	rest := data

	for {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}

			certs = append(certs, cert)
		case "PKCS7":
			p7Certs, err := parsePKCS7Certs(block.Bytes)
			if err != nil {
				return nil, err
			}

			certs = append(certs, p7Certs...)
		}
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in PEM data")
	}

	return certs, nil
}

// findIssuerCert returns the first candidate matching cert's issuer identity.
// When AuthorityKeyId is present, it matches against SubjectKeyId; otherwise it
// falls back to signature verification or RawIssuer/RawSubject equality so empty
// key identifiers do not falsely match unrelated certificates.
func findIssuerCert(cert *x509.Certificate, candidates []*x509.Certificate) *x509.Certificate {
	if len(cert.AuthorityKeyId) > 0 {
		for _, candidate := range candidates {
			if bytes.Equal(cert.AuthorityKeyId, candidate.SubjectKeyId) {
				return candidate
			}
		}

		return nil
	}

	for _, candidate := range candidates {
		if isFallbackIssuerMatch(cert, candidate) {
			return candidate
		}
	}

	return nil
}

func isFallbackIssuerMatch(cert, candidate *x509.Certificate) bool {
	if len(cert.Raw) > 0 && cert.CheckSignatureFrom(candidate) == nil {
		return true
	}

	return len(cert.RawIssuer) > 0 && bytes.Equal(cert.RawIssuer, candidate.RawSubject)
}

// parsePKCS7Certs extracts X.509 certificates from a DER- or BER-encoded PKCS#7 SignedData envelope.
func parsePKCS7Certs(data []byte) ([]*x509.Certificate, error) {
	var contentInfo pkcs7ContentInfo

	err := unmarshalASN1WithBERFallback(data, &contentInfo)
	if err != nil {
		return nil, err
	}

	if !contentInfo.ContentType.Equal(oidPKCS7SignedData) {
		return nil, fmt.Errorf("unsupported PKCS#7 content type: %v", contentInfo.ContentType)
	}

	var signedData pkcs7SignedData

	err = unmarshalASN1WithBERFallback(contentInfo.Content.Bytes, &signedData)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS#7 SignedData: %v", err)
	}

	if len(signedData.Certificates.Bytes) == 0 {
		return nil, fmt.Errorf("PKCS#7 SignedData contains no certificates")
	}

	certs, err := x509.ParseCertificates(signedData.Certificates.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificates in PKCS#7 SignedData: %v", err)
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("PKCS#7 SignedData contains no certificates")
	}

	return certs, nil
}

// unmarshalASN1WithBERFallback unmarshals DER-encoded ASN.1 data, rejecting trailing bytes,
// and falls back to BER-to-DER conversion if standard ASN.1 decoding fails.
func unmarshalASN1WithBERFallback(data []byte, val any) error {
	rest, err := asn1.Unmarshal(data, val)
	if err == nil {
		if len(rest) != 0 {
			return fmt.Errorf("trailing bytes after ASN.1 element")
		}

		return nil
	}

	derData, berErr := berToDER(data)
	if berErr != nil {
		return fmt.Errorf("%v (BER fallback: %v)", err, berErr)
	}

	rest, err = asn1.Unmarshal(derData, val)
	if err != nil {
		return err
	}

	if len(rest) != 0 {
		return fmt.Errorf("trailing bytes after ASN.1 element")
	}

	return nil
}

// berToDER converts a BER-encoded ASN.1 element (including indefinite-length encodings) to DER.
func berToDER(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty BER data")
	}

	out, nextPos, err := readBERTLV(data, 0, 0)
	if err != nil {
		return nil, err
	}

	if nextPos != len(data) {
		return nil, fmt.Errorf("trailing bytes after BER element")
	}

	return out, nil
}

// readBERTLV reads a single BER tag-length-value element and returns its DER encoding.
func readBERTLV(data []byte, offset, depth int) ([]byte, int, error) {
	if depth > maxBERDepth {
		return nil, 0, fmt.Errorf("BER nesting depth exceeded")
	}

	tagBytes, isConstructed, pos, err := readBERTag(data, offset)
	if err != nil {
		return nil, 0, err
	}

	length, indefinite, pos, err := readBERLength(data, pos)
	if err != nil {
		return nil, 0, err
	}

	val, nextPos, err := readBERContent(data, pos, length, depth, isConstructed, indefinite)
	if err != nil {
		return nil, 0, err
	}

	derLen := encodeDERLength(len(val))
	out := make([]byte, 0, len(tagBytes)+len(derLen)+len(val))
	out = append(out, tagBytes...)
	out = append(out, derLen...)
	out = append(out, val...)

	return out, nextPos, nil
}

// readBERContent decodes either indefinite-length or definite-length BER content bytes.
func readBERContent(
	data []byte,
	pos, length, depth int,
	isConstructed, indefinite bool,
) ([]byte, int, error) {
	if indefinite {
		if !isConstructed {
			return nil, 0, fmt.Errorf("BER primitive element cannot have indefinite length")
		}

		return readBERChildren(data, pos, len(data), depth+1, true)
	}

	end := pos + length
	if isConstructed {
		return readBERChildren(data, pos, end, depth+1, false)
	}

	return data[pos:end], end, nil
}

// readBERTag reads a short- or multi-byte ASN.1 BER tag.
func readBERTag(data []byte, offset int) ([]byte, bool, int, error) {
	if offset >= len(data) {
		return nil, false, 0, fmt.Errorf("truncated BER tag")
	}

	first := data[offset]
	isConstructed := first&0x20 != 0
	pos := offset + 1

	if first&0x1f == 0x1f {
		for {
			if pos >= len(data) {
				return nil, false, 0, fmt.Errorf("truncated BER multi-byte tag")
			}

			b := data[pos]
			pos++

			if b&0x80 == 0 {
				break
			}
		}
	}

	return data[offset:pos], isConstructed, pos, nil
}

// readBERLength reads a short, long, or indefinite ASN.1 BER length.
func readBERLength(data []byte, offset int) (int, bool, int, error) {
	if offset >= len(data) {
		return 0, false, 0, fmt.Errorf("truncated BER length")
	}

	first := data[offset]
	pos := offset + 1

	if first == 0x80 {
		return 0, true, pos, nil
	}

	length := int(first)
	if first >= 0x80 {
		var err error

		length, pos, err = readBERLongLength(data, pos, int(first&0x7f))
		if err != nil {
			return 0, false, 0, err
		}
	}

	if length < 0 || length > len(data)-pos {
		return 0, false, 0, fmt.Errorf("BER length exceeds available data")
	}

	return length, false, pos, nil
}

// readBERLongLength reads a definite long-form ASN.1 BER length.
func readBERLongLength(data []byte, pos, numOctets int) (int, int, error) {
	if numOctets > 4 || numOctets > len(data)-pos {
		return 0, 0, fmt.Errorf("invalid BER length octet count: %d", numOctets)
	}

	length := 0
	for i := 0; i < numOctets; i++ {
		length = (length << 8) | int(data[pos+i])
	}

	return length, pos + numOctets, nil
}

// readBERChildren converts child elements of a constructed BER value into DER bytes.
func readBERChildren(data []byte, offset, end, depth int, indefinite bool) ([]byte, int, error) {
	var out []byte

	pos := offset

	for {
		if indefinite {
			if pos+1 >= len(data) {
				return nil, 0, fmt.Errorf("unterminated BER indefinite-length element")
			}

			if data[pos] == 0x00 && data[pos+1] == 0x00 {
				return out, pos + 2, nil
			}
		} else if pos >= end {
			break
		}

		child, nextPos, err := readBERTLV(data, pos, depth)
		if err != nil {
			return nil, 0, err
		}

		out = append(out, child...)
		pos = nextPos
	}

	if pos != end {
		return nil, 0, fmt.Errorf("BER child exceeds container length")
	}

	return out, pos, nil
}

// encodeDERLength encodes a non-negative length using minimal DER octets.
func encodeDERLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length & 0x7f)}
	}

	var buf [8]byte

	i := len(buf)
	for n := length; n > 0; n >>= 8 {
		i--
		buf[i] = byte(n & 0xff)
	}

	lenBytes := len(buf) - i
	out := make([]byte, 1+lenBytes)
	out[0] = 0x80 | byte(lenBytes)
	copy(out[1:], buf[i:])

	return out
}

func isSelfSigned(cert *x509.Certificate) bool {
	return len(cert.Raw) > 0 && len(cert.RawIssuer) > 0 &&
		bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignatureFrom(cert) == nil
}

func findIssuerFromTrustStore(cert *x509.Certificate, opts CheckOptions) *x509.Certificate {
	if cert == nil || len(cert.Raw) == 0 || isSelfSigned(cert) {
		return nil
	}

	issuer, verifyErr := verifyAndSelectIssuer(cert, opts.RootCAs, opts.Intermediates)
	if issuer != nil {
		return issuer
	}

	if opts.Intermediates != nil {
		issuer, _ = verifyAndSelectIssuer(cert, opts.Intermediates, nil)
		if issuer != nil {
			return issuer
		}
	}

	if shouldUseDarwinPEMFallback(opts.RootCAs, verifyErr) {
		roots := fallbackSystemRoots()
		if roots != nil {
			issuer, _ = verifyAndSelectIssuer(cert, roots, opts.Intermediates)
			return issuer
		}
	}

	return nil
}

func isMacOSPolicyRejection(err error) bool {
	if err == nil {
		return false
	}

	var unknownAuthErr x509.UnknownAuthorityError

	var invalidErr x509.CertificateInvalidError

	var hostnameErr x509.HostnameError

	if errors.As(err, &unknownAuthErr) || errors.As(err, &invalidErr) || errors.As(err, &hostnameErr) {
		return false
	}

	return strings.Contains(err.Error(), "not standards compliant")
}

func shouldUseDarwinPEMFallback(roots *x509.CertPool, verifyErr error) bool {
	if !isDarwin || !isMacOSPolicyRejection(verifyErr) {
		return false
	}

	if roots == nil {
		return true
	}

	sysPool, err := x509.SystemCertPool()
	if err != nil {
		return false
	}

	return roots.Equal(sysPool)
}

func verifyAndSelectIssuer(
	cert *x509.Certificate,
	roots, intermediates *x509.CertPool,
) (*x509.Certificate, error) {
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}

	return selectIssuerFromChains(cert, chains), nil
}

func getFallbackSystemRoots() *x509.CertPool {
	fallbackSystemRootsOnce.Do(func() {
		files := systemRootPEMFiles
		if envFile := os.Getenv("SSL_CERT_FILE"); envFile != "" {
			files = []string{envFile}
		}

		cachedFallbackSystemRoots = loadRootPEMPool(files)
	})

	return cachedFallbackSystemRoots
}

func loadRootPEMPool(files []string) *x509.CertPool {
	for _, path := range files {
		data, err := os.ReadFile(filepath.Clean(path)) // #nosec G703 Path is a hardcoded system bundle or SSL_CERT_FILE.
		if err != nil {
			continue
		}

		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(data) {
			return pool
		}
	}

	return nil
}

func selectIssuerFromChains(cert *x509.Certificate, chains [][]*x509.Certificate) *x509.Certificate {
	var candidates []*x509.Certificate

	for _, chain := range chains {
		if len(chain) >= 2 && !bytes.Equal(chain[1].Raw, cert.Raw) {
			candidates = append(candidates, chain[1])
		}
	}

	if len(candidates) == 0 {
		return nil
	}

	if issuer := findIssuerCert(cert, candidates); issuer != nil {
		return issuer
	}

	return candidates[0]
}

// CheckCertStatus checks Validity and both OCSP and CRL status of a certificate.
func CheckCertStatus(ctx context.Context, cert *x509.Certificate, opts CheckOptions) *CertStatus {
	status := &CertStatus{
		IsValid:     true,
		LastChecked: time.Now(),
	}

	// Check basic validity period
	now := time.Now()
	if now.Before(cert.NotBefore) {
		status.IsValid = false
		status.Errors = append(status.Errors, certNotYetValid)

		return status
	}

	if now.After(cert.NotAfter) {
		status.IsValid = false
		status.Errors = append(status.Errors, certExpired)

		return status
	}

	checkOCSPStatus(ctx, cert, status, opts)

	// Check CRL status independently of AIA issuer retrieval.
	err := checkCRL(ctx, cert, status, opts)
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("%s : %v", certUnreachableCRL, err))
	}

	return status
}

func checkOCSPStatus(ctx context.Context, cert *x509.Certificate, status *CertStatus, opts CheckOptions) {
	issuerCert, err := getIssuerCertWithTimeout(ctx, opts.HTTPClient, cert, opts.Timeout)
	if err != nil {
		if ctx.Err() == nil {
			issuerCert = findIssuerFromTrustStore(cert, opts)
		}

		if issuerCert == nil {
			status.IsValid = false
			status.Errors = append(status.Errors, fmt.Sprintf("%s: %v", certUnreachable, err))

			return
		}
	}

	if issuerCert == nil {
		if len(cert.OCSPServer) == 0 {
			status.OCSPStatus = certNoAIA
			return
		}

		issuerCert = findIssuerFromTrustStore(cert, opts)
		if issuerCert == nil {
			status.OCSPStatus = certNoIssuer
			return
		}
	}

	err = checkOCSP(ctx, cert, issuerCert, status, opts)
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("%s : %v", certUnreachableOCSP, err))
	}
}

// processOCSPResponse updates the certificate status based on the OCSP response.
func processOCSPResponse(response *ocsp.Response, status *CertStatus, includeStatusData bool) {
	if includeStatusData {
		status.OCSPResponse = response
	}

	switch response.Status {
	case ocsp.Good:
		status.OCSPStatus = ocspStatusGood
	case ocsp.Revoked:
		status.OCSPStatus = fmt.Sprintf("Revoked at %s", response.RevokedAt)
		status.IsValid = false
	case ocsp.Unknown:
		status.OCSPStatus = ocspStatusUnknown
	}
}

// fetchOCSPResponse attempts to get an OCSP response from a server.
func fetchOCSPResponse(
	ctx context.Context,
	server string,
	request []byte,
	issuerCert *x509.Certificate,
	client *http.Client,
) (*ocsp.Response, error) {
	resp, err := httpPost(ctx, client, server, "application/ocsp-request", bytes.NewReader(request))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := readHTTPResponseBody(resp, maxOCSPBodyBytes)
	if err != nil {
		return nil, err
	}

	ocspResponse, err := ocsp.ParseResponse(body, issuerCert)
	if err != nil {
		return nil, err
	}

	if time.Now().After(ocspResponse.NextUpdate) {
		return nil, fmt.Errorf("%s", ocspExpired)
	}

	return ocspResponse, nil
}

func checkOCSP(ctx context.Context, cert *x509.Certificate, issuerCert *x509.Certificate, status *CertStatus,
	opts CheckOptions) error {
	// Skip if no OCSP servers defined
	if len(cert.OCSPServer) == 0 {
		status.OCSPStatus = certValidNoOCSP
		return nil
	}

	// Create OCSP request
	ocspRequest, err := ocsp.CreateRequest(cert, issuerCert, nil)
	if err != nil {
		return fmt.Errorf("failed to create OCSP request: %v", err)
	}

	// Try each OCSP server.
	var lastErr error

	for _, server := range cert.OCSPServer {
		reqCtx, cancel := withRequestTimeout(ctx, opts.Timeout)
		response, err := fetchOCSPResponse(reqCtx, server, ocspRequest, issuerCert, opts.HTTPClient)

		cancel()

		if err != nil {
			lastErr = err
			continue
		}

		processOCSPResponse(response, status, opts.IncludeStatusData)

		return nil
	}

	return lastErr
}

// fetchCRL retrieves and parses a CRL from the given URL.
func fetchCRL(ctx context.Context, client *http.Client, crlDP string) (*x509.RevocationList, error) {
	resp, err := httpGet(ctx, client, crlDP)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := readHTTPResponseBody(resp, maxCRLBodyBytes)
	if err != nil {
		return nil, err
	}

	// Try to parse as DER first
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		// Try PEM format if DER fails
		block, _ := pem.Decode(body)
		if block != nil {
			crl, err = x509.ParseRevocationList(block.Bytes)
		}

		if err != nil {
			return nil, err
		}
	}

	return crl, nil
}

// updateCRLStatus updates the status struct with CRL information and checks for revocation.
func updateCRLStatus(cert *x509.Certificate, crl *x509.RevocationList, status *CertStatus,
	includeStatusData bool) bool {
	// Only store the CRL data if includeStatusData is true
	if includeStatusData {
		status.CRLData = crl
	}

	// Check if serial number is in the CRL
	for _, revokedCert := range crl.RevokedCertificateEntries {
		if cert.SerialNumber.Cmp(revokedCert.SerialNumber) == 0 {
			status.CRLStatus = fmt.Sprintf("Revoked at %s", revokedCert.RevocationTime)
			status.IsValid = false

			return true
		}
	}

	status.CRLStatus = crlStatusGood

	return false
}

func checkCRL(ctx context.Context, cert *x509.Certificate, status *CertStatus, opts CheckOptions) error {
	// Skip if no CRL endpoints defined
	if len(cert.CRLDistributionPoints) == 0 {
		status.CRLStatus = certNoCRL
		return nil
	}

	// Try each CRL distribution point
	var lastErr error

	for _, crlDP := range cert.CRLDistributionPoints {
		// Handle LDAP URLs
		if strings.HasPrefix(strings.ToLower(crlDP), "ldap:") {
			status.CRLStatus = certValidWithLDAP
			return nil
		}

		reqCtx, cancel := withRequestTimeout(ctx, opts.Timeout)
		crl, err := fetchCRL(reqCtx, opts.HTTPClient, crlDP)

		cancel()

		if err != nil {
			lastErr = err
			continue
		}

		// Check if the CRL is still valid
		if time.Now().After(crl.NextUpdate) {
			lastErr = fmt.Errorf("%s", crlExpired)
			continue
		}

		// Update status and check for revocation
		if updateCRLStatus(cert, crl, status, opts.IncludeStatusData) {
			return nil // Certificate was found in CRL
		}

		return nil // Certificate is good
	}

	return lastErr
}
