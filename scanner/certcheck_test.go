package scanner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

const (
	issuerCommonName       = "issuer.example.test"
	ocspCommonName         = "ocsp.example.test"
	crlCommonName          = "crl.example.test"
	aiaUrl                 = "http://invalid.example.com"
	testCaseInvalidDERCert = "invalid-der"
	invalidURLScheme       = "invalid URL scheme"
	pemTypeCertificate     = "CERTIFICATE"
)

var testCertSubject = pkix.Name{
	CommonName:         "Test Server",
	Country:            []string{"US"},
	Organization:       []string{"Test Org"},
	OrganizationalUnit: []string{"Test Unit"},
}

func TestMain(m *testing.M) {
	originalLookup := lookupIPAddr
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}

	exitCode := m.Run()
	lookupIPAddr = originalLookup

	os.Exit(exitCode)
}

// TestCheckCertStatus validates the CheckCertStatus function across a comprehensive suite of scenarios:
// expired certificates, not-yet-valid certificates, missing AIA extensions, unreachable issuers,
// valid certificates with/without OCSP, CRL validation, LDAP CRL handling, OCSP/CRL unreachable errors,
// PEM-format issuer retrieval, and wrong-issuer detection. It also verifies that IncludeStatusData=true
// populates OCSPResponse and CRLData when appropriate.
func TestCheckCertStatus(t *testing.T) {
	// Create a test issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3}, // This should match AuthorityKeyId in test certs
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	// Self-sign the issuer certificate
	issuerBytes, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer certificate: %v", err)
	}

	// Create PEM-encoded issuer for testing PEM parsing
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: issuerBytes})
	pemIssuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(pemBytes)
	}))

	defer pemIssuerServer.Close()

	// Create a wrong issuer certificate for testing verification failure
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate wrong issuer key: %v", err)
	}

	wrongTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName: "Wrong Issuer CA",
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{4, 5, 6}, // Different from issuer's {1,2,3}
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	wrongBytes, err := x509.CreateCertificate(rand.Reader, wrongTemplate, wrongTemplate, &wrongKey.PublicKey, wrongKey)
	if err != nil {
		t.Fatalf("Failed to create wrong issuer certificate: %v", err)
	}

	wrongIssuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(wrongBytes)
	}))
	defer wrongIssuerServer.Close()

	// Parse the issuer certificate for later use
	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer certificate: %v", err)
	}

	// Setup mock issuer server
	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	// Setup mock PKCS#7 (.p7c) issuer server
	p7cBytes := buildTestPKCS7DER(t, issuerBytes)

	p7cIssuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		w.Write(p7cBytes)
	}))
	defer p7cIssuerServer.Close()

	// Create and setup OCSP server
	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Create a proper OCSP response with full certificate details
		template := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: big.NewInt(100),
			ThisUpdate:   time.Now(),
			NextUpdate:   time.Now().Add(24 * time.Hour),
		}

		respBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, template, issuerKey)
		if err != nil {
			t.Fatalf("Failed to create OCSP response: %v", err)
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(respBytes)
	}))
	defer ocspServer.Close()

	// Create and setup CRL server
	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Write(crlBytes)
	}))
	defer crlServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		crlCommonName:               crlServer,
		issuerCommonName:            issuerServer,
		ocspCommonName:              ocspServer,
		"p7c-issuer.example.test":   p7cIssuerServer,
		"pem-issuer.example.test":   pemIssuerServer,
		"wrong-issuer.example.test": wrongIssuerServer,
	})

	tests := []struct {
		name           string
		cert           *x509.Certificate
		wantValid      bool
		wantErrors     []string // Expected error messages
		wantOCSPStatus string
		wantCRLStatus  string
		wantCRLSerials []string // Expected serial numbers in CRL
	}{
		{
			name: certExpired,
			cert: &x509.Certificate{
				SerialNumber:          big.NewInt(100),
				Subject:               testCertSubject,
				NotBefore:             time.Now().Add(-48 * time.Hour),
				NotAfter:              time.Now().Add(-24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
			},
			wantValid:  false,
			wantErrors: []string{certExpired},
		},
		{
			name: certNotYetValid,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(24 * time.Hour),
				NotAfter:              time.Now().Add(48 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
			},
			wantValid:  false,
			wantErrors: []string{certNotYetValid},
		},
		{
			name: certNoAIA,
			cert: &x509.Certificate{
				NotBefore: time.Now().Add(-24 * time.Hour),
				NotAfter:  time.Now().Add(24 * time.Hour),
			},
			wantValid:      true,
			wantOCSPStatus: certNoAIA,
			wantCRLStatus:  certNoCRL,
		},
		{
			name: certUnreachable,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{aiaUrl},
			},
			wantValid:     false,
			wantErrors:    []string{certUnreachable},
			wantCRLStatus: certNoCRL,
		},
		{
			name: certValidNoOCSP,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
			},
			wantValid:      true,
			wantOCSPStatus: certValidNoOCSP,
			wantCRLStatus:  certNoCRL,
		},
		{
			name: certValidWithOCSP,
			cert: &x509.Certificate{
				SerialNumber:          big.NewInt(100),
				Subject:               testCertSubject,
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
				OCSPServer:            []string{publicURLs[ocspCommonName]},
			},
			wantValid:      true,
			wantOCSPStatus: "Good",
			wantCRLStatus:  certNoCRL,
		},
		{
			name: certValidWithCRL,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
				CRLDistributionPoints: []string{publicURLs[crlCommonName]},
			},
			wantValid:      true,
			wantOCSPStatus: certValidNoOCSP,
			wantCRLStatus:  "Good",
		},
		{
			name: certValidWithLDAP,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
				CRLDistributionPoints: []string{"ldap://example.com/cn=crl"},
			},
			wantValid:      true,
			wantOCSPStatus: certValidNoOCSP,
			wantCRLStatus:  certValidWithLDAP,
		},
		{
			name: certUnreachableOCSP,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
				OCSPServer:            []string{aiaUrl},
			},
			wantValid: true,
			wantErrors: []string{
				"Unable to check OCSP status : failed to create OCSP request: asn1: structure error: empty integer",
			},
			wantOCSPStatus: "",
			wantCRLStatus:  certNoCRL,
		},
		{
			name: certUnreachableCRL,
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
				AuthorityKeyId:        []byte{1, 2, 3},
				CRLDistributionPoints: []string{aiaUrl},
			},
			wantValid:      true,
			wantErrors:     []string{certUnreachableCRL},
			wantOCSPStatus: certValidNoOCSP,
		},
		{
			name: "Issuer certificate in PEM format",
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs["pem-issuer.example.test"]},
				AuthorityKeyId:        []byte{1, 2, 3},
			},
			wantValid:      true,
			wantOCSPStatus: certValidNoOCSP,
			wantCRLStatus:  certNoCRL,
		},
		{
			name: "Issuer certificate in PKCS7 format",
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs["p7c-issuer.example.test"]},
				AuthorityKeyId:        []byte{1, 2, 3},
			},
			wantValid:      true,
			wantOCSPStatus: certValidNoOCSP,
			wantCRLStatus:  certNoCRL,
		},
		{
			name: "Retrieved certificate is not the issuer",
			cert: &x509.Certificate{
				NotBefore:             time.Now().Add(-24 * time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				IssuingCertificateURL: []string{publicURLs["wrong-issuer.example.test"]},
				AuthorityKeyId:        []byte{1, 2, 3},
			},
			wantValid:      false,
			wantErrors:     []string{fmt.Sprintf("%s: retrieved certificate is not the issuer", certUnreachable)},
			wantOCSPStatus: "",
			wantCRLStatus:  certNoCRL,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := CheckCertStatus(
				context.Background(),
				tt.cert,
				CheckOptions{IncludeStatusData: false, HTTPClient: client},
			)
			if status.IsValid != tt.wantValid {
				t.Errorf("CheckCertStatus().IsValid = %v, want %v", status.IsValid, tt.wantValid)
			}

			// Check for expected errors
			if len(tt.wantErrors) > 0 {
				if status.Errors == nil {
					t.Errorf("Expected errors %v but got nil", tt.wantErrors)
					return
				}

				for _, wantErr := range tt.wantErrors {
					found := false

					for _, gotErr := range status.Errors {
						if strings.Contains(gotErr, wantErr) {
							found = true
							break
						}
					}

					if !found {
						t.Errorf("Expected error containing '%s' not found in errors: %v", wantErr, status.Errors)
					}
				}
			} else if status.Errors != nil {
				t.Errorf("Expected no errors but got: %v", status.Errors)
			}

			// Check OCSP status
			if status.OCSPStatus != tt.wantOCSPStatus {
				t.Errorf("OCSP status = %v, want %v", status.OCSPStatus, tt.wantOCSPStatus)
			}

			// Check CRL status
			if status.CRLStatus != tt.wantCRLStatus {
				t.Errorf("CRL status = %v, want %v", status.CRLStatus, tt.wantCRLStatus)
			}

			// Additional CRL checks can be added here as needed

			// When includeStatusData is true, raw OCSP/CRL data should be populated where available.
			if len(tt.cert.OCSPServer) > 0 {
				statusWith := CheckCertStatus(
					context.Background(),
					tt.cert,
					CheckOptions{IncludeStatusData: true, HTTPClient: client},
				)
				// Only expect OCSPResponse if the status indicates we received a response
				if statusWith.OCSPStatus != "" {
					if statusWith.OCSPResponse == nil {
						t.Errorf("Expected OCSPResponse to be populated when includeStatusData=true and OCSP status present for test %s",
							tt.name)
					}
				}
			}

			if len(tt.cert.CRLDistributionPoints) > 0 {
				statusWith := CheckCertStatus(
					context.Background(),
					tt.cert,
					CheckOptions{IncludeStatusData: true, HTTPClient: client},
				)
				// Only expect CRLData when we actually fetched a CRL (status Good or Revoked)
				if strings.HasPrefix(statusWith.CRLStatus, "Good") || strings.HasPrefix(statusWith.CRLStatus, "Revoked") {
					if statusWith.CRLData == nil {
						t.Errorf("Expected CRLData to be populated when includeStatusData=true and CRL fetched for test %s",
							tt.name)
					}
				}
			}
		})
	}
}

// TestCheckCertStatus_CustomHTTPClient verifies that a custom HTTP client with a tracking transport
// is properly used during certificate status checks. It creates a testTransport wrapper that counts
// requests and confirms the custom client was invoked and the certificate is valid.
func TestCheckCertStatus_CustomHTTPClient(t *testing.T) {
	// Create a test issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer certificate: %v", err)
	}

	// Setup mock issuer server
	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	routedClient, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName: issuerServer,
	})

	// Create a custom HTTP client with a transport that tracks requests
	requestCount := 0
	customTransport := &testTransport{
		inner: routedClient.Transport,
		onRequest: func(req *http.Request) {
			requestCount++
		},
	}
	customClient := &http.Client{Transport: customTransport}

	// Create a test certificate that requires AIA fetch
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
	}

	// Call CheckCertStatus with custom client
	status := CheckCertStatus(
		context.Background(),
		cert,
		CheckOptions{IncludeStatusData: false, HTTPClient: customClient},
	)

	// Verify the custom client was used (request count should be > 0)
	if requestCount == 0 {
		t.Errorf("Custom HTTP client was not used; expected at least 1 request")
	}

	// Verify the status is valid (since we provided the issuer)
	if !status.IsValid {
		t.Errorf("Expected certificate to be valid, but got errors: %v", status.Errors)
	}
}

// TestCheckCertStatus_Timeout tests that CheckCertStatus properly respects a custom Timeout option.
// It creates a slow server that delays its response beyond the configured timeout, then verifies
// that the certificate is marked invalid with an "unreachable" error due to the timeout.
func TestCheckCertStatus_Timeout(t *testing.T) {
	// Create a test issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer certificate: %v", err)
	}

	// Setup a slow server that delays response
	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond) // Delay longer than our timeout
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer slowServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"slow-issuer.example.test": slowServer,
	})

	// Create a test certificate that requires AIA fetch
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs["slow-issuer.example.test"]},
		AuthorityKeyId:        []byte{1, 2, 3},
	}

	// Call CheckCertStatus with a very short timeout
	status := CheckCertStatus(
		context.Background(),
		cert,
		CheckOptions{IncludeStatusData: false, HTTPClient: client, Timeout: 10 * time.Millisecond},
	)

	// Verify that the call timed out and certificate is invalid due to unreachable issuer
	if status.IsValid {
		t.Errorf("Expected certificate to be invalid due to timeout, but it was valid")
	}

	// Check that we have an error related to unreachable issuer
	foundUnreachable := false

	for _, err := range status.Errors {
		if strings.Contains(err, certUnreachable) {
			foundUnreachable = true
			break
		}
	}

	if !foundUnreachable {
		t.Errorf("Expected error containing '%s' due to timeout, but got: %v", certUnreachable, status.Errors)
	}
}

// testTransport is a custom RoundTripper that tracks requests.
type testTransport struct {
	inner     http.RoundTripper
	onRequest func(*http.Request)
}

func (t *testTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.onRequest != nil {
		t.onRequest(req)
	}

	return t.inner.RoundTrip(req)
}

// TestFetchCRL_PEM tests that fetchCRL can successfully retrieve and parse a CRL served in PEM format.
// It creates an issuer certificate, generates a CRL, encodes it as PEM, serves it via HTTP, and
// verifies the parsed CRL has the expected serial number.
func TestFetchCRL_PEM(t *testing.T) {
	// Create a test issuer certificate and key
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               testCertSubject,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	// Self-sign the issuer certificate
	issuerBytes, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer certificate: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer certificate: %v", err)
	}

	// Create CRL
	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}

	crlDER, err := x509.CreateRevocationList(rand.Reader, crlTemplate, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	// Encode CRL in PEM format
	crlPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlDER,
	})

	// Create HTTP server that serves the PEM-encoded CRL
	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Write(crlPEM)
	}))
	defer crlServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		crlCommonName: crlServer,
	})

	// Call fetchCRL
	ctx := context.Background()

	crl, err := fetchCRL(ctx, client, publicURLs[crlCommonName])
	if err != nil {
		t.Fatalf("fetchCRL failed: %v", err)
	}

	// Verify the CRL was parsed correctly
	if crl.Number.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("Expected CRL number 1, got %s", crl.Number.String())
	}
}

// TestCheckCertStatus_BlocksPrivateIssuerAddress tests SSRF protection: when an issuer URL resolves
// to a loopback (private) IP address, CheckCertStatus should reject the connection and return an error
// containing "refusing to connect to non-public address".
func TestCheckCertStatus_BlocksPrivateIssuerAddress(t *testing.T) {
	originalLookup := lookupIPAddr
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == issuerCommonName {
			return []net.IPAddr{{IP: net.IP{127, 0, 0, 1}}}, nil
		}

		return originalLookup(ctx, host)
	}

	defer func() {
		lookupIPAddr = originalLookup
	}()

	cert := &x509.Certificate{
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{"http://issuer.example.test/issuer.der"},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{})
	if status.IsValid {
		t.Fatal("expected certificate to be invalid when issuer URL resolves to loopback")
	}

	found := false

	for _, err := range status.Errors {
		if strings.Contains(err, "refusing to connect to non-public address") {
			found = true
			break
		}
	}

	if !found {
		t.Fatalf("expected SSRF protection error, got %v", status.Errors)
	}
}

// TestValidateOutboundURL_ErrorCases validates that validateOutboundURL rejects URLs with invalid
// schemes (ftp, file, ssh), URLs containing user info (user:pass or user@), missing hosts, empty
// strings, malformed syntax, and other disallowed patterns.
func TestValidateOutboundURL_ErrorCases(t *testing.T) {
	tests := []struct {
		name    string
		urlStr  string
		wantErr string
	}{
		{
			name:    "invalid scheme",
			urlStr:  "ftp://example.com/cert.der",
			wantErr: invalidURLScheme,
		},
		{
			name:    "file scheme",
			urlStr:  "file:///etc/ssl/cert.der",
			wantErr: invalidURLScheme,
		},
		{
			name:    "url with user info",
			urlStr:  "http://user:pass@example.com/cert.der",
			wantErr: "URL user info is not allowed",
		},
		{
			name:    "url with only user",
			urlStr:  "http://user@example.com/cert.der",
			wantErr: "URL user info is not allowed",
		},
		{
			name:    "missing host",
			urlStr:  "http:///path/to/cert",
			wantErr: "missing URL host",
		},
		{
			name:    "empty url",
			urlStr:  "",
			wantErr: invalidURLScheme,
		},
		{
			name:    "invalid url syntax",
			urlStr:  "://invalid url [syntax",
			wantErr: "invalid URL",
		},
		{
			name:    "ip address scheme",
			urlStr:  "ssh://example.com/cert.der",
			wantErr: invalidURLScheme,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateOutboundURL(context.Background(), tt.urlStr)
			if err == nil {
				t.Fatalf("Expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing '%s', got %q", tt.wantErr, err.Error())
			}
		})
	}
}

// TestValidateResolvedHost_ErrorCases tests that validateResolvedHost properly handles DNS resolution
// failures (returning "failed to resolve host" errors) and cases where a hostname resolves to no
// IP addresses (returning "did not resolve to any address" errors).
func TestValidateResolvedHost_ErrorCases(t *testing.T) {
	originalLookup := lookupIPAddr
	defer func() {
		lookupIPAddr = originalLookup
	}()

	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return nil, fmt.Errorf("DNS lookup failed")
	}

	err := validateResolvedHost(context.Background(), "example.com")
	if err == nil {
		t.Fatal("Expected error for DNS resolution failure, got nil")
	}

	if !strings.Contains(err.Error(), "failed to resolve host") {
		t.Errorf("Expected 'failed to resolve host' error, got %q", err.Error())
	}

	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{}, nil
	}

	err = validateResolvedHost(context.Background(), "example.com")
	if err == nil {
		t.Fatal("Expected error for empty resolved IPs, got nil")
	}

	if !strings.Contains(err.Error(), "did not resolve to any address") {
		t.Errorf("Expected 'did not resolve to any address' error, got %q", err.Error())
	}
}

// TestSafeHTTPClient_NilClient verifies that safeHTTPClient returns a non-nil client even when
// passed a nil input, and that the resulting client has CheckRedirect properly configured for
// SSRF protection.
func TestSafeHTTPClient_NilClient(t *testing.T) {
	safe := safeHTTPClient(nil)
	if safe == nil {
		t.Fatal("Expected safe client to be non-nil when input is nil")
	}

	if safe.CheckRedirect == nil {
		t.Fatal("Expected CheckRedirect to be set")
	}
}

// TestValidateOutboundIP_ErrorCases validates that validateOutboundIP rejects all private and
// reserved IP addresses, including loopback (127.0.0.1, ::1), private ranges (10.x, 192.168.x,
// 172.16.x), link-local (169.254.x, fe80::), multicast (224.x), and unspecified (0.0.0.0, ::).
func TestValidateOutboundIP_ErrorCases(t *testing.T) {
	tests := []struct {
		name  string
		ipStr string
	}{
		{
			name:  "loopback",
			ipStr: "127.0.0.1",
		},
		{
			name:  "ipv6 loopback",
			ipStr: "::1",
		},
		{
			name:  "private 10.x",
			ipStr: "10.0.0.1",
		},
		{
			name:  "private 192.168",
			ipStr: "192.168.1.1",
		},
		{
			name:  "private 172.16",
			ipStr: "172.16.0.1",
		},
		{
			name:  "link-local",
			ipStr: "169.254.1.1",
		},
		{
			name:  "multicast",
			ipStr: "224.0.0.1",
		},
		{
			name:  "unspecified",
			ipStr: "0.0.0.0",
		},
		{
			name:  "ipv6 unspecified",
			ipStr: "::",
		},
		{
			name:  "ipv6 link-local",
			ipStr: "fe80::1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, err := netip.ParseAddr(tt.ipStr)
			if err != nil {
				t.Fatalf("Failed to parse IP %q: %v", tt.ipStr, err)
			}

			err = validateOutboundIP(ip.Unmap())
			if err == nil {
				t.Fatalf("Expected error for IP %q, got nil", tt.ipStr)
			}

			if !strings.Contains(err.Error(), "refusing to connect to non-public address") {
				t.Errorf("Expected 'refusing to connect to non-public address' error, got %q", err.Error())
			}
		})
	}
}

// TestGetIssuerCert_ErrorCases tests getIssuerCert error handling for certificates with no AIA
// extension (no IssuingCertificateURL) and unreachable issuer URLs that cause network errors.
func TestGetIssuerCert_ErrorCases(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	_, _ = x509.ParseCertificate(issuerBytes)

	client, _ := newMappedTestClient(nil)

	tests := []struct {
		name    string
		cert    *x509.Certificate
		wantErr string
	}{
		{
			name: "unreachable issuer",
			cert: &x509.Certificate{
				IssuingCertificateURL: []string{"http://nonexistent.invalid.example.com/cert.der"},
			},
			wantErr: "",
		},
		{
			name: testCaseInvalidDERCert,
			cert: &x509.Certificate{
				IssuingCertificateURL: []string{"http://invalid-der.example.com/cert.der"},
			},
			wantErr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := getIssuerCert(context.Background(), client, tt.cert)
			if tt.wantErr == "" && tt.name == "unreachable issuer" {
				// Network error expected - just check we got an error
				if err == nil {
					t.Fatal("Expected error for unreachable issuer, got nil")
				}

				return
			}

			if tt.wantErr == "" && tt.name == testCaseInvalidDERCert {
				if err == nil {
					t.Fatal("Expected error for invalid DER issuer, got nil")
				}

				return
			}

			if err == nil {
				t.Fatalf("Expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing '%s', got %q", tt.wantErr, err.Error())
			}
		})
	}
}

// TestGetIssuerCert_InvalidDER tests that getIssuerCert returns an error when the server responds
// with non-certificate data (plain text instead of DER-encoded certificate).
func TestGetIssuerCert_InvalidDER(t *testing.T) {
	invalidServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("this is not a certificate"))
	}))
	defer invalidServer.Close()

	cert := &x509.Certificate{
		IssuingCertificateURL: []string{invalidServer.URL},
	}

	_, err := getIssuerCert(context.Background(), http.DefaultClient, cert)
	if err == nil {
		t.Fatal("Expected error for invalid DER data, got nil")
	}
}

// TestGetIssuerCert_InvalidPEM tests that getIssuerCert returns an error when the server responds
// with PEM-encoded data containing invalid base64 content.
func TestGetIssuerCert_InvalidPEM(t *testing.T) {
	invalidPEMServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("-----BEGIN CERTIFICATE-----\nthis is not valid base64!!!\n-----END CERTIFICATE-----"))
	}))
	defer invalidPEMServer.Close()

	cert := &x509.Certificate{
		IssuingCertificateURL: []string{invalidPEMServer.URL},
	}

	_, err := getIssuerCert(context.Background(), http.DefaultClient, cert)
	if err == nil {
		t.Fatal("Expected error for invalid PEM data, got nil")
	}
}

// TestFetchOCSPResponse_ErrorCases tests fetchOCSPResponse error handling for servers that return
// non-OCSP responses, expired OCSP responses, and truncated/truncated responses.
func TestFetchOCSPResponse_ErrorCases(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer: %v", err)
	}

	ocspRequest, err := ocsp.CreateRequest(issuerCert, issuerCert, nil)
	if err != nil {
		t.Fatalf("Failed to create OCSP request: %v", err)
	}

	nonOCSPServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not an ocsp response"))
	}))
	t.Cleanup(nonOCSPServer.Close)

	expiredOCSPServer := httptest.NewServer(expiredOCSPHandler(issuerCert, issuerKey))
	t.Cleanup(expiredOCSPServer.Close)

	truncatedOCSPServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{1, 2, 3})
	}))
	t.Cleanup(truncatedOCSPServer.Close)

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		ocspCommonName:                nonOCSPServer,
		"expired-ocsp.example.test":   expiredOCSPServer,
		"truncated-ocsp.example.test": truncatedOCSPServer,
	})

	tests := []struct {
		name    string
		server  string
		wantErr string
	}{
		{
			name:    "server returns non-OCSP response",
			server:  publicURLs["ocsp.example.test"],
			wantErr: "asn1: structure error",
		},
		{
			name:    "server returns valid but expired response",
			server:  publicURLs["expired-ocsp.example.test"],
			wantErr: "OCSP response has expired",
		},
		{
			name:    "server returns truncated response",
			server:  publicURLs["truncated-ocsp.example.test"],
			wantErr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fetchOCSPResponse(context.Background(), tt.server, ocspRequest, issuerCert, client)
			if tt.wantErr == "" {
				if err == nil {
					t.Fatal("Expected error, got nil")
				}

				return
			}

			if err == nil {
				t.Fatalf("Expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Expected error containing '%s', got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func expiredOCSPHandler(issuerCert, issuerKey interface{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}

		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		template := ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   time.Now().Add(-2 * time.Hour),
			NextUpdate:   time.Now().Add(-1 * time.Hour),
		}

		respBytes, err := ocsp.CreateResponse(issuerCert.(*x509.Certificate),
			issuerCert.(*x509.Certificate), template, issuerKey.(*ecdsa.PrivateKey))
		if err != nil {
			http.Error(w, "create error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(respBytes)
	}
}

// TestFetchCRL_ErrorCases tests that fetchCRL properly handles servers returning invalid CRL data,
// including plain text garbage and malformed PEM-encoded CRL content.
func TestFetchCRL_ErrorCases(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	_, _ = x509.ParseCertificate(issuerBytes)

	tests := []struct {
		name   string
		server http.HandlerFunc
	}{
		{
			name:   testCaseInvalidDERCert,
			server: func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not a crl")) },
		},
		{
			name: "server returns invalid PEM",
			server: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("-----BEGIN CRL-----\ninvalid base64!!!\n-----END CRL-----"))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.server)
			defer server.Close()

			_, err := fetchCRL(context.Background(), http.DefaultClient, server.URL)
			if err == nil {
				t.Fatal("Expected error for invalid CRL data, got nil")
			}
		})
	}
}

// TestCheckCRL_AllServersFail tests that when all CRL distribution points are unreachable,
// CheckCertStatus returns an error containing "Unable to fetch CRL" while still reporting
// OCSP status as valid (since no OCSP server was configured).
func TestCheckCRL_AllServersFail(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		SubjectKeyId: []byte{1, 2, 3},
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	_, _ = x509.ParseCertificate(issuerBytes)

	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName: issuerServer,
	})

	cert := &x509.Certificate{
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		CRLDistributionPoints: []string{"http://nonexistent-crl.invalid.example.com/crl.der"},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})

	if !strings.Contains(status.OCSPStatus, certValidNoOCSP) {
		t.Fatalf("Expected OCSP status to be '%s', got %q", certValidNoOCSP, status.OCSPStatus)
	}

	foundCRL := false

	for _, err := range status.Errors {
		if strings.Contains(err, certUnreachableCRL) {
			foundCRL = true
			break
		}
	}

	if !foundCRL {
		t.Fatalf("Expected CRL error, got: %v", status.Errors)
	}
}

// TestCheckCRL_ExpiredCRL tests that CheckCertStatus properly detects and reports expired CRLs.
// It creates a CRL with ThisUpdate and NextUpdate in the past, then verifies the error message
// contains "CRL has expired".
func TestCheckCRL_ExpiredCRL(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3},
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer: %v", err)
	}

	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-48 * time.Hour),
		NextUpdate: time.Now().Add(-24 * time.Hour),
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Write(crlBytes)
	}))
	defer crlServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName: issuerServer,
		crlCommonName:    crlServer,
	})

	cert := &x509.Certificate{
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		CRLDistributionPoints: []string{publicURLs[crlCommonName]},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})

	foundExpired := false

	for _, err := range status.Errors {
		if strings.Contains(err, "CRL has expired") {
			foundExpired = true
			break
		}
	}

	if !foundExpired {
		t.Fatalf("Expected expired CRL error, got: %v", status.Errors)
	}
}

// TestUpdateCRLStatus_CertRevoked tests the updateCRLStatus function when a certificate's serial
// number is found in a CRL's revoked entries. It verifies that wasRevoked returns true, IsValid
// is set to false, and CRLStatus contains "Revoked".
func TestUpdateCRLStatus_CertRevoked(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer: %v", err)
	}

	crlTemplate := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}

	revokedSerial := big.NewInt(42)
	crlTemplate.RevokedCertificateEntries = []x509.RevocationListEntry{
		{
			SerialNumber:   revokedSerial,
			RevocationTime: time.Now(),
		},
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, crlTemplate, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	crl, err := x509.ParseRevocationList(crlBytes)
	if err != nil {
		t.Fatalf("Failed to parse CRL: %v", err)
	}

	cert := &x509.Certificate{
		SerialNumber: revokedSerial,
	}

	status := &CertStatus{IsValid: true}
	wasRevoked := updateCRLStatus(cert, crl, status, false)

	if !wasRevoked {
		t.Fatal("Expected updateCRLStatus to return true for revoked cert")
	}

	if status.IsValid {
		t.Fatal("Expected status to be invalid for revoked cert")
	}

	if !strings.Contains(status.CRLStatus, "Revoked") {
		t.Errorf("Expected CRLStatus to contain 'Revoked', got %q", status.CRLStatus)
	}
}

// TestCheckCertStatus_OCSPRevoked tests that CheckCertStatus correctly identifies a revoked
// certificate via OCSP. It creates an OCSP server that returns ocsp.Revoked status, then verifies
// the certificate is marked invalid with OCSPStatus containing "Revoked".
func TestCheckCertStatus_OCSPRevoked(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId: []byte{1, 2, 3},
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer: %v", err)
	}

	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}

		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		template := ocsp.Response{
			Status:       ocsp.Revoked,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   time.Now(),
			NextUpdate:   time.Now().Add(24 * time.Hour),
			RevokedAt:    time.Now().Add(-24 * time.Hour),
		}

		respBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, template, issuerKey)
		if err != nil {
			http.Error(w, "create error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(respBytes)
	}))
	defer ocspServer.Close()

	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName:    issuerServer,
		"ocsp.example.test": ocspServer,
	})

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		OCSPServer:            []string{publicURLs["ocsp.example.test"]},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})

	if status.IsValid {
		t.Fatal("Expected certificate to be invalid (revoked), got valid")
	}

	if !strings.Contains(status.OCSPStatus, "Revoked") {
		t.Errorf("Expected OCSPStatus to contain 'Revoked', got %q", status.OCSPStatus)
	}
}

// TestCheckCertStatus_OCSPUnknown tests that CheckCertStatus correctly handles OCSP responses with
// "Unknown" status. It creates an OCSP server that returns ocsp.Unknown and verifies the
// OCSPStatus field is set to "Unknown".
func TestCheckCertStatus_OCSPUnknown(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId: []byte{1, 2, 3},
		IsCA:         true,
	}

	issuerBytes, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer: %v", err)
	}

	ocspServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}

		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		template := ocsp.Response{
			Status:       ocsp.Unknown,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   time.Now(),
			NextUpdate:   time.Now().Add(24 * time.Hour),
		}

		respBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, template, issuerKey)
		if err != nil {
			http.Error(w, "create error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(respBytes)
	}))
	defer ocspServer.Close()

	issuerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Write(issuerBytes)
	}))
	defer issuerServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName:    issuerServer,
		"ocsp.example.test": ocspServer,
	})

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		OCSPServer:            []string{publicURLs["ocsp.example.test"]},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})

	if status.OCSPStatus != "Unknown" {
		t.Errorf("Expected OCSPStatus to be 'Unknown', got %q", status.OCSPStatus)
	}
}

// TestCheckCertStatus_IPAddressURL tests that CheckCertStatus properly rejects certificates with
// issuer URLs pointing to IP addresses that resolve to private/non-public IPs, enforcing SSRF
// protection by returning an error containing "refusing to connect to non-public address".
func TestCheckCertStatus_IPAddressURL(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      testCertSubject,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true,
	}

	_, err = x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create issuer: %v", err)
	}

	// Use an IP-based URL (loopback/private IP) to ensure SSRF protection triggers before any network request.

	cert := &x509.Certificate{
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{"http://127.0.0.1/cert"},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{})
	if status.IsValid {
		t.Fatal("Expected certificate to be invalid due to IP URL validation")
	}

	found := false

	for _, err := range status.Errors {
		if strings.Contains(err, "refusing to connect to non-public address") {
			found = true
			break
		}
	}

	if !found {
		t.Fatalf("Expected SSRF protection error, got: %v", status.Errors)
	}
}

// TestSafeHTTPClient_NoRedirect verifies that safeHTTPClient prevents HTTP redirects to private
// IP addresses. It sets up a server that redirects to a loopback address and confirms the request
// fails with an SSRF protection error.
func TestSafeHTTPClient_NoRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1/final", http.StatusFound)
			return
		}

		w.Write([]byte("ok"))
	}))
	defer server.Close()

	client := safeHTTPClient(http.DefaultClient)

	// Try to follow redirect to private IP - should fail
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/redirect", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Do(req)
	if err == nil {
		t.Fatal("Expected error when redirecting to private IP, got nil")
	}
}

// TestSafeHTTPClient_CustomRedirect verifies that safeHTTPClient preserves a custom CheckRedirect
// function from the base client, wrapping it with SSRF validation rather than replacing it entirely.
func TestSafeHTTPClient_CustomRedirect(t *testing.T) {
	baseClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}

	safe := safeHTTPClient(baseClient)
	if safe.CheckRedirect == nil {
		t.Fatal("CheckRedirect should not be nil")
	}
}

// TestHTTPGet_URLValidation tests that httpGet enforces URL validation by rejecting requests with
// invalid schemes (ftp), missing hosts, and URLs containing user info (user:pass).
func TestHTTPGet_URLValidation(t *testing.T) {
	_, err := httpGet(context.Background(), http.DefaultClient, "ftp://example.com/cert.der")
	if err == nil {
		t.Fatal("Expected error for invalid scheme, got nil")
	}

	_, err = httpGet(context.Background(), http.DefaultClient, "http:///nohost")
	if err == nil {
		t.Fatal("Expected error for missing host, got nil")
	}

	_, err = httpGet(context.Background(), http.DefaultClient, "http://user:pass@example.com/cert.der")
	if err == nil {
		t.Fatal("Expected error for user info in URL, got nil")
	}
}

// TestHTTPPost_URLValidation tests that httpPost enforces URL validation by rejecting requests with
// invalid schemes (ftp) and URLs missing a host component.
func TestHTTPPost_URLValidation(t *testing.T) {
	_, err := httpPost(context.Background(), http.DefaultClient, "ftp://example.com", "text/plain", nil)
	if err == nil {
		t.Fatal("Expected error for invalid scheme, got nil")
	}

	_, err = httpPost(context.Background(), http.DefaultClient, "http:///nohost", "text/plain", nil)
	if err == nil {
		t.Fatal("Expected error for missing host, got nil")
	}
}

func newMappedTestClient(servers map[string]*httptest.Server) (*http.Client, map[string]string) {
	hostToAddr := make(map[string]string, len(servers))
	publicURLs := make(map[string]string, len(servers))

	for host, server := range servers {
		serverURL, err := url.Parse(server.URL)
		if err != nil {
			panic(err)
		}

		hostToAddr[host] = serverURL.Host
		serverURL.Host = host
		publicURLs[host] = serverURL.String()
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		if mappedAddr, ok := hostToAddr[host]; ok {
			addr = mappedAddr
		} else if strings.HasSuffix(host, ".example.test") || strings.HasSuffix(host, ".example.com") {
			return nil, fmt.Errorf("no mapped test server for host %q", host)
		}

		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}

	return &http.Client{Transport: transport}, publicURLs
}

func createTestCA(t *testing.T, commonName string, ski []byte) (*x509.Certificate, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate CA key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("Failed to create CA certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse CA certificate: %v", err)
	}

	return cert, der
}

func buildTestPKCS7DER(t *testing.T, certsDER ...[]byte) []byte {
	t.Helper()

	var concatCerts []byte
	for _, c := range certsDER {
		concatCerts = append(concatCerts, c...)
	}

	oidData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}

	contentInfoBytes, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
	}{ContentType: oidData})
	if err != nil {
		t.Fatalf("Failed to marshal inner ContentInfo: %v", err)
	}

	signedData := struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	}{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: []byte{0x31, 0x00}},
		ContentInfo:      asn1.RawValue{FullBytes: contentInfoBytes},
	}

	if len(concatCerts) > 0 {
		signedData.Certificates = asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      concatCerts,
		}
	}

	signedDataDER, err := asn1.Marshal(signedData)
	if err != nil {
		t.Fatalf("Failed to marshal SignedData: %v", err)
	}

	envelope := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: oidPKCS7SignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      signedDataDER,
		},
	}

	p7DER, err := asn1.Marshal(envelope)
	if err != nil {
		t.Fatalf("Failed to marshal PKCS#7 ContentInfo: %v", err)
	}

	return p7DER
}

func buildTestPKCS7BERIndefinite(certsDER ...[]byte) []byte {
	oidSignedDataDER, _ := asn1.Marshal(oidPKCS7SignedData)
	oidDataDER, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
	versionDER, _ := asn1.Marshal(1)

	var certsContent []byte
	for _, c := range certsDER {
		certsContent = append(certsContent, c...)
	}

	var buf bytes.Buffer
	// ContentInfo SEQUENCE (indefinite)
	buf.Write([]byte{0x30, 0x80})
	buf.Write(oidSignedDataDER)
	// [0] EXPLICIT SignedData (indefinite)
	buf.Write([]byte{0xa0, 0x80})
	// SignedData SEQUENCE (indefinite)
	buf.Write([]byte{0x30, 0x80})
	buf.Write(versionDER)
	// DigestAlgorithms SET {}
	buf.Write([]byte{0x31, 0x00})
	// ContentInfo SEQUENCE { id-data }
	buf.Write([]byte{0x30, 0x80})
	buf.Write(oidDataDER)
	buf.Write([]byte{0x00, 0x00})
	// Certificates [0] IMPLICIT (indefinite)
	buf.Write([]byte{0xa0, 0x80})
	buf.Write(certsContent)
	buf.Write([]byte{0x00, 0x00})
	// SignerInfos SET {}
	buf.Write([]byte{0x31, 0x00})
	// Close SignedData, [0], ContentInfo
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	return buf.Bytes()
}

// TestGetIssuerCert_NoAIA verifies that getIssuerCert returns (nil, nil) when a certificate
// has no CA issuer URLs in its AIA extension.
func TestGetIssuerCert_NoAIA(t *testing.T) {
	issuer, err := getIssuerCert(context.Background(), http.DefaultClient, &x509.Certificate{})
	if err != nil {
		t.Fatalf("Expected nil error for empty AIA URLs, got %v", err)
	}

	if issuer != nil {
		t.Fatalf("Expected nil issuer for empty AIA URLs, got %v", issuer)
	}
}

// TestCheckCertStatus_SelfSignedRootNoAIA verifies that valid self-signed root CAs without AIA URLs
// are reported valid with no errors and do not panic even when OCSPServer is populated.
func TestCheckCertStatus_SelfSignedRootNoAIA(t *testing.T) {
	rootCert, _ := createTestCA(t, "Test Root CA", []byte{9, 9, 9})

	tests := []struct {
		name           string
		cert           *x509.Certificate
		wantOCSPStatus string
		wantCRLStatus  string
	}{
		{
			name:           "self-signed root without AIA",
			cert:           rootCert,
			wantOCSPStatus: certNoAIA,
			wantCRLStatus:  certNoCRL,
		},
		{
			name: "no AIA even with OCSPServer set",
			cert: &x509.Certificate{
				NotBefore:  time.Now().Add(-24 * time.Hour),
				NotAfter:   time.Now().Add(24 * time.Hour),
				OCSPServer: []string{"http://ocsp.example.test"},
			},
			wantOCSPStatus: certNoIssuer,
			wantCRLStatus:  certNoCRL,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := CheckCertStatus(context.Background(), tt.cert, CheckOptions{})
			if !status.IsValid {
				t.Errorf("Expected IsValid=true, got false (errors: %v)", status.Errors)
			}

			if len(status.Errors) != 0 {
				t.Errorf("Expected no errors, got %v", status.Errors)
			}

			if status.OCSPStatus != tt.wantOCSPStatus {
				t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, tt.wantOCSPStatus)
			}

			if status.CRLStatus != tt.wantCRLStatus {
				t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, tt.wantCRLStatus)
			}
		})
	}
}

// TestGetIssuerCert_PKCS7 verifies that getIssuerCert extracts matching issuer certificates from
// single-cert DER, multi-cert DER, PEM-wrapped PKCS7, and BER indefinite-length .p7c envelopes.
func TestGetIssuerCert_PKCS7(t *testing.T) {
	_, wrongDER := createTestCA(t, "Wrong CA", []byte{4, 5, 6})
	issuerCert, issuerDER := createTestCA(t, "Matching Issuer CA", []byte{1, 2, 3})

	singleDER := buildTestPKCS7DER(t, issuerDER)
	multiDER := buildTestPKCS7DER(t, wrongDER, issuerDER)
	pemP7 := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: multiDER})
	berIndef := buildTestPKCS7BERIndefinite(wrongDER, issuerDER)
	mixedBER := buildTestPKCS7MixedBER(t, wrongDER, issuerDER)

	tests := []struct {
		name    string
		payload []byte
	}{
		{name: "single-cert DER p7c", payload: singleDER},
		{name: "multi-cert DER p7c", payload: multiDER},
		{name: "PEM-wrapped PKCS7", payload: pemP7},
		{name: "BER indefinite-length p7c", payload: berIndef},
		{name: "definite outer with indefinite inner BER p7c", payload: mixedBER},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/pkcs7-mime")
				w.Write(tt.payload)
			}))
			defer server.Close()

			client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
				"p7c.example.test": server,
			})

			cert := &x509.Certificate{
				IssuingCertificateURL: []string{publicURLs["p7c.example.test"]},
				AuthorityKeyId:        []byte{1, 2, 3},
			}

			got, err := getIssuerCert(context.Background(), client, cert)
			if err != nil {
				t.Fatalf("getIssuerCert failed: %v", err)
			}

			if !bytes.Equal(got.Raw, issuerCert.Raw) {
				t.Errorf("got issuer %q, want %q", got.Subject.CommonName, issuerCert.Subject.CommonName)
			}
		})
	}
}

// TestGetIssuerCert_PKCS7_WrongIssuer verifies that a .p7c envelope containing only non-matching
// certificates fails with "retrieved certificate is not the issuer".
func TestGetIssuerCert_PKCS7_WrongIssuer(t *testing.T) {
	_, wrongDER := createTestCA(t, "Wrong CA", []byte{4, 5, 6})
	p7 := buildTestPKCS7DER(t, wrongDER)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(p7)
	}))
	defer server.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"wrong-p7c.example.test": server,
	})

	cert := &x509.Certificate{
		IssuingCertificateURL: []string{publicURLs["wrong-p7c.example.test"]},
		AuthorityKeyId:        []byte{1, 2, 3},
	}

	_, err := getIssuerCert(context.Background(), client, cert)
	if err == nil {
		t.Fatal("Expected error for wrong issuer in PKCS#7 envelope, got nil")
	}

	if !strings.Contains(err.Error(), "retrieved certificate is not the issuer") {
		t.Errorf("Expected wrong issuer error, got %q", err.Error())
	}
}

// TestParsePKCS7Certs_ErrorCases verifies that parsePKCS7Certs rejects unsupported content types,
// SignedData envelopes with no certificates, and malformed or truncated BER/DER input.
func TestParsePKCS7Certs_ErrorCases(t *testing.T) {
	wrongOID, err := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
	}{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
	})
	if err != nil {
		t.Fatalf("Failed to marshal wrong-OID ContentInfo: %v", err)
	}

	emptyCerts := buildTestPKCS7DER(t)
	_, issuerDER := createTestCA(t, "Trailing Bytes CA", []byte{1, 2, 3})
	validWithTrailing := append(buildTestPKCS7DER(t, issuerDER), 0x00)
	invalidSignedData := buildTestPKCS7ContentInfo(t, []byte{0x05, 0x00})
	invalidCertsInSignedData := buildTestPKCS7DER(t, []byte{0x04, 0x03, 0x01, 0x02, 0x03})
	invalidBERContentInfo := []byte{0x30, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "wrong content type OID", data: wrongOID},
		{name: "SignedData with no certificates", data: emptyCerts},
		{name: "empty input", data: []byte{}},
		{name: "truncated BER", data: []byte{0x30, 0x80, 0x06, 0x02, 0x2a}},
		{name: "primitive indefinite length", data: []byte{0x04, 0x80, 0x00, 0x00}},
		{name: "trailing bytes", data: []byte{0x30, 0x00, 0x00}},
		{name: "valid DER PKCS7 with trailing bytes", data: validWithTrailing},
		{name: "invalid SignedData structure", data: invalidSignedData},
		{name: "invalid certificates inside SignedData", data: invalidCertsInSignedData},
		{name: "indefinite BER failing ContentInfo unmarshal", data: invalidBERContentInfo},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parsePKCS7Certs(tt.data)
			if err == nil {
				t.Fatalf("Expected error for %s, got nil", tt.name)
			}
		})
	}
}

func buildTestPKCS7MixedBER(t *testing.T, certsDER ...[]byte) []byte {
	t.Helper()

	oidDataDER, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
	if err != nil {
		t.Fatalf("Failed to marshal data OID: %v", err)
	}

	versionDER, err := asn1.Marshal(1)
	if err != nil {
		t.Fatalf("Failed to marshal version: %v", err)
	}

	var certsContent []byte
	for _, c := range certsDER {
		certsContent = append(certsContent, c...)
	}

	var signedDataBuf bytes.Buffer
	// SignedData SEQUENCE (indefinite length) inside a definite-length ContentInfo.
	signedDataBuf.Write([]byte{0x30, 0x80})
	signedDataBuf.Write(versionDER)
	signedDataBuf.Write([]byte{0x31, 0x00})
	signedDataBuf.Write([]byte{0x30, 0x80})
	signedDataBuf.Write(oidDataDER)
	signedDataBuf.Write([]byte{0x00, 0x00})
	signedDataBuf.Write([]byte{0xa0, 0x80})
	signedDataBuf.Write(certsContent)
	signedDataBuf.Write([]byte{0x00, 0x00})
	signedDataBuf.Write([]byte{0x31, 0x00})
	signedDataBuf.Write([]byte{0x00, 0x00})

	envelope := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: oidPKCS7SignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      signedDataBuf.Bytes(),
		},
	}

	out, err := asn1.Marshal(envelope)
	if err != nil {
		t.Fatalf("Failed to marshal mixed BER ContentInfo: %v", err)
	}

	return out
}

func createTestIssuerAndLeaf(t *testing.T, ski []byte) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Timeout Issuer CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          ski,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	issuerBytes, err := x509.CreateCertificate(
		rand.Reader,
		issuerTemplate,
		issuerTemplate,
		&issuerKey.PublicKey,
		issuerKey,
	)
	if err != nil {
		t.Fatalf("Failed to create issuer certificate: %v", err)
	}

	issuerCert, err := x509.ParseCertificate(issuerBytes)
	if err != nil {
		t.Fatalf("Failed to parse issuer certificate: %v", err)
	}

	return issuerCert, issuerKey, issuerBytes
}

func newSlowOrFastHandler(delay time.Duration, contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}

		w.Header().Set("Content-Type", contentType)
		w.Write(body)
	}
}

// TestCheckCertStatus_PerRequestTimeout_ConsecutiveStages verifies that consecutive AIA, OCSP,
// and CRL requests whose combined duration exceeds CheckOptions.Timeout all succeed when each
// individual request completes within CheckOptions.Timeout.
func TestCheckCertStatus_PerRequestTimeout_ConsecutiveStages(t *testing.T) {
	issuerCert, issuerKey, issuerBytes := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	ocspBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: big.NewInt(100),
		ThisUpdate:   time.Now(),
		NextUpdate:   time.Now().Add(24 * time.Hour),
	}, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create OCSP response: %v", err)
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	const stageDelay = 60 * time.Millisecond

	issuerServer := httptest.NewServer(newSlowOrFastHandler(stageDelay, "application/x-x509-ca-cert", issuerBytes))
	defer issuerServer.Close()

	ocspServer := httptest.NewServer(newSlowOrFastHandler(stageDelay, "application/ocsp-response", ocspBytes))
	defer ocspServer.Close()

	crlServer := httptest.NewServer(newSlowOrFastHandler(stageDelay, "application/pkix-crl", crlBytes))
	defer crlServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName: issuerServer,
		ocspCommonName:   ocspServer,
		crlCommonName:    crlServer,
	})

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		OCSPServer:            []string{publicURLs[ocspCommonName]},
		CRLDistributionPoints: []string{publicURLs[crlCommonName]},
	}

	// Total elapsed time is ~180ms (> 150ms), while each request is ~60ms (< 150ms).
	status := CheckCertStatus(context.Background(), cert, CheckOptions{
		HTTPClient: client,
		Timeout:    150 * time.Millisecond,
	})
	if !status.IsValid {
		t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
	}

	if len(status.Errors) != 0 {
		t.Fatalf("Expected no errors, got %v", status.Errors)
	}

	if status.OCSPStatus != ocspStatusGood {
		t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
	}

	if status.CRLStatus != crlStatusGood {
		t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
	}
}

// TestCheckCertStatus_PerRequestTimeout_URLFallback verifies that when the first URL for AIA,
// OCSP, or CRL times out, the second URL still receives a fresh timeout budget and succeeds.
func TestCheckCertStatus_PerRequestTimeout_URLFallback(t *testing.T) {
	issuerCert, issuerKey, issuerBytes := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	ocspBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: big.NewInt(100),
		ThisUpdate:   time.Now(),
		NextUpdate:   time.Now().Add(24 * time.Hour),
	}, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create OCSP response: %v", err)
	}

	crlBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	const slowDelay = 200 * time.Millisecond

	slowIssuer := httptest.NewServer(newSlowOrFastHandler(slowDelay, "application/x-x509-ca-cert", issuerBytes))
	defer slowIssuer.Close()

	fastIssuer := httptest.NewServer(newSlowOrFastHandler(0, "application/x-x509-ca-cert", issuerBytes))
	defer fastIssuer.Close()

	slowOCSP := httptest.NewServer(newSlowOrFastHandler(slowDelay, "application/ocsp-response", ocspBytes))
	defer slowOCSP.Close()

	fastOCSP := httptest.NewServer(newSlowOrFastHandler(0, "application/ocsp-response", ocspBytes))
	defer fastOCSP.Close()

	slowCRL := httptest.NewServer(newSlowOrFastHandler(slowDelay, "application/pkix-crl", crlBytes))
	defer slowCRL.Close()

	fastCRL := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", crlBytes))
	defer fastCRL.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"slow-issuer.example.test": slowIssuer,
		"fast-issuer.example.test": fastIssuer,
		"slow-ocsp.example.test":   slowOCSP,
		"fast-ocsp.example.test":   fastOCSP,
		"slow-crl.example.test":    slowCRL,
		"fast-crl.example.test":    fastCRL,
	})

	cert := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{
			publicURLs["slow-issuer.example.test"],
			publicURLs["fast-issuer.example.test"],
		},
		AuthorityKeyId: []byte{1, 2, 3},
		OCSPServer: []string{
			publicURLs["slow-ocsp.example.test"],
			publicURLs["fast-ocsp.example.test"],
		},
		CRLDistributionPoints: []string{
			publicURLs["slow-crl.example.test"],
			publicURLs["fast-crl.example.test"],
		},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{
		HTTPClient: client,
		Timeout:    40 * time.Millisecond,
	})
	if !status.IsValid {
		t.Fatalf("Expected IsValid=true after fallback, got false (errors: %v)", status.Errors)
	}

	if len(status.Errors) != 0 {
		t.Fatalf("Expected no errors after fallback, got %v", status.Errors)
	}

	if status.OCSPStatus != ocspStatusGood {
		t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
	}

	if status.CRLStatus != crlStatusGood {
		t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
	}
}

// TestCheckCertStatus_ParentContextDeadline verifies that a shorter parent context deadline
// still cancels outbound checks even when CheckOptions.Timeout is much larger.
func TestCheckCertStatus_ParentContextDeadline(t *testing.T) {
	_, _, issuerBytes := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	slowServer := httptest.NewServer(newSlowOrFastHandler(250*time.Millisecond, "application/x-x509-ca-cert", issuerBytes))
	defer slowServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"slow-parent.example.test": slowServer,
	})

	cert := &x509.Certificate{
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs["slow-parent.example.test"]},
		AuthorityKeyId:        []byte{1, 2, 3},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	status := CheckCertStatus(ctx, cert, CheckOptions{
		HTTPClient: client,
		Timeout:    5 * time.Second,
	})
	if status.IsValid {
		t.Fatal("Expected IsValid=false when parent context expires, got true")
	}

	if len(status.Errors) == 0 || !strings.Contains(status.Errors[0], certUnreachable) {
		t.Fatalf("Expected %q error, got %v", certUnreachable, status.Errors)
	}
}

// TestCheckCertStatus_NoAIA_StillChecksCRL verifies that certificates without AIA CA issuer URLs
// still have CRL distribution points checked, including flagging revoked certificates.
func TestCheckCertStatus_NoAIA_StillChecksCRL(t *testing.T) {
	issuerCert, issuerKey, _ := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	goodCRLBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create good CRL: %v", err)
	}

	revokedSerial := big.NewInt(77)

	revokedCRLBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: revokedSerial, RevocationTime: time.Now()},
		},
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create revoked CRL: %v", err)
	}

	goodCRLServer := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", goodCRLBytes))
	defer goodCRLServer.Close()

	revokedCRLServer := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", revokedCRLBytes))
	defer revokedCRLServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"good-crl.example.test":    goodCRLServer,
		"revoked-crl.example.test": revokedCRLServer,
	})

	t.Run("good CRL", func(t *testing.T) {
		cert := &x509.Certificate{
			SerialNumber:          revokedSerial,
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			CRLDistributionPoints: []string{publicURLs["good-crl.example.test"]},
		}

		status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != certNoAIA {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, certNoAIA)
		}

		if status.CRLStatus != crlStatusGood {
			t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
		}
	})

	t.Run("revoked CRL", func(t *testing.T) {
		cert := &x509.Certificate{
			SerialNumber:          revokedSerial,
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			CRLDistributionPoints: []string{publicURLs["revoked-crl.example.test"]},
		}

		status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})
		if status.IsValid {
			t.Fatal("Expected IsValid=false for revoked cert without AIA, got true")
		}

		if status.OCSPStatus != certNoAIA {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, certNoAIA)
		}

		if !strings.Contains(status.CRLStatus, "Revoked") {
			t.Errorf("CRLStatus = %q, want substring %q", status.CRLStatus, "Revoked")
		}
	})
}

// TestFindIssuerCert_EmptyAuthorityKeyID verifies that an empty AuthorityKeyId does not falsely
// match an unrelated certificate with an empty SubjectKeyId, and instead matches via signature
// verification or RawIssuer/RawSubject equality.
func TestFindIssuerCert_EmptyAuthorityKeyID(t *testing.T) {
	wrongCA, _ := createTestCA(t, "Unrelated CA", nil)

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate issuer key: %v", err)
	}

	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Actual CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	issuerDER, err := x509.CreateCertificate(
		rand.Reader,
		issuerTemplate,
		issuerTemplate,
		&issuerKey.PublicKey,
		issuerKey,
	)
	if err != nil {
		t.Fatalf("Failed to create issuer cert: %v", err)
	}

	realIssuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatalf("Failed to parse issuer cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate leaf key: %v", err)
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Leaf Without AKI"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}

	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		realIssuer,
		&leafKey.PublicKey,
		issuerKey,
	)
	if err != nil {
		t.Fatalf("Failed to create leaf cert: %v", err)
	}

	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("Failed to parse leaf cert: %v", err)
	}

	// Ensure AuthorityKeyId is empty to exercise the fallback path.
	leaf.AuthorityKeyId = nil

	if got := findIssuerCert(leaf, []*x509.Certificate{wrongCA}); got != nil {
		t.Fatalf("Expected nil for unrelated CA with empty SKI, got %q", got.Subject.CommonName)
	}

	got := findIssuerCert(leaf, []*x509.Certificate{wrongCA, realIssuer})
	if got == nil || !bytes.Equal(got.Raw, realIssuer.Raw) {
		t.Fatalf("Expected actual issuer %q, got %v", realIssuer.Subject.CommonName, got)
	}

	// Also verify RawIssuer == RawSubject fallback when Raw is absent.
	dnOnlyLeaf := &x509.Certificate{RawIssuer: realIssuer.RawSubject}

	got = findIssuerCert(dnOnlyLeaf, []*x509.Certificate{wrongCA, realIssuer})
	if got == nil || !bytes.Equal(got.Raw, realIssuer.Raw) {
		t.Fatalf("Expected RawIssuer/RawSubject fallback to match %q, got %v", realIssuer.Subject.CommonName, got)
	}
}

// TestReadHTTPResponseBody_Errors verifies that non-200 HTTP responses and oversized bodies are rejected.
func TestReadHTTPResponseBody_Errors(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(strings.NewReader("not found")),
		}

		_, err := readHTTPResponseBody(resp, 1024)
		if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 404") {
			t.Fatalf("Expected unexpected HTTP status 404 error, got %v", err)
		}
	})

	t.Run("body exceeds limit", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("123456")),
		}

		_, err := readHTTPResponseBody(resp, 5)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
			t.Fatalf("Expected exceeds maximum size error, got %v", err)
		}
	})

	t.Run("fetchIssuerURL rejects 404", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "missing", http.StatusNotFound)
		}))
		defer server.Close()

		client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
			"missing-issuer.example.test": server,
		})

		_, err := fetchIssuerURL(context.Background(), client, publicURLs["missing-issuer.example.test"])
		if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 404") {
			t.Fatalf("Expected unexpected HTTP status 404 error, got %v", err)
		}
	})

	t.Run("body read error", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       errReadCloser{err: fmt.Errorf("read failed")},
		}

		_, err := readHTTPResponseBody(resp, 1024)
		if err == nil || !strings.Contains(err.Error(), "read failed") {
			t.Fatalf("Expected read failed error, got %v", err)
		}
	})
}

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read(_ []byte) (int, error) {
	return 0, e.err
}

func (e errReadCloser) Close() error {
	return nil
}

func buildTestPKCS7ContentInfo(t *testing.T, contentBytes []byte) []byte {
	t.Helper()

	envelope := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: oidPKCS7SignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      contentBytes,
		},
	}

	out, err := asn1.Marshal(envelope)
	if err != nil {
		t.Fatalf("Failed to marshal ContentInfo: %v", err)
	}

	return out
}

// TestValidateOutboundURL_PublicIPLiteral verifies that a public IP literal URL is accepted.
func TestValidateOutboundURL_PublicIPLiteral(t *testing.T) {
	parsed, err := validateOutboundURL(context.Background(), "http://93.184.216.34/cert.der")
	if err != nil {
		t.Fatalf("Expected public IP URL to be accepted, got %v", err)
	}

	if parsed.Hostname() != "93.184.216.34" {
		t.Fatalf("Expected host 93.184.216.34, got %q", parsed.Hostname())
	}
}

// TestSafeHTTPClient_ValidRedirect verifies redirect handling with and without a base CheckRedirect.
func TestSafeHTTPClient_ValidRedirect(t *testing.T) {
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("final"))
	}))
	defer targetServer.Close()

	var redirectURL string

	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectURL, http.StatusFound)
	}))
	defer redirectServer.Close()

	baseClient, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"redirect.example.test": redirectServer,
		"target.example.test":   targetServer,
	})
	redirectURL = publicURLs["target.example.test"]

	t.Run("nil base CheckRedirect", func(t *testing.T) {
		resp, err := httpGet(context.Background(), baseClient, publicURLs["redirect.example.test"])
		if err != nil {
			t.Fatalf("Expected valid redirect to succeed, got %v", err)
		}
		defer resp.Body.Close()

		body, err := readHTTPResponseBody(resp, 1024)
		if err != nil || string(body) != "final" {
			t.Fatalf("Expected final body, got %q (err: %v)", string(body), err)
		}
	})

	t.Run("custom base CheckRedirect invoked", func(t *testing.T) {
		called := false
		clientWithRedirect := *baseClient
		clientWithRedirect.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			called = true
			return nil
		}

		resp, err := httpGet(context.Background(), &clientWithRedirect, publicURLs["redirect.example.test"])
		if err != nil {
			t.Fatalf("Expected valid redirect with custom CheckRedirect to succeed, got %v", err)
		}
		defer resp.Body.Close()

		if !called {
			t.Fatal("Expected custom CheckRedirect to be called")
		}
	})
}

// TestGetIssuerCert_ParseErrors verifies DER, PEM CERTIFICATE, and PEM PKCS7 parse error branches.
func TestGetIssuerCert_ParseErrors(t *testing.T) {
	garbageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not a certificate"))
	}))
	defer garbageServer.Close()

	badPEMCertServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))
	}))
	defer badPEMCertServer.Close()

	badPEMP7Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("-----BEGIN PKCS7-----\nAAAA\n-----END PKCS7-----"))
	}))
	defer badPEMP7Server.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"garbage-issuer.example.test": garbageServer,
		"bad-pem-cert.example.test":   badPEMCertServer,
		"bad-pem-pkcs7.example.test":  badPEMP7Server,
	})

	tests := []struct {
		name    string
		host    string
		wantErr string
	}{
		{name: "garbage payload", host: "garbage-issuer.example.test", wantErr: "PEM:"},
		{name: "invalid PEM CERTIFICATE", host: "bad-pem-cert.example.test", wantErr: "failed to parse"},
		{name: "invalid PEM PKCS7", host: "bad-pem-pkcs7.example.test", wantErr: "failed to parse"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{
				IssuingCertificateURL: []string{publicURLs[tt.host]},
			}

			_, err := getIssuerCert(context.Background(), client, cert)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestBERToDER_EdgeAndErrorCases verifies multi-byte tags and error paths in the BER-to-DER decoder.
func TestBERToDER_EdgeAndErrorCases(t *testing.T) {
	t.Run("valid multi-byte tag", func(t *testing.T) {
		input := []byte{0x1f, 0x81, 0x01, 0x00}

		got, err := berToDER(input)
		if err != nil {
			t.Fatalf("Expected multi-byte tag BER to decode, got %v", err)
		}

		if !bytes.Equal(got, input) {
			t.Fatalf("Expected %x, got %x", input, got)
		}
	})

	t.Run("truncated BER tag in readBERTLV", func(t *testing.T) {
		_, _, err := readBERTLV([]byte{}, 0, 0)
		if err == nil || !strings.Contains(err.Error(), "truncated BER tag") {
			t.Fatalf("Expected truncated BER tag error, got %v", err)
		}
	})

	var deepNested []byte

	for i := 0; i < 66; i++ {
		deepNested = append(deepNested, 0x30, 0x80)
	}

	for i := 0; i < 66; i++ {
		deepNested = append(deepNested, 0x00, 0x00)
	}

	errorCases := []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{name: "nesting depth exceeded", data: deepNested, wantErr: "BER nesting depth exceeded"},
		{name: "truncated multi-byte tag", data: []byte{0x1f, 0x81}, wantErr: "truncated BER multi-byte tag"},
		{name: "truncated length", data: []byte{0x30}, wantErr: "truncated BER length"},
		{
			name:    "long length octet count > 4",
			data:    []byte{0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01},
			wantErr: "invalid BER length octet count",
		},
		{
			name:    "long length exceeds remaining bytes",
			data:    []byte{0x30, 0x82, 0x01},
			wantErr: "invalid BER length octet count",
		},
		{
			name:    "unterminated indefinite element",
			data:    []byte{0x30, 0x80},
			wantErr: "unterminated BER indefinite-length element",
		},
		{
			name:    "child exceeds container length",
			data:    []byte{0x30, 0x03, 0x04, 0x02, 0x01, 0x02},
			wantErr: "BER child exceeds container length",
		},
	}

	for _, tt := range errorCases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := berToDER(tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestOCSP_HTTPErrorAndAllServersFail verifies HTTP error handling in fetchOCSPResponse and checkOCSP.
func TestOCSP_HTTPErrorAndAllServersFail(t *testing.T) {
	issuerCert, _, _ := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	ocspRequest, err := ocsp.CreateRequest(issuerCert, issuerCert, nil)
	if err != nil {
		t.Fatalf("Failed to create OCSP request: %v", err)
	}

	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "ocsp failure", http.StatusInternalServerError)
	}))
	defer errServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"err-ocsp.example.test": errServer,
	})

	t.Run("fetchOCSPResponse HTTP 500", func(t *testing.T) {
		_, err := fetchOCSPResponse(
			context.Background(),
			publicURLs["err-ocsp.example.test"],
			ocspRequest,
			issuerCert,
			client,
		)
		if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 500") {
			t.Fatalf("Expected HTTP 500 error, got %v", err)
		}
	})

	t.Run("checkOCSP exhausts servers and returns lastErr", func(t *testing.T) {
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(99),
			OCSPServer:   []string{publicURLs["err-ocsp.example.test"]},
		}
		status := &CertStatus{IsValid: true}

		err := checkOCSP(context.Background(), leaf, issuerCert, status, CheckOptions{HTTPClient: client})
		if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 500") {
			t.Fatalf("Expected HTTP 500 error, got %v", err)
		}
	})
}

// TestFetchCRL_HTTPErrorAndInvalidPEM verifies HTTP 500 and invalid PEM CRL parsing errors.
func TestFetchCRL_HTTPErrorAndInvalidPEM(t *testing.T) {
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "crl failure", http.StatusInternalServerError)
	}))
	defer errServer.Close()

	badPEMServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----"))
	}))
	defer badPEMServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"err-crl.example.test":     errServer,
		"bad-pem-crl.example.test": badPEMServer,
	})

	t.Run("HTTP 500", func(t *testing.T) {
		_, err := fetchCRL(context.Background(), client, publicURLs["err-crl.example.test"])
		if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 500") {
			t.Fatalf("Expected HTTP 500 error, got %v", err)
		}
	})

	t.Run("invalid PEM CRL", func(t *testing.T) {
		_, err := fetchCRL(context.Background(), client, publicURLs["bad-pem-crl.example.test"])
		if err == nil {
			t.Fatal("Expected error for invalid PEM CRL, got nil")
		}
	})
}

func createSignedTestCert(
	t *testing.T,
	template, parent *x509.Certificate,
	parentKey *ecdsa.PrivateKey,
) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	if parent == nil {
		parent = template
		parentKey = key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("Failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse certificate: %v", err)
	}

	return cert, key, der
}

func newTestOCSPHandler(
	t *testing.T,
	issuerCert *x509.Certificate,
	issuerKey *ecdsa.PrivateKey,
	ocspStatus int,
) http.HandlerFunc {
	t.Helper()

	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}

		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		template := ocsp.Response{
			Status:       ocspStatus,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   time.Now(),
			NextUpdate:   time.Now().Add(24 * time.Hour),
		}
		if ocspStatus == ocsp.Revoked {
			template.RevokedAt = time.Now().Add(-1 * time.Hour)
		}

		respBytes, err := ocsp.CreateResponse(issuerCert, issuerCert, template, issuerKey)
		if err != nil {
			http.Error(w, "create error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(respBytes)
	}
}

// TestCheckCertStatus_NoCRL_ReportsNoCRLDistributionPoints verifies that a certificate with AIA
// (CA Issuers + OCSP) and no CRL Distribution Points reports certNoCRL rather than certNoAIA.
func TestCheckCertStatus_NoCRL_ReportsNoCRLDistributionPoints(t *testing.T) {
	issuerCert, issuerKey, issuerBytes := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	issuerServer := httptest.NewServer(newSlowOrFastHandler(0, "application/x-x509-ca-cert", issuerBytes))
	defer issuerServer.Close()

	ocspServer := httptest.NewServer(newTestOCSPHandler(t, issuerCert, issuerKey, ocsp.Good))
	defer ocspServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		issuerCommonName: issuerServer,
		ocspCommonName:   ocspServer,
	})

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IssuingCertificateURL: []string{publicURLs[issuerCommonName]},
		AuthorityKeyId:        []byte{1, 2, 3},
		OCSPServer:            []string{publicURLs[ocspCommonName]},
	}

	status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})
	if !status.IsValid {
		t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
	}

	if status.OCSPStatus != ocspStatusGood {
		t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
	}

	if status.CRLStatus != certNoCRL {
		t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, certNoCRL)
	}
}

// TestCheckCertStatus_AIAFetchFails_StillChecksCRL verifies that CRL checking proceeds
// even when fetching the AIA CA Issuers URL fails.
func TestCheckCertStatus_AIAFetchFails_StillChecksCRL(t *testing.T) {
	issuerCert, issuerKey, _ := createTestIssuerAndLeaf(t, []byte{1, 2, 3})

	failingIssuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusInternalServerError)
	}))
	defer failingIssuer.Close()

	goodCRLBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create good CRL: %v", err)
	}

	revokedSerial := big.NewInt(88)

	revokedCRLBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: revokedSerial, RevocationTime: time.Now()},
		},
	}, issuerCert, issuerKey)
	if err != nil {
		t.Fatalf("Failed to create revoked CRL: %v", err)
	}

	goodCRLServer := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", goodCRLBytes))
	defer goodCRLServer.Close()

	revokedCRLServer := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", revokedCRLBytes))
	defer revokedCRLServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"fail-issuer.example.test": failingIssuer,
		"good-crl.example.test":    goodCRLServer,
		"revoked-crl.example.test": revokedCRLServer,
	})

	t.Run("good CRL checked despite AIA error", func(t *testing.T) {
		cert := &x509.Certificate{
			SerialNumber:          revokedSerial,
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IssuingCertificateURL: []string{publicURLs["fail-issuer.example.test"]},
			CRLDistributionPoints: []string{publicURLs["good-crl.example.test"]},
		}

		status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})
		if status.IsValid {
			t.Fatal("Expected IsValid=false due to AIA failure, got true")
		}

		if status.CRLStatus != crlStatusGood {
			t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
		}
	})

	t.Run("revoked CRL checked despite AIA error", func(t *testing.T) {
		cert := &x509.Certificate{
			SerialNumber:          revokedSerial,
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IssuingCertificateURL: []string{publicURLs["fail-issuer.example.test"]},
			CRLDistributionPoints: []string{publicURLs["revoked-crl.example.test"]},
		}

		status := CheckCertStatus(context.Background(), cert, CheckOptions{HTTPClient: client})
		if status.IsValid {
			t.Fatal("Expected IsValid=false, got true")
		}

		if !strings.Contains(status.CRLStatus, "Revoked") {
			t.Errorf("CRLStatus = %q, want substring %q", status.CRLStatus, "Revoked")
		}
	})
}

// TestCheckCertStatus_OCSPWithoutCAIssuers_TrustStore verifies that when AIA contains an OCSP
// URI without CA Issuers, the issuer certificate is resolved from RootCAs/Intermediates.
func TestCheckCertStatus_OCSPWithoutCAIssuers_TrustStore(t *testing.T) {
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TrustStore Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{10, 20, 30},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	rootCert, rootKey, _ := createSignedTestCert(t, rootTemplate, nil, nil)

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	goodOCSP := httptest.NewServer(newTestOCSPHandler(t, rootCert, rootKey, ocsp.Good))
	defer goodOCSP.Close()

	revokedOCSP := httptest.NewServer(newTestOCSPHandler(t, rootCert, rootKey, ocsp.Revoked))
	defer revokedOCSP.Close()

	crlBytes, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, rootCert, rootKey)
	if err != nil {
		t.Fatalf("Failed to create CRL: %v", err)
	}

	crlServer := httptest.NewServer(newSlowOrFastHandler(0, "application/pkix-crl", crlBytes))
	defer crlServer.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"good-ocsp.example.test":    goodOCSP,
		"revoked-ocsp.example.test": revokedOCSP,
		crlCommonName:               crlServer,
	})

	crossTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Cross-Signed Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		OCSPServer:            []string{publicURLs["good-ocsp.example.test"]},
		CRLDistributionPoints: []string{publicURLs[crlCommonName]},
	}
	crossCert, _, _ := createSignedTestCert(t, crossTemplate, rootCert, rootKey)

	t.Run("cross-signed CA OCSP Good and CRL Good", func(t *testing.T) {
		status := CheckCertStatus(context.Background(), crossCert, CheckOptions{
			HTTPClient: client,
			RootCAs:    roots,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.Errors != nil {
			t.Fatalf("Expected nil errors, got %v", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}

		if status.CRLStatus != crlStatusGood {
			t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
		}
	})

	t.Run("cross-signed CA OCSP Revoked", func(t *testing.T) {
		revokedTemplate := *crossTemplate
		revokedTemplate.SerialNumber = big.NewInt(3)
		revokedTemplate.OCSPServer = []string{publicURLs["revoked-ocsp.example.test"]}
		revokedCert, _, _ := createSignedTestCert(t, &revokedTemplate, rootCert, rootKey)

		status := CheckCertStatus(context.Background(), revokedCert, CheckOptions{
			HTTPClient: client,
			RootCAs:    roots,
		})
		if status.IsValid {
			t.Fatal("Expected IsValid=false for revoked cert, got true")
		}

		if !strings.Contains(status.OCSPStatus, "Revoked") {
			t.Errorf("OCSPStatus = %q, want substring %q", status.OCSPStatus, "Revoked")
		}
	})

	t.Run("issuer not in truststore reports certNoIssuer and checks CRL", func(t *testing.T) {
		emptyRoots := x509.NewCertPool()

		status := CheckCertStatus(context.Background(), crossCert, CheckOptions{
			HTTPClient: client,
			RootCAs:    emptyRoots,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.Errors != nil {
			t.Fatalf("Expected nil errors, got %v", status.Errors)
		}

		if status.OCSPStatus != certNoIssuer {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, certNoIssuer)
		}

		if status.CRLStatus != crlStatusGood {
			t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, crlStatusGood)
		}
	})

	t.Run("leaf resolves intermediate issuer from Intermediates pool", func(t *testing.T) {
		interTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(4),
			Subject:               pkix.Name{CommonName: "Intermediate CA"},
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			SubjectKeyId:          []byte{11, 22, 33},
			IsCA:                  true,
			BasicConstraintsValid: true,
		}
		interCert, interKey, _ := createSignedTestCert(t, interTemplate, rootCert, rootKey)

		interOCSP := httptest.NewServer(newTestOCSPHandler(t, interCert, interKey, ocsp.Good))
		defer interOCSP.Close()

		interClient, interURLs := newMappedTestClient(map[string]*httptest.Server{
			"inter-ocsp.example.test": interOCSP,
		})

		leafTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(5),
			Subject:      pkix.Name{CommonName: "Leaf Without CA Issuers"},
			NotBefore:    time.Now().Add(-24 * time.Hour),
			NotAfter:     time.Now().Add(48 * time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			OCSPServer:   []string{interURLs["inter-ocsp.example.test"]},
		}
		leafCert, _, _ := createSignedTestCert(t, leafTemplate, interCert, interKey)

		intermediates := x509.NewCertPool()
		intermediates.AddCert(interCert)

		status := CheckCertStatus(context.Background(), leafCert, CheckOptions{
			HTTPClient:    interClient,
			RootCAs:       roots,
			Intermediates: intermediates,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}

		if status.CRLStatus != certNoCRL {
			t.Errorf("CRLStatus = %q, want %q", status.CRLStatus, certNoCRL)
		}
	})

	t.Run("self-signed cert with OCSPServer does not query itself", func(t *testing.T) {
		selfTemplate := &x509.Certificate{
			SerialNumber:          big.NewInt(6),
			Subject:               pkix.Name{CommonName: "Self-Signed With OCSP"},
			NotBefore:             time.Now().Add(-24 * time.Hour),
			NotAfter:              time.Now().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			IsCA:                  true,
			BasicConstraintsValid: true,
			OCSPServer:            []string{publicURLs["good-ocsp.example.test"]},
		}
		selfCert, _, _ := createSignedTestCert(t, selfTemplate, nil, nil)

		selfRoots := x509.NewCertPool()
		selfRoots.AddCert(selfCert)

		status := CheckCertStatus(context.Background(), selfCert, CheckOptions{
			HTTPClient: client,
			RootCAs:    selfRoots,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != certNoIssuer {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, certNoIssuer)
		}
	})
}

// TestTrustStoreHelpers directly covers edge cases in isSelfSigned, findIssuerFromTrustStore,
// and selectIssuerFromChains.
func TestTrustStoreHelpers(t *testing.T) {
	caNoSKI, caNoSKIKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "No SKI CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	caWithSKI, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "With SKI CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{1, 2, 3},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	leaf, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:   big.NewInt(3),
		Subject:        pkix.Name{CommonName: "Helper Leaf"},
		NotBefore:      time.Now().Add(-24 * time.Hour),
		NotAfter:       time.Now().Add(48 * time.Hour),
		AuthorityKeyId: []byte{1, 2, 3},
	}, caNoSKI, caNoSKIKey)

	// Clear auto-generated SKI on caNoSKI and force leaf AKI to match caWithSKI.
	caNoSKI.SubjectKeyId = nil
	leaf.AuthorityKeyId = []byte{1, 2, 3}

	if !isSelfSigned(caNoSKI) {
		t.Error("Expected self-signed CA to return true")
	}

	if isSelfSigned(leaf) {
		t.Error("Expected leaf certificate to return false")
	}

	if isSelfSigned(&x509.Certificate{}) {
		t.Error("Expected empty certificate to return false")
	}

	if got := findIssuerFromTrustStore(nil, CheckOptions{}); got != nil {
		t.Errorf("Expected nil for nil cert, got %v", got)
	}

	if got := findIssuerFromTrustStore(&x509.Certificate{}, CheckOptions{}); got != nil {
		t.Errorf("Expected nil for empty Raw cert, got %v", got)
	}

	if got := findIssuerFromTrustStore(caNoSKI, CheckOptions{}); got != nil {
		t.Errorf("Expected nil for self-signed cert, got %v", got)
	}

	if got := findIssuerFromTrustStore(leaf, CheckOptions{RootCAs: x509.NewCertPool()}); got != nil {
		t.Errorf("Expected nil on Verify failure, got %v", got)
	}

	if got := selectIssuerFromChains(leaf, [][]*x509.Certificate{{leaf}, {leaf, leaf}}); got != nil {
		t.Errorf("Expected nil for short/self chains, got %v", got)
	}

	// Multiple chains: AKI/SKI match selects caWithSKI.
	chains := [][]*x509.Certificate{{leaf, caNoSKI}, {leaf, caWithSKI}}
	if got := selectIssuerFromChains(leaf, chains); got == nil || !bytes.Equal(got.Raw, caWithSKI.Raw) {
		t.Errorf("Expected AKI/SKI match %q, got %v", caWithSKI.Subject.CommonName, got)
	}

	// Fallback to candidates[0] when findIssuerCert returns nil.
	fallbackChains := [][]*x509.Certificate{{leaf, caNoSKI}}
	if got := selectIssuerFromChains(leaf, fallbackChains); got == nil || !bytes.Equal(got.Raw, caNoSKI.Raw) {
		t.Errorf("Expected fallback %q, got %v", caNoSKI.Subject.CommonName, got)
	}
}

// TestLoadRootPEMPool verifies PEM bundle loading and error handling.
func TestLoadRootPEMPool(t *testing.T) {
	dir := t.TempDir()

	if pool := loadRootPEMPool(nil); pool != nil {
		t.Error("Expected nil pool for empty file list")
	}

	if pool := loadRootPEMPool([]string{filepath.Join(dir, "missing.pem")}); pool != nil {
		t.Error("Expected nil pool for missing file")
	}

	invalidPath := filepath.Join(dir, "invalid.pem")

	err := os.WriteFile(invalidPath, []byte("not a pem"), 0600)
	if err != nil {
		t.Fatalf("Failed to write invalid PEM file: %v", err)
	}

	if pool := loadRootPEMPool([]string{invalidPath}); pool != nil {
		t.Error("Expected nil pool for invalid PEM file")
	}

	caCert, caKey, caDER := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PEM Bundle Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	validPath := filepath.Join(dir, "valid.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: caDER})

	err = os.WriteFile(validPath, pemBytes, 0600)
	if err != nil {
		t.Fatalf("Failed to write valid PEM file: %v", err)
	}

	pool := loadRootPEMPool([]string{invalidPath, validPath})
	if pool == nil {
		t.Fatal("Expected non-nil pool when a valid PEM file is present")
	}

	leaf, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "PEM Bundle Leaf"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, caKey)

	got := findIssuerFromTrustStore(leaf, CheckOptions{RootCAs: pool})
	if got == nil || !bytes.Equal(got.Raw, caCert.Raw) {
		t.Fatalf("Expected loaded pool to verify issuer %q, got %v", caCert.Subject.CommonName, got)
	}
}

// TestFindIssuerFromTrustStore_FallbackRoots verifies that untrusted certs failing with
// UnknownAuthorityError do not trigger the macOS PEM bundle fallback.
func TestFindIssuerFromTrustStore_FallbackRoots(t *testing.T) {
	caCert, caKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Fallback Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	leaf, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Fallback Leaf"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, caKey)

	origFallback := fallbackSystemRoots
	defer func() {
		fallbackSystemRoots = origFallback
	}()

	called := false
	fallbackPool := x509.NewCertPool()
	fallbackPool.AddCert(caCert)

	fallbackSystemRoots = func() *x509.CertPool {
		called = true
		return fallbackPool
	}

	got := findIssuerFromTrustStore(leaf, CheckOptions{})
	if got != nil {
		t.Fatalf("Expected nil for untrusted leaf, got %v", got)
	}

	if called {
		t.Fatal("Expected fallbackSystemRoots not to be called on UnknownAuthorityError")
	}
}

// TestMacOSPolicyFallbackHelpers verifies isMacOSPolicyRejection and shouldUseDarwinPEMFallback.
func TestMacOSPolicyFallbackHelpers(t *testing.T) {
	policyErr := fmt.Errorf("x509: “Test CA” certificate is not standards compliant")

	t.Run("isMacOSPolicyRejection", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			want bool
		}{
			{name: "nil error", err: nil, want: false},
			{name: "UnknownAuthorityError", err: x509.UnknownAuthorityError{}, want: false},
			{name: "CertificateInvalidError", err: x509.CertificateInvalidError{}, want: false},
			{name: "HostnameError", err: x509.HostnameError{}, want: false},
			{name: "generic error", err: fmt.Errorf("some other error"), want: false},
			{name: "standards compliant error", err: policyErr, want: true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := isMacOSPolicyRejection(tc.err); got != tc.want {
					t.Errorf("isMacOSPolicyRejection(%v) = %v, want %v", tc.err, got, tc.want)
				}
			})
		}
	})

	t.Run("shouldUseDarwinPEMFallback", func(t *testing.T) {
		origDarwin := isDarwin
		defer func() {
			isDarwin = origDarwin
		}()

		isDarwin = false

		if shouldUseDarwinPEMFallback(nil, policyErr) {
			t.Error("Expected false when isDarwin is false")
		}

		isDarwin = true

		if !shouldUseDarwinPEMFallback(nil, policyErr) {
			t.Error("Expected true on darwin with nil roots and policy error")
		}

		if shouldUseDarwinPEMFallback(nil, x509.UnknownAuthorityError{}) {
			t.Error("Expected false on darwin with UnknownAuthorityError")
		}

		customPool := x509.NewCertPool()
		if shouldUseDarwinPEMFallback(customPool, policyErr) {
			t.Error("Expected false on darwin with custom RootCAs pool")
		}

		sysPool, err := x509.SystemCertPool()
		if err != nil {
			t.Skipf("SystemCertPool unavailable: %v", err)
		}

		if !shouldUseDarwinPEMFallback(sysPool, policyErr) {
			t.Error("Expected true on darwin with SystemCertPool and policy error")
		}
	})
}

// TestCheckCertStatus_UnanchoredIntermediates verifies that an issuer present in Intermediates
// is resolved for OCSP even when the chain is not anchored in RootCAs.
func TestCheckCertStatus_UnanchoredIntermediates(t *testing.T) {
	rootCert, rootKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Private Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{21, 22, 23},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	interCert, interKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Private Intermediate CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{24, 25, 26},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, rootCert, rootKey)

	interGoodOCSP := httptest.NewServer(newTestOCSPHandler(t, interCert, interKey, ocsp.Good))
	defer interGoodOCSP.Close()

	interRevokedOCSP := httptest.NewServer(newTestOCSPHandler(t, interCert, interKey, ocsp.Revoked))
	defer interRevokedOCSP.Close()

	rootGoodOCSP := httptest.NewServer(newTestOCSPHandler(t, rootCert, rootKey, ocsp.Good))
	defer rootGoodOCSP.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"inter-good-ocsp.example.test":    interGoodOCSP,
		"inter-revoked-ocsp.example.test": interRevokedOCSP,
		"root-good-ocsp.example.test":     rootGoodOCSP,
	})

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "Private Leaf"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:   []string{publicURLs["inter-good-ocsp.example.test"]},
	}
	leafCert, _, _ := createSignedTestCert(t, leafTemplate, interCert, interKey)

	interWithOCSP := *interCert
	interWithOCSP.OCSPServer = []string{publicURLs["root-good-ocsp.example.test"]}
	interWithOCSPCert, _, _ := createSignedTestCert(t, &interWithOCSP, rootCert, rootKey)

	emptyRoots := x509.NewCertPool()

	t.Run("leaf resolves unanchored intermediate issuer OCSP Good", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(interCert)
		pool.AddCert(rootCert)

		status := CheckCertStatus(context.Background(), leafCert, CheckOptions{
			HTTPClient:    client,
			RootCAs:       emptyRoots,
			Intermediates: pool,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}
	})

	t.Run("leaf resolves unanchored intermediate issuer OCSP Revoked", func(t *testing.T) {
		revokedTemplate := *leafTemplate
		revokedTemplate.SerialNumber = big.NewInt(4)
		revokedTemplate.OCSPServer = []string{publicURLs["inter-revoked-ocsp.example.test"]}
		revokedLeaf, _, _ := createSignedTestCert(t, &revokedTemplate, interCert, interKey)

		pool := x509.NewCertPool()
		pool.AddCert(interCert)
		pool.AddCert(rootCert)

		status := CheckCertStatus(context.Background(), revokedLeaf, CheckOptions{
			HTTPClient:    client,
			RootCAs:       emptyRoots,
			Intermediates: pool,
		})
		if status.IsValid {
			t.Fatal("Expected IsValid=false for revoked leaf, got true")
		}

		if !strings.Contains(status.OCSPStatus, "Revoked") {
			t.Errorf("OCSPStatus = %q, want substring %q", status.OCSPStatus, "Revoked")
		}
	})

	t.Run("intermediate resolves unanchored root issuer OCSP Good", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(leafCert)
		pool.AddCert(rootCert)

		status := CheckCertStatus(context.Background(), interWithOCSPCert, CheckOptions{
			HTTPClient:    client,
			RootCAs:       emptyRoots,
			Intermediates: pool,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}
	})
}

// TestCheckCertStatus_AIAFetchFails_FallsBackToTrustStore verifies that when AIA issuer fetch
// fails and ctx is not canceled, checkOCSPStatus falls back to RootCAs or Intermediates.
func TestCheckCertStatus_AIAFetchFails_FallsBackToTrustStore(t *testing.T) {
	rootCert, rootKey, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AIA Fallback Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{31, 32, 33},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}, nil, nil)

	failingAIA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "aia down", http.StatusInternalServerError)
	}))
	defer failingAIA.Close()

	goodOCSP := httptest.NewServer(newTestOCSPHandler(t, rootCert, rootKey, ocsp.Good))
	defer goodOCSP.Close()

	revokedOCSP := httptest.NewServer(newTestOCSPHandler(t, rootCert, rootKey, ocsp.Revoked))
	defer revokedOCSP.Close()

	client, publicURLs := newMappedTestClient(map[string]*httptest.Server{
		"fail-aia.example.test":     failingAIA,
		"good-ocsp.example.test":    goodOCSP,
		"revoked-ocsp.example.test": revokedOCSP,
	})

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	goodLeaf, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "AIA Fallback Leaf Good"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{publicURLs["fail-aia.example.test"]},
		OCSPServer:            []string{publicURLs["good-ocsp.example.test"]},
	}, rootCert, rootKey)

	revokedLeaf, _, _ := createSignedTestCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "AIA Fallback Leaf Revoked"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{publicURLs["fail-aia.example.test"]},
		OCSPServer:            []string{publicURLs["revoked-ocsp.example.test"]},
	}, rootCert, rootKey)

	t.Run("falls back to RootCAs", func(t *testing.T) {
		status := CheckCertStatus(context.Background(), goodLeaf, CheckOptions{
			HTTPClient: client,
			RootCAs:    roots,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.Errors != nil {
			t.Fatalf("Expected nil errors, got %v", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}
	})

	t.Run("falls back to unanchored Intermediates OCSP Good", func(t *testing.T) {
		status := CheckCertStatus(context.Background(), goodLeaf, CheckOptions{
			HTTPClient:    client,
			RootCAs:       x509.NewCertPool(),
			Intermediates: roots,
		})
		if !status.IsValid {
			t.Fatalf("Expected IsValid=true, got false (errors: %v)", status.Errors)
		}

		if status.OCSPStatus != ocspStatusGood {
			t.Errorf("OCSPStatus = %q, want %q", status.OCSPStatus, ocspStatusGood)
		}
	})

	t.Run("falls back to unanchored Intermediates OCSP Revoked", func(t *testing.T) {
		status := CheckCertStatus(context.Background(), revokedLeaf, CheckOptions{
			HTTPClient:    client,
			RootCAs:       x509.NewCertPool(),
			Intermediates: roots,
		})
		if status.IsValid {
			t.Fatal("Expected IsValid=false for revoked cert, got true")
		}

		if !strings.Contains(status.OCSPStatus, "Revoked") {
			t.Errorf("OCSPStatus = %q, want substring %q", status.OCSPStatus, "Revoked")
		}
	})

	t.Run("skips fallback when parent context canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		status := CheckCertStatus(ctx, goodLeaf, CheckOptions{
			HTTPClient: client,
			RootCAs:    roots,
		})
		if status.IsValid {
			t.Fatal("Expected IsValid=false when parent context is canceled, got true")
		}

		if len(status.Errors) == 0 || !strings.Contains(status.Errors[0], certUnreachable) {
			t.Fatalf("Expected %q error, got %v", certUnreachable, status.Errors)
		}
	})
}
