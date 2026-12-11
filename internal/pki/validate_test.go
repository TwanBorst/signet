package pki_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	api "github.com/TwanBorst/signet/api/v1alpha1"
	"github.com/TwanBorst/signet/internal/pki"
	"github.com/TwanBorst/signet/internal/testutil"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDomainPolicyAndWeakKeys(t *testing.T) {
	cr, key := testutil.Request(t, "domains")
	uri, _ := url.Parse("spiffe://example.com/workload")
	for _, test := range []struct {
		name   string
		dns    []string
		ips    []net.IP
		emails []string
		uris   []*url.URL
		valid  bool
	}{
		{"single-level wildcard", []string{"*.example.com"}, nil, nil, nil, true},
		{"nested wildcard", []string{"*.nested.example.com"}, nil, nil, nil, true},
		{"multi-level wildcard", []string{"*.*.example.com"}, nil, nil, nil, false},
		{"suffix collision", []string{"evil-example.com"}, nil, nil, nil, false},
		{"mixed case", []string{"APP.example.com"}, nil, nil, nil, false},
		{"IP on DNS issuer", nil, []net.IP{net.ParseIP("10.0.0.1")}, nil, nil, false},
		{"email on DNS issuer", nil, nil, []string{"operator@example.com"}, nil, false},
		{"URI on DNS issuer", nil, nil, nil, []*url.URL{uri}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "app.example.com"},
				DNSNames: test.dns, IPAddresses: test.ips, EmailAddresses: test.emails, URIs: test.uris}, key)
			if err != nil {
				t.Fatal(err)
			}
			copy := cr.DeepCopy()
			copy.Spec.Request = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
			_, err = pki.Template(copy, api.IssuerSpec{DNSNames: []string{"example.com"}})
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"app.example.com"}}, weak)
	if err != nil {
		t.Fatal(err)
	}
	cr.Spec.Request = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
	if _, err := pki.Template(cr, api.IssuerSpec{}); err == nil {
		t.Fatal("accepted weak RSA key")
	}
}

func TestDNSAllowlist(t *testing.T) {
	cr, key := testutil.Request(t, "allowlist")
	for _, test := range []struct {
		name, dns, commonName string
		allowlist             []string
		valid                 bool
	}{
		{"wildcard subdomain", "sub.example.com", "", []string{"*.example.com"}, true},
		{"wildcard deep subdomain", "sub.sub.example.com", "", []string{"*.example.com"}, true},
		{"wildcard requested", "*.example.com", "", []string{"*.example.com"}, true},
		{"wildcard nested request", "*.sub.example.com", "", []string{"*.example.com"}, true},
		{"wildcard excludes apex", "example.com", "", []string{"*.example.com"}, false},
		{"wildcard excludes suffix collision", "badexample.com", "", []string{"*.example.com"}, false},
		{"wildcard excludes other domains", "sub.other.com", "", []string{"*.example.com"}, false},
		{"common name excluded", "sub.example.com", "example.com", []string{"*.example.com"}, false},
		{"suffix includes apex", "example.com", "", []string{"example.com"}, true},
		{"alternatives", "sub.other.com", "", []string{"*.example.com", "other.com"}, true},
		{"no allowlist", "Mixed_CASE.example.com", "Not a DNS name", nil, true},
		{"empty allowlist", "Mixed_CASE.example.com", "", []string{}, true},
		{"restricted invalid name", "Mixed_CASE.example.com", "", []string{"example.com"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: test.commonName}, DNSNames: []string{test.dns},
			}, key)
			if err != nil {
				t.Fatal(err)
			}
			request := cr.DeepCopy()
			request.Spec.Request = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
			_, err = pki.Template(request, api.IssuerSpec{DNSNames: test.allowlist})
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
		})
	}
}

func TestCertificateValidation(t *testing.T) {
	cr, _ := testutil.Request(t, "valid")
	cert, ca := testutil.Bundle(t, cr)
	for _, test := range []struct {
		name         string
		policy       api.IssuerSpec
		cert, chain  string
		now          time.Time
		valid, trust bool
	}{
		{"unverified", api.IssuerSpec{}, cert, ca, time.Now(), true, false},
		{"trusted", api.IssuerSpec{CABundle: ca, DNSNames: []string{"example.com"}}, cert, ca, time.Now(), true, true},
		{"private key", api.IssuerSpec{}, "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----", "", time.Now(), false, false},
		{"private key appended", api.IssuerSpec{}, cert + "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----", ca, time.Now(), false, false},
		{"oversized", api.IssuerSpec{}, strings.Repeat("x", pki.MaxPEM+1), "", time.Now(), false, false},
		{"expired", api.IssuerSpec{}, cert, ca, time.Now().Add(2 * time.Hour), false, false},
		{"future", api.IssuerSpec{}, cert, ca, time.Now().Add(-2 * time.Hour), false, false},
		{"wrong domain", api.IssuerSpec{DNSNames: []string{"elsewhere.com"}}, cert, ca, time.Now(), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := pki.Validate(cr, test.policy, test.cert, test.chain, test.now)
			if (err == nil) != test.valid || result.TrustVerified != test.trust {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
	other, _ := testutil.Request(t, "wrong-key")
	other.Spec.Usages = []cmapi.KeyUsage{cmapi.UsageClientAuth}
	if _, err := pki.Validate(other, api.IssuerSpec{}, cert, ca, time.Now()); err == nil || !strings.Contains(err.Error(), "certificate public key does not match CSR") {
		t.Fatalf("expected key mismatch before usage mismatch, got %v", err)
	}
	mismatch := cr.DeepCopy()
	mismatch.Spec.Usages = []cmapi.KeyUsage{cmapi.UsageClientAuth}
	if _, err := pki.Validate(mismatch, api.IssuerSpec{}, cert, ca, time.Now()); err == nil ||
		!strings.Contains(err.Error(), `expected key usages "", extended key usages "client auth"`) ||
		!strings.Contains(err.Error(), `certificate key usages "digital signature, key encipherment", extended key usages "server auth"`) {
		t.Fatalf("missing usage details: %v", err)
	}
	mismatch.Spec.Usages = nil
	if _, err := pki.Validate(mismatch, api.IssuerSpec{}, cert, ca, time.Now()); err == nil ||
		!strings.Contains(err.Error(), `expected key usages "digital signature, key encipherment", extended key usages ""`) {
		t.Fatalf("missing default usage details: %v", err)
	}
	if _, err := pki.Validate(cr, api.IssuerSpec{}, cert, ca, time.Now().Add(2*time.Hour)); err == nil ||
		!strings.Contains(err.Error(), "certificate 1 is not currently valid: not before") ||
		!strings.Contains(err.Error(), "not after") {
		t.Fatalf("missing validity details: %v", err)
	}
	if _, err := pki.Validate(cr, api.IssuerSpec{}, cert, "not a certificate", time.Now()); err == nil ||
		!strings.Contains(err.Error(), "certificate chain:") {
		t.Fatalf("missing chain input context: %v", err)
	}
	_, otherCA := testutil.Bundle(t, other)
	if _, err := pki.Validate(cr, api.IssuerSpec{CABundle: otherCA}, cert, ca, time.Now()); err == nil {
		t.Fatal("accepted untrusted CA")
	}
	if _, err := pki.Validate(cr, api.IssuerSpec{}, cert, otherCA, time.Now()); err == nil || !strings.Contains(err.Error(), "certificate 2 is not a valid issuer for certificate 1") {
		t.Fatalf("missing chain details: %v", err)
	}
}

func TestCertificateBasicConstraints(t *testing.T) {
	for _, test := range []struct {
		name              string
		requestCA         bool
		certificateCA     bool
		basicConstraints  bool
		unhandledCritical bool
		unknownUsage      bool
		valid             bool
		errorContains     string
	}{
		{name: "leaf without basic constraints", valid: true},
		{name: "leaf with basic constraints", basicConstraints: true, valid: true},
		{name: "unexpected CA", certificateCA: true, basicConstraints: true, errorContains: "expected CA:false, certificate CA:true"},
		{name: "CA request without basic constraints", requestCA: true, errorContains: "CA certificate must have valid Basic Constraints"},
		{name: "unsupported critical extension", unhandledCritical: true, errorContains: "1.2.3.4"},
		{name: "unknown extended usage", unknownUsage: true, errorContains: "1.2.3.4"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cr, key := testutil.Request(t, "constraints")
			cr.Spec.IsCA = test.requestCA
			template, err := pki.Template(cr, api.IssuerSpec{})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			parent := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}
			parentDER, err := x509.CreateCertificate(rand.Reader, parent, parent, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			parent, err = x509.ParseCertificate(parentDER)
			if err != nil {
				t.Fatal(err)
			}
			template.SerialNumber = big.NewInt(2)
			template.NotBefore, template.NotAfter = now.Add(-time.Minute), now.Add(30*time.Minute)
			template.IsCA, template.BasicConstraintsValid = test.certificateCA, test.basicConstraints
			if test.unhandledCritical {
				template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
					Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: asn1.NullBytes,
				})
			}
			if test.unknownUsage {
				usages, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}, {1, 2, 3, 4}})
				if err != nil {
					t.Fatal(err)
				}
				template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
					Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: usages,
				})
			}
			der, err := x509.CreateCertificate(rand.Reader, template, parent, template.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parentDER}))
			result, err := pki.Validate(cr, api.IssuerSpec{CABundle: ca}, cert, ca, now)
			if test.valid {
				if err != nil || !result.TrustVerified {
					t.Fatalf("expected trusted certificate, result=%+v err=%v", result, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.errorContains) {
				t.Fatalf("expected constraints error, got %v", err)
			}
		})
	}
}

func TestCertificateValidityWarning(t *testing.T) {
	cr, _ := testutil.Request(t, "validity-warning")
	cert, ca := testutil.Bundle(t, cr)
	for _, test := range []struct {
		name        string
		duration    time.Duration
		chain       string
		wantWarning bool
	}{
		{"within requested duration", time.Hour, ca, false},
		{"at tolerance boundary", 55 * time.Minute, ca, false},
		{"beyond tolerance", 55*time.Minute - time.Second, ca, true},
		{"warning without chain", 30 * time.Minute, "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := cr.DeepCopy()
			request.Spec.Duration = &metav1.Duration{Duration: test.duration}
			result, err := pki.Validate(request, api.IssuerSpec{}, cert, test.chain, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if (len(result.Warnings) != 0) != test.wantWarning {
				t.Fatalf("warnings=%v", result.Warnings)
			}
			if test.wantWarning && (len(result.Warnings) != 1 ||
				!strings.Contains(result.Warnings[0], "1h0m0s") ||
				!strings.Contains(result.Warnings[0], test.duration.String())) {
				t.Fatalf("missing validity details: %v", result.Warnings)
			}
		})
	}
	cr.Spec.Duration = &metav1.Duration{Duration: 30 * time.Minute}
	if _, err := pki.Validate(cr, api.IssuerSpec{}, cert, ca, time.Now().Add(2*time.Hour)); err == nil ||
		!strings.Contains(err.Error(), "not currently valid") {
		t.Fatalf("expired certificate must still be rejected: %v", err)
	}
}

func TestCertificateSANDiagnostic(t *testing.T) {
	cr, key := testutil.Request(t, "san-diagnostic")
	changed := cr.DeepCopy()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "app.example.com"}, DNSNames: []string{"other.example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	changed.Spec.Request = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	cert, ca := testutil.Bundle(t, changed)
	_, err = pki.Validate(cr, api.IssuerSpec{}, cert, ca, time.Now())
	if err == nil || !strings.Contains(err.Error(), `requested "dns:app.example.com"`) ||
		!strings.Contains(err.Error(), `certificate "dns:other.example.com"`) {
		t.Fatalf("missing SAN details: %v", err)
	}
}

func TestCertificatePublicKeyEncoding(t *testing.T) {
	cr, _ := testutil.Request(t, "key-encoding")
	cert, _ := testutil.Bundle(t, cr)
	block, _ := pem.Decode([]byte(cert))

	decode := func(der []byte) []asn1.RawValue {
		t.Helper()
		var fields []asn1.RawValue
		if rest, err := asn1.Unmarshal(der, &fields); err != nil || len(rest) != 0 {
			t.Fatalf("decode ASN.1: %v", err)
		}
		return fields
	}
	encode := func(fields []asn1.RawValue) asn1.RawValue {
		t.Helper()
		der, err := asn1.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	fields := decode(block.Bytes)
	tbs := decode(fields[0].FullBytes)
	spki := decode(tbs[6].FullBytes)
	algorithm := decode(spki[0].FullBytes)
	// Go tolerates a trailing field in AlgorithmIdentifier, but re-marshaling
	// the parsed public key omits it. Matching must not depend on those bytes.
	algorithm = append(algorithm, asn1.RawValue{FullBytes: asn1.NullBytes})
	spki[0] = encode(algorithm)
	tbs[6] = encode(spki)
	fields[0] = encode(tbs)
	block.Bytes = encode(fields).FullBytes

	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := x509.MarshalPKIXPublicKey(parsed.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(canonical, parsed.RawSubjectPublicKeyInfo) {
		t.Fatal("fixture must have a noncanonical public key encoding")
	}
	// No chain is supplied: this exercises request matching, not trust or
	// signature verification, since changing the TBS invalidates the signature.
	if _, err := pki.Validate(cr, api.IssuerSpec{}, string(pem.EncodeToMemory(block)), "", time.Now()); err != nil {
		t.Fatalf("rejected equivalent public key: %v", err)
	}
}
func TestCSRValidation(t *testing.T) {
	cr, _ := testutil.Request(t, "csr")
	bad := cr.DeepCopy()
	bad.Spec.Request[len(bad.Spec.Request)/2] ^= 1
	if _, err := pki.Template(bad, api.IssuerSpec{}); err == nil {
		t.Fatal("accepted invalid CSR signature")
	}
	bad = cr.DeepCopy()
	bad.Spec.Request = []byte("-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----")
	if _, err := pki.Template(bad, api.IssuerSpec{}); err == nil {
		t.Fatal("accepted private key as CSR")
	}
	for _, domain := range []string{"*.*.example.com", "foo.*.example.com", "*", "Example.com", "bad..com", "-bad.com"} {
		if err := pki.ValidatePolicy(api.IssuerSpec{DNSNames: []string{domain}}); err == nil {
			t.Fatalf("accepted domain %q", domain)
		}
	}
}

func TestRequestDNSNamesOnValidationFailure(t *testing.T) {
	cr, _ := testutil.Request(t, "invalid-policy")
	if _, err := pki.Template(cr, api.IssuerSpec{DNSNames: []string{"*.Bad.example"}}); err == nil {
		t.Fatal("accepted invalid policy")
	}
	names, err := pki.RequestDNSNames(cr)
	if err != nil || len(names) != 1 || names[0] != "app.example.com" {
		t.Fatalf("names=%v err=%v", names, err)
	}
	cr.Spec.Request = []byte("invalid")
	if _, err := pki.RequestDNSNames(cr); err == nil {
		t.Fatal("accepted malformed CSR")
	}
}
