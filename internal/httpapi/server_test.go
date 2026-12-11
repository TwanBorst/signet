package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	api "github.com/TwanBorst/signet/api/v1alpha1"
	"github.com/TwanBorst/signet/internal/httpapi"
	"github.com/TwanBorst/signet/internal/store"
	"github.com/TwanBorst/signet/internal/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestIdentityInjection(t *testing.T) {
	for _, values := range [][]string{
		nil, {""}, {"a@example.com", "b@example.com"}, {"a@example.com,b@example.com"},
		{"Person <a@example.com>"}, {" a@example.com"}, {"a@example.com "}, {"a@example.com\nInjected: yes"}, {"user"}, {"a@@example.com"}, {"a@example.com;admin"},
	} {
		h := http.Header{"X-Auth-Request-Email": values}
		if actor, err := httpapi.Identity(h, "x-auth-request-email"); err == nil {
			t.Fatalf("accepted %q as %s", values, actor)
		}
	}
	if actor, err := httpapi.Identity(http.Header{"X-Identity": []string{"operator@example.com"}}, "X-Identity"); err != nil || actor != "operator@example.com" {
		t.Fatalf("custom header: %s %v", actor, err)
	}
}

func TestNamespaceScopeFiltersHistoryAndActions(t *testing.T) {
	db := testutil.DB(t)
	for _, tc := range []struct{ uid, namespace, kind string }{
		{"local", "team-a", "SignetIssuer"},
		{"remote", "team-b", "SignetIssuer"},
		{"cluster", "team-a", "SignetClusterIssuer"},
	} {
		cr, _ := testutil.Request(t, tc.uid)
		cr.Namespace, cr.Spec.IssuerRef.Kind = tc.namespace, tc.kind
		testutil.Ensure(t, db, cr, api.IssuerSpec{}, "issuer-uid")
	}
	h := &httpapi.Server{Store: db, Namespace: "team-a", AuthHeader: "x-auth-request-email",
		Origins: []string{"https://signet.example.com"}, Live: func(context.Context, store.Request) error {
			t.Fatal("out-of-scope mutation reached live validation")
			return nil
		}}
	send := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(`{"version":1,"reason":"Not needed"}`))
		r.Header.Set("x-auth-request-email", "operator@example.com")
		r.Header.Set("Origin", "https://signet.example.com")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Signet-CSRF", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := send("GET", "/api/requests")
	var requests []store.Request
	if err := json.Unmarshal(w.Body.Bytes(), &requests); err != nil || w.Code != 200 || len(requests) != 1 || requests[0].UID != "local" {
		t.Fatalf("namespace list: %d %s err=%v", w.Code, w.Body, err)
	}
	if w := send("GET", "/api/requests/local/csr"); w.Code != 200 {
		t.Fatalf("in-scope history unavailable: %d %s", w.Code, w.Body)
	}
	for _, uid := range []string{"remote", "cluster"} {
		for _, suffix := range []string{"", "/audit", "/csr"} {
			if w := send("GET", "/api/requests/"+uid+suffix); w.Code != 404 {
				t.Fatalf("exposed %s%s: %d", uid, suffix, w.Code)
			}
		}
		for _, action := range []string{"upload", "deny", "cancel"} {
			if w := send("POST", "/api/requests/"+uid+"/"+action); w.Code != 404 {
				t.Fatalf("allowed %s for %s: %d", action, uid, w.Code)
			}
		}
	}
}

func TestAPIWorkflowAuditAndCSRF(t *testing.T) {
	s := testutil.DB(t)
	cr, _ := testutil.Request(t, "api")
	cr.Spec.Duration = &metav1.Duration{Duration: 30 * time.Minute}
	testutil.Ensure(t, s, cr, api.IssuerSpec{}, "issuer-uid")
	h := &httpapi.Server{Store: s, AuthHeader: "x-auth-request-email", Origins: []string{"https://signet.example.com", "https://signet.example.org"}, UI: http.NotFoundHandler(), Live: func(context.Context, store.Request) error { return nil }}
	send := func(method, path string, body any, origin, actor string) *httptest.ResponseRecorder {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		if actor != "" {
			req.Header.Set("x-auth-request-email", actor)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Signet-CSRF", "1")
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := send("GET", "/api/me", nil, "", ""); w.Code != 401 {
		t.Fatalf("missing auth %d", w.Code)
	}
	for _, path := range []string{"/api/me", "/api/requests", "/api/requests/api", "/api/requests/api/audit", "/api/requests/api/csr"} {
		if w := send("GET", path, nil, "", "operator@example.com"); w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := send("GET", "/api/requests/api", nil, "", "operator@example.com"); bytes.Contains(w.Body.Bytes(), []byte("CERTIFICATE REQUEST")) {
		t.Fatal("details exposed unaudited CSR")
	}
	for _, origin := range []string{"", "null", "https://attacker.example", "http://signet.example.com", "https://signet.example.org.attacker.example", "https://signet.example.org/", "https://signet.example.org:444", "https://signet.example.com, https://signet.example.org"} {
		if w := send("POST", "/api/requests/api/cancel", map[string]any{"version": 1, "reason": "No longer needed"}, origin, "operator@example.com"); w.Code != 403 {
			t.Fatalf("CSRF origin %q: %d", origin, w.Code)
		}
	}
	for _, headers := range []http.Header{
		{"Origin": {"https://signet.example.com", "https://signet.example.org"}, "X-Signet-Csrf": {"1"}},
		{"Origin": {"https://signet.example.org"}},
		{"Origin": {"https://signet.example.org"}, "X-Signet-Csrf": {"1", "1"}},
	} {
		req := httptest.NewRequest("POST", "/api/requests/api/cancel", bytes.NewBufferString(`{"version":1,"reason":"No longer needed"}`))
		req.Header = headers
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Auth-Request-Email", "operator@example.com")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatalf("ambiguous origin or missing/duplicate CSRF header: %d", w.Code)
		}
	}
	if w := send("POST", "/api/requests/api/cancel", map[string]any{"version": 1, "reason": ""}, "https://signet.example.com", "operator@example.com"); w.Code != 400 {
		t.Fatalf("reason %d", w.Code)
	}
	cert, ca := testutil.Bundle(t, cr)
	other, _ := testutil.Request(t, "other")
	otherCert, _ := testutil.Bundle(t, other)
	if w := send("POST", "/api/requests/api/upload", map[string]any{"version": 1, "certificate": otherCert}, "https://signet.example.org", "operator@example.com"); w.Code != 400 ||
		!strings.Contains(w.Body.String(), "check that the first certificate is the leaf") {
		t.Fatalf("upload diagnostic %d %s", w.Code, w.Body)
	}
	w := send("POST", "/api/requests/api/upload", map[string]any{"version": 1, "certificate": cert, "chain": ca}, "https://signet.example.org", "operator@example.com")
	var uploaded store.Request
	if err := json.Unmarshal(w.Body.Bytes(), &uploaded); err != nil || w.Code != 200 ||
		uploaded.State != "uploaded" || len(uploaded.Warnings) != 1 ||
		!strings.Contains(uploaded.Warnings[0], "exceeds the requested duration") {
		t.Fatalf("upload %d %s err=%v", w.Code, w.Body, err)
	}
	stored, err := s.Get(context.Background(), "api")
	if err != nil || len(stored.Warnings) != 1 || stored.Warnings[0] != uploaded.Warnings[0] {
		t.Fatalf("warning was not persisted: %+v err=%v", stored, err)
	}
	if w := send("POST", "/api/requests/api/deny", map[string]any{"version": 1, "reason": "Late denial"}, "https://signet.example.com", "operator@example.com"); w.Code != 409 {
		t.Fatalf("race %d", w.Code)
	}
	audits, err := s.Audits(context.Background(), "api")
	if err != nil {
		t.Fatal(err)
	}
	access, failed := 0, 0
	diagnosticAudited := false
	warningAudited := false
	for _, a := range audits {
		if a.Action == "csr.access" {
			access++
		}
		if a.Outcome == "failure" {
			failed++
		}
		if a.Action == "upload" && strings.Contains(a.Detail, "check that the first certificate is the leaf") {
			diagnosticAudited = true
		}
		if a.Action == "upload" && a.Outcome == "success" && strings.Contains(a.Detail, "exceeds the requested duration") {
			warningAudited = true
		}
	}
	if access < 3 || failed < 2 {
		t.Fatalf("audit accesses=%d failures=%d", access, failed)
	}
	if !diagnosticAudited {
		t.Fatal("upload diagnostic was not retained in audit history")
	}
	if !warningAudited {
		t.Fatal("validity warning was not retained in audit history")
	}
	if _, err := s.Pool.Exec(context.Background(), "ALTER TABLE audit RENAME TO audit_unavailable"); err != nil {
		t.Fatal(err)
	}
	if w := send("GET", "/api/requests/api/csr", nil, "", "operator@example.com"); w.Code != 503 || bytes.Contains(w.Body.Bytes(), []byte("CERTIFICATE REQUEST")) {
		t.Fatal("released CSR during outage")
	}
}
