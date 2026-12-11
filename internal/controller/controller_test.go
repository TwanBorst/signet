package controller_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	api "github.com/TwanBorst/signet/api/v1alpha1"
	"github.com/TwanBorst/signet/internal/controller"
	"github.com/TwanBorst/signet/internal/store"
	"github.com/TwanBorst/signet/internal/testutil"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/issuer-lib/controllers/signer"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func setup(t *testing.T, cr *cmapi.CertificateRequest) (*controller.Controller, *api.SignetIssuer) {
	t.Helper()
	scheme := runtime.NewScheme()
	cmapi.AddToScheme(scheme)
	api.AddToScheme(scheme)
	i := &api.SignetIssuer{ObjectMeta: metav1.ObjectMeta{Name: "manual", Namespace: "test", UID: "issuer-uid"}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&cmapi.CertificateRequest{}).WithObjects(cr, i).Build()
	return &controller.Controller{Store: testutil.DB(t), Client: cl, Reader: cl, Scope: controller.Scope{Mode: "namespace", Namespace: "test"}}, i
}
func TestApprovalManualIssuanceRestartDeletion(t *testing.T) {
	ctx := context.Background()
	cr, _ := testutil.Request(t, "manual")
	cr.Spec.Duration = &metav1.Duration{Duration: 30 * time.Minute}
	c, i := setup(t, cr)
	key := types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}
	if _, err := c.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	var approved cmapi.CertificateRequest
	if err := c.Reader.Get(ctx, key, &approved); err != nil {
		t.Fatal(err)
	}
	if !controller.Approved(&approved) {
		t.Fatal("request was not approved")
	}
	obj := signer.CertificateRequestObjectFromCertificateRequest(&approved)
	_, err := c.Sign(ctx, obj, i)
	var wait signer.PendingError
	if !errors.As(err, &wait) {
		t.Fatalf("year-old wait is not PendingError: %v", err)
	}
	cert, ca := testutil.Bundle(t, &approved)
	_, err = c.Store.Mutate(ctx, string(cr.UID), "operator@example.com", "upload", 1, func(r *store.Request) error { r.State = "uploaded"; r.Certificate = cert; r.Chain = ca; return nil })
	if err != nil {
		t.Fatal(err)
	}
	// Recreated controller uses only durable state; private keys are never passed.
	restarted := &controller.Controller{Store: c.Store, Client: c.Client, Reader: c.Reader, Scope: c.Scope}
	bundle, err := restarted.Sign(ctx, obj, i)
	if err != nil || len(bundle.ChainPEM) == 0 {
		t.Fatalf("restart delivery err=%v", err)
	}
	r, err := c.Store.Get(ctx, string(cr.UID))
	if err != nil || r.State != "uploaded" {
		t.Fatal("claimed issuance before Kubernetes confirmation")
	}
	approved.Status.Conditions = append(approved.Status.Conditions, cmapi.CertificateRequestCondition{Type: cmapi.CertificateRequestConditionReady, Status: cmmeta.ConditionTrue, Reason: "Issued", LastTransitionTime: &metav1.Time{Time: time.Now()}})
	if err := c.Client.Status().Update(ctx, &approved); err != nil {
		t.Fatal(err)
	}
	if err := c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	r, _ = c.Store.Get(ctx, string(cr.UID))
	if r.State != "issued" {
		t.Fatalf("state=%s", r.State)
	}
	if err := c.Client.Delete(ctx, &approved); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Store.Access(ctx, string(cr.UID), "operator@example.com", "Historic download"); err != nil {
		t.Fatal("history lost after deletion", err)
	}
}
func TestScopeDenialAndUnavailableAudit(t *testing.T) {
	ctx := context.Background()
	cr, _ := testutil.Request(t, "scoped")
	c, i := setup(t, cr)
	for _, change := range []func(*cmapi.CertificateRequest){
		func(r *cmapi.CertificateRequest) { r.Spec.IssuerRef.Group = "other" },
		func(r *cmapi.CertificateRequest) { r.Spec.IssuerRef.Kind = "" },
		func(r *cmapi.CertificateRequest) { r.Spec.IssuerRef.Kind = "SignetClusterIssuer" },
		func(r *cmapi.CertificateRequest) { r.Namespace = "other" },
	} {
		copy := cr.DeepCopy()
		change(copy)
		if c.Matches(copy) {
			t.Fatal("matched unmanaged issuer")
		}

	}
	cr.Status.Conditions = []cmapi.CertificateRequestCondition{{Type: cmapi.CertificateRequestConditionApproved, Status: cmmeta.ConditionTrue}, {Type: cmapi.CertificateRequestConditionDenied, Status: cmmeta.ConditionTrue}}
	if controller.Approved(cr) {
		t.Fatal("approved a denied request")
	}
	testutil.Ensure(t, c.Store, cr, api.IssuerSpec{}, "issuer-uid")
	_, err := c.Store.Mutate(ctx, string(cr.UID), "operator@example.com", "deny", 1, func(r *store.Request) error { r.State = "denied"; r.Reason = "Unneeded"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Sign(ctx, signer.CertificateRequestObjectFromCertificateRequest(cr), i)
	var permanent signer.PermanentError
	if !errors.As(err, &permanent) {
		t.Fatalf("denial err=%v", err)
	}
	if _, err := c.Store.Pool.Exec(ctx, "ALTER TABLE audit RENAME TO audit_unavailable"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Sign(ctx, signer.CertificateRequestObjectFromCertificateRequest(cr), i)
	var wait signer.PendingError
	if !errors.As(err, &wait) {
		t.Fatalf("audit outage must remain Pending: %v", err)
	}
}

func TestRejectedRequestRetainsDNSNames(t *testing.T) {
	ctx := context.Background()
	cr, _ := testutil.Request(t, "rejected-dns")
	c, issuer := setup(t, cr)
	issuer.Spec.DNSNames = []string{"*.Bad.example"}
	if err := c.Client.Update(ctx, issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}}); err != nil {
		t.Fatal(err)
	}
	request, err := c.Store.Get(ctx, string(cr.UID))
	if err != nil {
		t.Fatal(err)
	}
	if request.State != "failed" || len(request.DNSNames) != 1 || request.DNSNames[0] != "app.example.com" {
		t.Fatalf("rejected request: %+v", request)
	}
}

func TestSignAfterIssuerPolicyChange(t *testing.T) {
	for _, tt := range []struct {
		name         string
		dnsNames     []string
		caBundle     string
		issuerUID    types.UID
		changeCSR    bool
		invalidCert  bool
		wantFailed   bool
		wantWarnings []string
	}{
		{name: "reordered allowlist", dnsNames: []string{"internal.example", "example.com"}, issuerUID: "issuer-uid"},
		{name: "changed allowlist", dnsNames: []string{"internal.example", "other.example"}, issuerUID: "issuer-uid", wantWarnings: []string{"Issuer policy changed"}},
		{name: "removed allowlist entry", dnsNames: []string{"internal.example"}, issuerUID: "issuer-uid", wantWarnings: []string{"Issuer policy changed"}},
		{name: "changed CA bundle", dnsNames: []string{"example.com", "internal.example"}, caBundle: "changed", issuerUID: "issuer-uid", wantWarnings: []string{"Issuer policy changed"}},
		{name: "recreated issuer", dnsNames: []string{"example.com", "internal.example"}, issuerUID: "new-issuer-uid", wantWarnings: []string{"Issuer was replaced"}},
		{name: "replacement and policy change", dnsNames: []string{"other.example"}, issuerUID: "new-issuer-uid", wantWarnings: []string{"Issuer was replaced", "Issuer policy changed"}},
		{name: "changed request", dnsNames: []string{"example.com", "internal.example"}, issuerUID: "issuer-uid", changeCSR: true, wantFailed: true},
		{name: "invalid certificate after policy change", dnsNames: []string{"other.example"}, issuerUID: "issuer-uid", invalidCert: true, wantFailed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			cr, _ := testutil.Request(t, "policy-change")
			c, issuer := setup(t, cr)
			issuer.Spec.DNSNames = []string{"example.com", "internal.example"}
			if err := c.Client.Update(ctx, issuer); err != nil {
				t.Fatal(err)
			}
			key := types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}
			if _, err := c.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatal(err)
			}
			var approved cmapi.CertificateRequest
			if err := c.Reader.Get(ctx, key, &approved); err != nil {
				t.Fatal(err)
			}
			cert, ca := testutil.Bundle(t, &approved)
			if tt.invalidCert {
				cert = "invalid certificate"
			}
			if _, err := c.Store.Mutate(ctx, string(cr.UID), "operator@example.com", "upload", 1, func(r *store.Request) error {
				r.State, r.Certificate, r.Chain = "uploaded", cert, ca
				r.Warnings = []string{"existing upload warning"}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			if tt.changeCSR {
				approved.Spec.IsCA = true
				if err := c.Client.Update(ctx, &approved); err != nil {
					t.Fatal(err)
				}
			}
			issuer.Spec.DNSNames = tt.dnsNames
			issuer.Spec.CABundle = tt.caBundle
			issuer.UID = tt.issuerUID
			bundle, err := c.Sign(ctx, signer.CertificateRequestObjectFromCertificateRequest(&approved), issuer)
			if tt.wantFailed {
				var permanent signer.PermanentError
				if !errors.As(err, &permanent) {
					t.Fatalf("expected permanent error, got %v", err)
				}
				stored, getErr := c.Store.Get(ctx, string(cr.UID))
				if getErr != nil || stored.State != "failed" {
					t.Fatalf("expected failed state, got %q, err=%v", stored.State, getErr)
				}
			} else {
				if err != nil || len(bundle.ChainPEM) == 0 {
					t.Fatalf("expected certificate delivery, got err=%v", err)
				}
				if _, err := c.Sign(ctx, signer.CertificateRequestObjectFromCertificateRequest(&approved), issuer); err != nil {
					t.Fatalf("repeated delivery failed: %v", err)
				}
				stored, getErr := c.Store.Get(ctx, string(cr.UID))
				if getErr != nil || stored.State != "uploaded" || len(stored.Warnings) != 1+len(tt.wantWarnings) || stored.Warnings[0] != "existing upload warning" {
					t.Fatalf("unexpected stored request: %+v, err=%v", stored, getErr)
				}
				for n, want := range tt.wantWarnings {
					if !strings.Contains(stored.Warnings[n+1], want) || !strings.Contains(stored.Warnings[n+1], "original issuer policy") {
						t.Fatalf("unexpected warning: %q", stored.Warnings[n+1])
					}
				}
				audits, err := c.Store.Audits(ctx, string(cr.UID))
				if err != nil {
					t.Fatal(err)
				}
				var warningAudits int
				for _, audit := range audits {
					if audit.Action == "issuance.warning" {
						warningAudits++
					}
				}
				if warningAudits != len(tt.wantWarnings) {
					t.Fatalf("got %d warning audits, want %d", warningAudits, len(tt.wantWarnings))
				}
			}
		})
	}
}
