package store_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	api "github.com/TwanBorst/signet/api/v1alpha1"
	"github.com/TwanBorst/signet/internal/store"
	"github.com/TwanBorst/signet/internal/testutil"
)

func TestMigrationsRacesAndAuditOutage(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	if _, err := s.Pool.Exec(ctx, "DROP TABLE audit, requests, signet_schema"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.Migrate(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	cr, _ := testutil.Request(t, "immutable")
	for range 8 {
		wg.Go(func() { testutil.Ensure(t, s, cr, api.IssuerSpec{}, "issuer-uid") })
	}
	wg.Wait()
	var count int
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM requests").Scan(&count); err != nil || count != 1 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	var successes atomic.Int32
	for range 8 {
		wg.Go(func() {
			_, err := s.Mutate(ctx, string(cr.UID), "operator@example.com", "cancel", 1, func(r *store.Request) error { r.State = "cancelled"; r.Reason = "No longer needed"; return nil })
			if err == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("racing decisions succeeded %d times", successes.Load())
	}
	if matches, err := s.List(ctx, "operator@example.com", "", "", ""); err != nil || len(matches) != 1 {
		t.Fatalf("audit actor search matches=%d err=%v", len(matches), err)
	}
	audits, err := s.Audits(ctx, string(cr.UID))
	if err != nil || len(audits) != 11 {
		t.Fatalf("audit count=%d err=%v", len(audits), err)
	}
	if _, err := s.Pool.Exec(ctx, "ALTER TABLE audit RENAME TO audit_unavailable"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Access(ctx, string(cr.UID), "operator@example.com", "Download"); err == nil {
		t.Fatal("CSR released without durable audit")
	}
	if _, err := s.Mutate(ctx, string(cr.UID), "operator@example.com", "upload", 2, func(r *store.Request) error { r.State = "uploaded"; return nil }); err == nil {
		t.Fatal("changed state without audit")
	}
	r, err := s.Get(ctx, string(cr.UID))
	if err != nil || r.State != "cancelled" {
		t.Fatalf("state=%s err=%v", r.State, err)
	}
	if _, err := s.Pool.Exec(ctx, "ALTER TABLE audit_unavailable RENAME TO audit"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Access(ctx, string(cr.UID), "operator@example.com", "Download"); err != nil {
		t.Fatal(err)
	}
	changed := cr.DeepCopy()
	changed.Spec.IsCA = true
	if err := s.Ensure(ctx, store.Request{UID: string(cr.UID)}, store.Snapshot{Request: *changed}); err == nil {
		t.Fatal("accepted changed UID spec")
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE signet_schema SET checksum='changed'"); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "verify checksum for migration 001_initial.sql: checksum mismatch") {
		t.Fatalf("expected migration checksum error, got %v", err)
	}
	if _, err := s.Pool.Exec(ctx, "INSERT INTO signet_schema VALUES (2,'future')"); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "validate schema version: database schema version 2 is newer") {
		t.Fatalf("expected newer schema version error, got %v", err)
	}
	if _, err := s.Pool.Exec(ctx, "ALTER TABLE signet_schema RENAME COLUMN version TO old_version"); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err == nil || err.Error() != "read schema version from signet_schema: PostgreSQL error (SQLSTATE 42703)" {
		t.Fatalf("expected schema version read error with SQLSTATE, got %v", err)
	}
}

func TestIssuanceWarningsAreAtomicAndDeduplicated(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	cr, _ := testutil.Request(t, "issuance-warning")
	testutil.Ensure(t, s, cr, api.IssuerSpec{}, "issuer-uid")
	if _, err := s.Mutate(ctx, string(cr.UID), "operator", "upload", 1, func(r *store.Request) error {
		r.State = "uploaded"
		r.Warnings = []string{"existing"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.RecordIssuanceWarnings(ctx, string(cr.UID), []string{"issuer changed"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	r, err := s.Get(ctx, string(cr.UID))
	if err != nil || len(r.Warnings) != 2 || r.Warnings[0] != "existing" || r.Warnings[1] != "issuer changed" {
		t.Fatalf("unexpected warnings: %+v, err=%v", r.Warnings, err)
	}
	audits, err := s.Audits(ctx, string(cr.UID))
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, audit := range audits {
		if audit.Action == "issuance.warning" && audit.Detail == "issuer changed" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one warning audit, got %d", count)
	}
	if _, err := s.Pool.Exec(ctx, "ALTER TABLE audit RENAME TO audit_unavailable"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIssuanceWarnings(ctx, string(cr.UID), []string{"another warning"}); err == nil {
		t.Fatal("warning persisted without its audit")
	}
	after, err := s.Get(ctx, string(cr.UID))
	if err != nil || len(after.Warnings) != 2 || after.Version != r.Version {
		t.Fatalf("failed audit changed request: %+v, err=%v", after, err)
	}
}
