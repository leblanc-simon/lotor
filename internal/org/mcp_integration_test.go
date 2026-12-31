//go:build integration

package org_test

import (
	"context"
	"testing"

	"leblanc.io/lotor/internal/audit"
	"leblanc.io/lotor/internal/db/crossorg"
)

// TestSetMCPEnabled : désactivé à la création, journalisé dans l'organisation et l'instance,
// une seule fois par changement réel.
func TestSetMCPEnabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := setup(t)
	u := f.user(t, "admin@example.org")
	o, err := f.orgs.Create(ctx, audit.System, "org-a", "Org A", "fr", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if o.MCPEnabled {
		t.Fatal("MCP activé par défaut")
	}
	refs, err := crossorg.UserOrgs(ctx, f.tdb.App.DB(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{true, true, false} {
		if err := f.orgs.SetMCPEnabled(ctx, audit.System, o.ID, enabled); err != nil {
			t.Fatal(err)
		}
		got, err := f.orgs.Get(ctx, o.ID)
		if err != nil || got.MCPEnabled != enabled {
			t.Fatalf("réglage : %v, %v", got.MCPEnabled, err)
		}
		open, err := f.orgs.MCPOrgs(ctx, refs)
		if err != nil || (len(open) == 1) != enabled {
			t.Fatalf("organisations ouvertes : %v, %v", open, err)
		}
	}
	var n int
	if err := f.tdb.App.DB().QueryRowContext(ctx, `SELECT count(*) FROM instance_audit_events WHERE action LIKE 'org.mcp_%'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("événements d'instance : %d, %v", n, err)
	}
}
