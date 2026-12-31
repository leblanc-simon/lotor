//go:build integration

package account_test

import (
	"context"
	"strings"
	"testing"

	"leblanc.io/lotor/internal/account"
	"leblanc.io/lotor/internal/audit"
	"leblanc.io/lotor/internal/org"
	"leblanc.io/lotor/internal/tenant"
)

// TestMCPTokenIsAnotherKind : un jeton MCP porte son organisation, partage la borne et la
// révocation des jetons personnels, et aucune des deux natures ne passe pour l'autre, même
// en récrivant le préfixe du jeton.
func TestMCPTokenIsAnotherKind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb, s := setup(t)
	u, _, err := s.Create(ctx, audit.System, "mcp@example.org", false)
	if err != nil {
		t.Fatal(err)
	}
	ready(t, tdb, u.ID)
	o, err := org.NewService(tdb.App).Create(ctx, audit.System, "org-a", "Org A", "fr", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateMCPToken(ctx, audit.System, u.ID, tenant.OrgID{}, "agent", 30); err == nil {
		t.Fatal("jeton MCP sans organisation accepté")
	}
	tok, issued, err := s.CreateMCPToken(ctx, audit.System, u.ID, o.ID, "agent", 30)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issued.Plaintext, "lotor_mcp_") || !strings.HasPrefix(tok.Prefix(), "lotor_mcp_") || tok.Org != o.ID {
		t.Fatalf("jeton : %+v", tok)
	}
	p, err := s.AuthenticateMCPToken(ctx, issued.Plaintext)
	if err != nil || p.UserID != u.ID || p.Org != o.ID || p.RateKey() != "mcp:"+tok.PublicID {
		t.Fatalf("authentification : %+v, %v", p, err)
	}
	_, pat, err := s.CreatePersonalToken(ctx, audit.System, u.ID, "ci", 30)
	if err != nil {
		t.Fatal(err)
	}
	asPAT := strings.Replace(issued.Plaintext, "lotor_mcp_", "lotor_pat_", 1)
	asMCP := strings.Replace(pat.Plaintext, "lotor_pat_", "lotor_mcp_", 1)
	for _, raw := range []string{issued.Plaintext, asPAT} {
		if _, err := s.AuthenticateToken(ctx, raw); tokenKey(err) != account.KeyTokenInvalid {
			t.Errorf("jeton MCP pris pour un jeton personnel : %v", err)
		}
	}
	for _, raw := range []string{pat.Plaintext, asMCP} {
		if _, err := s.AuthenticateMCPToken(ctx, raw); tokenKey(err) != account.KeyTokenInvalid {
			t.Errorf("jeton personnel pris pour un jeton MCP : %v", err)
		}
	}
	// La base elle-même refuse un jeton MCP sans organisation, et un jeton personnel lié à une.
	for _, set := range []string{`kind = 'mcp', org_id = NULL`, `kind = 'pat', org_id = '` + o.ID.String() + `'`} {
		if _, err := tdb.App.DB().ExecContext(ctx, `UPDATE personal_access_tokens SET `+set+` WHERE id = $1`, tok.ID); err == nil {
			t.Errorf("contrainte absente : %s", set)
		}
	}
	// Expiré : refusé dès la requête suivante.
	if _, err := tdb.App.DB().ExecContext(ctx, `UPDATE personal_access_tokens SET created_at = now() - interval '2 days',
		expires_at = now() - interval '1 day' WHERE id = $1`, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateMCPToken(ctx, issued.Plaintext); tokenKey(err) != account.KeyTokenExpired {
		t.Errorf("jeton expiré : %v", err)
	}
	list, err := s.PersonalTokens(ctx, u.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("liste : %+v, %v", list, err)
	}
	if err := s.RevokePersonalToken(ctx, audit.System, u.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateMCPToken(ctx, issued.Plaintext); tokenKey(err) != account.KeyTokenRevoked {
		t.Errorf("jeton révoqué : %v", err)
	}
}
