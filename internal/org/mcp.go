package org

import (
	"context"

	"leblanc.io/lotor/internal/audit"
	"leblanc.io/lotor/internal/db"
	"leblanc.io/lotor/internal/db/crossorg"
	"leblanc.io/lotor/internal/tenant"
)

// SetMCPEnabled ouvre ou ferme l'organisation aux agents IA par le serveur MCP (T29, ADR
// 0066). Le changement est journalisé et vaut dès la requête suivante ; les jetons existants
// ne sont pas révoqués. Sans changement, rien n'est écrit.
func (s *Service) SetMCPEnabled(ctx context.Context, actor audit.Actor, org tenant.OrgID, enabled bool) error {
	err := s.pool.InOrg(ctx, org, func(tx *db.OrgTx) error {
		o, err := getOrg(ctx, tx, true)
		if err != nil || o.MCPEnabled == enabled {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organizations SET mcp_enabled = $1`, enabled); err != nil {
			return err
		}
		action := audit.OrgMCPDisabled
		if enabled {
			action = audit.OrgMCPEnabled
		}
		ev := orgEvent(action, o, nil)
		if err := audit.RecordOrg(ctx, tx, actor, ev); err != nil {
			return err
		}
		return audit.RecordInstance(ctx, tx, actor, ev)
	})
	return wrap("activation du serveur MCP", err)
}

// MCPOrgs renvoie, parmi les organisations orgs d'un compte, celles où MCP est activé.
func (s *Service) MCPOrgs(ctx context.Context, orgs []crossorg.OrgRef) ([]crossorg.OrgRef, error) {
	var out []crossorg.OrgRef
	for _, ref := range orgs {
		o, err := s.Get(ctx, ref.Org)
		if err != nil {
			return nil, err
		}
		if o.MCPEnabled {
			out = append(out, ref)
		}
	}
	return out, nil
}
