-- Serveur MCP (T29, ADR 0066) : jetons « mcp » liés à une organisation et activation par
-- organisation.

-- personal_access_tokens reste une table globale, sans RLS : org_id désigne une organisation
-- (comme account_settings.default_org_id) sans rien contenir d'elle. Renseignée pour un
-- jeton « mcp » et lui seul ; c'est la garde qui compare le jeton à l'organisation demandée.
ALTER TABLE personal_access_tokens
    ADD COLUMN kind   text NOT NULL DEFAULT 'pat' CHECK (kind IN ('pat', 'mcp')),
    ADD COLUMN org_id uuid REFERENCES organizations (id) ON DELETE CASCADE,
    ADD CONSTRAINT personal_access_tokens_org CHECK ((kind = 'mcp') = (org_id IS NOT NULL));
CREATE INDEX personal_access_tokens_org_idx ON personal_access_tokens (org_id) WHERE org_id IS NOT NULL;

-- Désactivé par défaut : les données lues par un agent IA peuvent partir chez un
-- fournisseur de modèle externe, un administrateur de l'organisation en décide.
ALTER TABLE organizations
    ADD COLUMN mcp_enabled boolean NOT NULL DEFAULT false;
