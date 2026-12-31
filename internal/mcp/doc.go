// Package mcp sert aux agents IA, par le Model Context Protocol, un accès en lecture seule
// aux vulnérabilités d'une organisation (T29, ADR 0066) :
//
//	r.Group(func(r chi.Router) { err = mcp.Mount(r, mcp.Options{…}) }) // POST /api/v1/orgs/{org}/mcp
//
// # Garde
//
// Chaque requête repasse toute la chaîne, puisque le serveur est sans session : jeton
// lotor_mcp_ (api.NewGuard : validité, limite par jeton, accès du compte, organisation du
// jeton), organisation activée, origine, corps borné et sans lot JSON-RPC, puis le SDK. Un
// outil lit l'accès du compte dans le contexte (tenant.AccessFrom) et ne voit donc que les
// projets de ses équipes.
//
// # Outils
//
// Un outil est une fonction de toolset, enregistrée par addTool avec sa description en
// anglais et une entrée mcp.tool.<nom> dans les traductions (titre). addTool ajoute ce qui
// est commun : délai, reprise sur panique, borne de taille, erreurs traduites, journal et
// métriques, sans jamais journaliser les arguments ni les réponses.
//
// Règles des outils :
//
//   - résoudre d'abord le projet par toolset.project : les lectures de finding et de triage
//     par projet ne connaissent pas la visibilité du compte ;
//   - lire seulement ;
//   - signaler toute troncature (truncated, next_cursor, *_count) : un agent prend une liste
//     coupée pour une liste complète ;
//   - ne pas confondre « aucun constat » et « jamais analysé » ;
//   - couper les textes libres (cut) : ils viennent de tiers, l'agent les reçoit comme des
//     valeurs, jamais mêlés à un texte du serveur ;
//   - ajouter le cas d'isolement de l'outil aux tests d'intégration de internal/web, qui
//     échouent sinon.
//
// Le SDK n'est importé que par ce paquet (internal/archtest). mcptest donne aux tests un
// client du protocole.
package mcp
