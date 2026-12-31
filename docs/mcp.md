# Serveur MCP : donner un accès aux agents IA

`lotor-server` peut servir les vulnérabilités d'une organisation à un agent IA (Claude Code ou
tout client du [Model Context Protocol](https://modelcontextprotocol.io) en HTTP). L'agent
répond alors à « que dois-je mettre à jour dans ce dépôt ? » ou « qui utilise log4j ? » à
partir des données de lotor. Il **lit seulement** : aucun outil ne modifie quoi que ce soit.

Décisions : [ADR 0066](adr/0066-serveur-mcp.md).

> **Les données lues peuvent quitter votre infrastructure.** Un agent transmet ce qu'il lit au
> fournisseur de son modèle : constats, noms de projets et d'hôtes, chemins, commentaires de
> triage. lotor ne maîtrise pas cet usage. L'accès est donc fermé par défaut, à deux niveaux.

## Ouvrir l'accès

1. **Exploitant de l'instance** : `mcp.enabled: true` (`LOTOR_MCP_ENABLED=true`), puis
   redémarrer. Renseigner aussi `web.public_url` : les réponses portent alors le lien de chaque
   écran, et la commande de connexion est affichée à la création d'un jeton.
2. **Administrateur de l'organisation** : Paramètres → « Accès des agents IA (MCP) ». Le
   changement figure au journal d'audit. Désactiver coupe l'accès à la requête suivante, sans
   révoquer les jetons.
3. **Chaque utilisateur** : Mon compte → Jetons d'accès, portée « Agent IA (MCP) » de
   l'organisation. Le jeton (`lotor_mcp_…`) n'est montré qu'une fois.

## Connecter Claude Code

```bash
claude mcp add --transport http lotor https://sbom.example.org/api/v1/orgs/mon-org/mcp --header "Authorization: Bearer lotor_mcp_…"
```

`claude mcp list` vérifie la connexion. Tout autre client convient s'il parle MCP en HTTP
(« streamable HTTP ») et accepte un en-tête `Authorization` ; ceux qui exigent OAuth ne sont pas
pris en charge. Ne pas ranger le jeton dans un fichier versionné.

## Ce que l'agent voit

Exactement ce que voit le titulaire du jeton, dans **une** organisation : les projets de ses
équipes, ou tous pour un administrateur de l'organisation. Droits et appartenance sont relus à
chaque requête. Le jeton n'ouvre aucune autre route de l'API, et un jeton personnel
(`lotor_pat_…`) n'ouvre pas le serveur MCP.

| Outil | Usage |
| --- | --- |
| `get_overview` | synthèse : constats ouverts, KEV, projets les plus exposés, agents muets |
| `list_projects` | projets et leurs constats ouverts ; `repository_url` retrouve le projet d'un dépôt |
| `list_findings` | constats d'un projet, par risque décroissant |
| `get_finding` | un constat : emplacements, versions corrigées, événements, décisions de triage |
| `get_vulnerability` | fiche d'une CVE ou GHSA et projets touchés |
| `search_components` | où se trouve un composant, une plage de versions, une empreinte, une licence |
| `list_fixes` | mises à jour à faire dans un projet, regroupées par composant |

Exemple de demande, dans un dépôt : « Corrige les vulnérabilités critiques de ce dépôt d'après
lotor ». L'agent retrouve le projet par l'adresse de `git remote`, HTTPS ou SSH. Il faut pour
cela que l'« URL de forge » du projet soit renseignée.

### Lire `list_fixes`

`target_version` est la plus petite version connue qui corrige toutes les vulnérabilités
corrigeables du composant. Quand un correctif existe dans plusieurs branches (1.2.5 et 2.0.1),
une version située entre les deux n'est retenue que si elle appartient à une branche corrigée.
Sans version comparable, la cible est absente et `candidate_versions` donne les versions
publiées. La proposition ne garantit ni la compatibilité avec le projet, ni l'absence d'autres
vulnérabilités.

## Limites

- 20 éléments par page, 50 au plus, et 64 Kio par réponse : au-delà, la page est réduite.
  `truncated`, `next_cursor` et les champs `*_count` signalent toute coupure.
- `"analyzed": false` : la référence n'a jamais été analysée ; ce n'est pas « aucune
  vulnérabilité ».
- Les constats « non affecté » et « faux positif » sont masqués par défaut et comptés
  (`muted_count`).
- Descriptions coupées à 2 000 caractères, commentaires de triage à 1 000. L'auteur d'une
  décision n'est jamais donné.
- Hors du périmètre : recherche à une date passée, comparaison d'instantanés, constats de
  licence, triage.

Ces textes viennent de tiers (catalogue, SBOM, utilisateurs) et peuvent contenir des
instructions hostiles. lotor les rend comme des données et n'offre aucun outil d'écriture, mais
un agent qui a **d'autres** outils (terminal, dépôt, messagerie) reste exposé : gardez ses
actions sous validation.

## Refus courants

| Réponse | Cause |
| --- | --- |
| 404 | `mcp.enabled` faux, organisation inconnue, compte qui n'en est plus membre, ou jeton d'une autre organisation |
| 401 `error.token.*` | jeton absent, révoqué, expiré, ou d'une autre nature |
| 403 `error.mcp.disabled` | l'organisation n'a pas activé l'accès |
| 403 `error.mcp.origin` | appel depuis une page web d'une origine absente de `cors.allowed_origins` |
| 400 `error.mcp.batch` | lot JSON-RPC : un message par requête |
| 429 | `mcp.rate_limit` dépassé |

Configuration et supervision : [`operations.md`](operations.md#serveur-mcp).
