# T29 — Serveur MCP

| Lot fonctionnel | Dépend de | Statut |
| --- | --- | --- |
| 3 · Ouverture | T18 | Terminé |

## Objectif

Donner à un agent IA un accès en lecture aux vulnérabilités d'une organisation, par le Model
Context Protocol, avec les droits du compte qui l'autorise et rien de plus.

## Périmètre

**Inclus**

- Point MCP `POST /api/v1/orgs/{org}/mcp` dans `lotor-server`, HTTP sans session.
- Jetons `lotor_mcp_` liés à une organisation, créés et révoqués depuis le profil.
- Activation par l'instance (`mcp.enabled`, faux par défaut), puis par organisation.
- Sept outils en lecture seule, dont `list_fixes` (correctifs regroupés par composant).
- Filtre des projets par URL de dépôt, pour qu'un agent retrouve le projet de son dépôt.
- Journal, métriques, limitation par jeton, guide `docs/mcp.md`.

**Exclu** : toute écriture (triage, scan, politiques), OAuth, transport stdio, ressources et
prompts MCP, abonnements, licences, recherche à une date passée, comparaison d'instantanés.

## Conception

Voir l'[ADR 0066](../../docs/adr/0066-serveur-mcp.md).

### Paquets

- `internal/mcp` : montage (`Mount`, options), serveur du SDK, outils, traduction des types
  métier vers les réponses. Seul paquet à importer `github.com/modelcontextprotocol/go-sdk` ;
  classé en présentation dans `internal/archtest/rules.go`, avec la règle d'import.
- Un serveur du SDK par langue, construit au démarrage (titres traduits), choisi pour chaque
  requête.
- Chaîne de la route : authentification du jeton `mcp`, limitation par jeton, garde
  d'organisation, organisation du jeton, activation, contrôle d'`Origin`, SDK. La garde de
  `api/user.go` est partagée plutôt que recopiée.
- Options du SDK : `Stateless`, `JSONResponse`, `DisableLocalhostProtection` (ADR 0066,
  point 3), `PropagateRequestCancellation`, `MaxRequestBodyBytes` réduit à 64 Kio.

### Données

Une migration (numéro suivant au moment du lot) :

- `personal_access_tokens` : `kind text NOT NULL DEFAULT 'pat'` (`pat`, `mcp`) et `org_id uuid`
  vers `organizations`, suppression en cascade ; `CHECK ((kind = 'mcp') = (org_id IS NOT NULL))` ;
- `organizations.mcp_enabled boolean NOT NULL DEFAULT false`.

Aucune nouvelle fonction `crossorg` : `Access` et `UserOrgs` suffisent.

### Outils

| Outil | Paramètres | Réponse | Source |
| --- | --- | --- | --- |
| `get_overview` | — | constats ouverts par sévérité et KEV, projets les plus exposés, composants les plus répandus, agents muets | `dashboard.Org` |
| `list_projects` | `query`, `kind`, `repository_url`, `containers`, `cursor` | projets et décompte de leurs constats ouverts | `project.List`, `dashboard.OpenByProject` |
| `list_findings` | `project`, `ref`, `severity`, `kev_only`, `triage_status`, `include_muted`, `status`, `cursor` | constats par risque décroissant, date d'analyse par référence | `finding.Project`, `finding.Analyses` |
| `get_finding` | `project`, `finding_id` | constat, emplacements, versions corrigées, événements, décisions de triage | `finding.Get`, `Events`, `triage.History` |
| `get_vulnerability` | `id` (CVE ou GHSA), `status` | fiche du catalogue et constats des projets visibles | `finding.Vulnerability` |
| `search_components` | `query` (nom, purl et plage, CVE, SHA-256), `containers`, `cursor` | occurrences par projet, versions illisibles et hors plage comptées | `search.Search` |
| `list_fixes` | `project`, `ref`, `min_severity`, `cursor` | mises à jour regroupées par composant | nouveau, `finding` |

Règles communes :

- 20 éléments par page, 50 au plus (`limit`) ; textes libres coupés (description 2 000 caractères,
  commentaire 1 000) avec un indicateur ; réponse de 64 Kio au plus.
- `truncated` et `next_cursor` toujours explicites, y compris pour les lectures que le métier
  borne lui-même (`finding.ListMax`, 500 constats d'une vulnérabilité).
- `list_findings` et `list_fixes` masquent par défaut « non affecté » et « faux positif », et
  donnent le nombre d'éléments masqués.
- Une référence sans analyse porte `analyzed: false` : « aucun constat » et « jamais analysé » ne
  se confondent pas.
- Chaque projet et chaque constat porte l'URL de son écran si `web.public_url` est renseignée.
- Un projet inconnu, ou d'une équipe invisible, répond la même erreur « introuvable ».
- `finding.Project`, `Get`, `Events` et `triage.History` ne prennent pas la visibilité du compte :
  l'outil résout toujours le projet par `project.Get` avec `acc.Visibility()` avant de les appeler,
  et vérifie par `finding.Get` que le constat est du projet avant d'en lire les événements.
- Erreurs métier rendues comme résultat d'outil en erreur, message traduit et clé stable ; une
  erreur interne ne montre que l'identifiant de requête.

### `list_fixes`

Règle métier pure dans `internal/finding`, testée sans base ; le comparateur de versions est
injecté (`version.Comparer`).

1. Partir des constats ouverts et non masqués de la référence, regroupés par composant exact
   (purl canonique).
2. Pour chaque constat, retenir la plus petite version corrigée strictement supérieure à la
   version installée.
3. La version proposée est la plus petite des versions corrigées qui corrige tous les constats
   du groupe ayant un correctif. Être postérieure à une version corrigée ne suffit pas quand un
   constat l'est dans plusieurs branches : 2.0.0 dépasse 1.2.5 mais reste touchée si la branche 2
   n'est corrigée qu'en 2.0.1.
4. Une version illisible dans l'écosystème ne donne aucune proposition : `target_version` est
   absent et les versions corrigées sont listées telles quelles.
5. Le groupe donne les constats corrigés, ceux qui restent sans correctif, la pire sévérité,
   les KEV, le risque maximal et les emplacements. Tri : KEV, risque, nom.

La réponse précise que la version proposée corrige les constats connus du groupe, sans garantir
qu'elle soit compatible ni exempte d'autres vulnérabilités.

### URL de dépôt

`repository_url` accepte les formes HTTPS et SSH (`https://hôte/groupe/dépôt.git`,
`git@hôte:groupe/dépôt.git`, `ssh://…`). Hôte et chemin sont comparés sans casse, sans
identifiants, sans suffixe `.git` ni barre finale. La normalisation est une fonction pure de
`internal/project`, appliquée aux deux côtés de la comparaison.

### Configuration

```yaml
mcp:
  enabled: false
  rate_limit: 120          # requêtes par minute et par jeton
  failure_rate_limit: 30   # jetons refusés par minute et par IP
  timeout: 30s             # durée maximale d'un appel
```

Variables `LOTOR_MCP_*`. `timeout` doit rester inférieur à `http.write_timeout` quand celui-ci
n'est pas nul (vérifié au démarrage).

### Écrans

- Profil, jetons personnels : choix de la nature, organisation obligatoire pour un jeton MCP
  (celles du compte où MCP est activé), nature et organisation dans la liste ; après création,
  la commande de connexion de Claude Code est affichée une seule fois avec le jeton.
- Paramètres de l'organisation : activation, avec l'avertissement sur la sortie des données ;
  bloc masqué si l'instance n'autorise pas MCP.

### Observabilité

- Journal : outil, issue, durée, nombre de résultats, identifiant public du jeton, identifiant
  de requête.
- Métriques `lotor_mcp_tool_calls_total{tool,outcome}` et
  `lotor_mcp_tool_duration_seconds{tool}` ; un nom d'outil inconnu ne crée pas d'étiquette.

## Étapes

1. Migration, jetons `mcp`, activation, écrans et audit.
2. Point MCP, garde partagée, six outils de lecture, filtre par URL de dépôt.
3. `list_fixes`.
4. Isolement, modèle de menace, documentation, essai avec un vrai client.

## Livrables

- `internal/mcp`, évolutions d'`account`, `token`, `org`, `project`, `finding`, `config`, `web`.
- `docs/mcp.md` : activation, création d'un jeton, connexion de Claude Code, outils, limites,
  avertissement sur la sortie des données.
- `config.example.yaml`, `docs/operations.md`, `docs/cahier-des-charges.md`,
  `docs/security/threat-model.md`, `specs/architecture.md` (§ 3, 4, 6, 8, 10, 15, 19, 20) et
  `CHANGELOG.md` à jour. Le § 10 dit un jeton personnel en lecture seule : le corriger pour
  l'import d'archives de T23.

## Critères d'acceptation

- [x] `mcp.enabled: false` (défaut) : la route répond 404, aucun jeton MCP ne peut être créé.
- [x] Organisation non activée : 403 `error.mcp.disabled` pour un membre, 404 pour un autre
      compte ; l'activation exige `org.manage` et figure à l'audit.
- [x] Jeton `mcp` refusé par toute autre route de l'API et par une autre organisation ; jeton
      `pat` ou d'agent refusé par le point MCP.
- [x] Jeton révoqué ou expiré, membre retiré, organisation désactivée : accès coupé à la requête
      suivante.
- [x] Chaque outil ne rend que les projets des équipes visibles du compte ; un projet invisible
      est indiscernable d'un projet inexistant.
- [x] Aucun outil n'écrit de donnée métier : transactions en lecture seule, `readOnlyHint`
      partout.
- [x] Troncatures, constats masqués et références jamais analysées signalés dans les réponses.
- [x] `list_fixes` : version proposée exacte sur les cas de référence, aucune proposition pour une
      version illisible.
- [x] Un dépôt cloné en SSH ou en HTTPS retrouve le même projet par `repository_url`.
- [x] Requête relayée depuis `127.0.0.1` avec un nom d'hôte public acceptée ; `Origin` non
      autorisée refusée.
- [x] Ni jeton, ni arguments, ni contenu dans les journaux.
- [x] Titres, erreurs et écrans traduits ; écrans accessibles (`webtest`).
- [x] Essai réel avec Claude Code consigné au Journal ; documentation à jour ; `make ci` vert.

## Tests attendus

- **Unitaires** : `list_fixes` (plusieurs branches corrigées, sans correctif, version
  illisible, epoch Debian, correctifs partiels), normalisation des URL, bornes et troncatures,
  configuration, schémas des outils comparés à une copie de référence.
- **Intégration** : client du SDK contre le vrai routeur ; pour chaque outil, autre organisation,
  équipe invisible et membre sans équipe ; matrice des natures de jetons ; limitation ; mandataire
  local ; spécification 2026-07-28 et une version antérieure ; contrainte `CHECK` de la migration.
  Un test échoue si un outil est ajouté sans son cas d'isolement.
- **Contenu hostile** : une description et un commentaire porteurs d'instructions restent des
  valeurs de champs JSON, coupées à leur borne.

## Points à trancher

Aucun : voir « Décisions ». Une évolution du SDK ou de la spécification qui remettrait l'ADR 0066
en cause est soumise à l'utilisateur.

## Décisions

Choix par défaut de la proposition, retenus par l'utilisateur le 31 décembre 2026 :

- Serveur intégré à `lotor-server`, HTTP, lecture seule.
- SDK Go officiel plutôt qu'un protocole écrit à la main ; ses dépendances sont validées.
- Jetons dédiés, liés à une organisation.
- Activation par organisation dès la première version, en plus du réglage d'instance.
- Commentaires de triage visibles par l'agent, sans leur auteur.
- `list_fixes` inclus ; triage par l'agent et OAuth exclus.

Précisé à la rédaction, à relire :

- Un jeton MCP compte dans la limite de 20 jetons actifs du compte.
- T29 ne conditionne pas la publication de la v1.0 (T26).

## Journal

### 31 décembre 2026 — réalisation

- **Garde** : la chaîne de `api/user.go` est devenue `api.NewGuard` (jeton, limite, accès, et
  organisation du jeton s'il en porte une), employée par l'API utilisateur et par `internal/mcp`.
- **Audit** : deux actions, `org.mcp_enabled` et `org.mcp_disabled`, plutôt qu'une seule
  `org.mcp_changed` : le journal se lit et se filtre sans ouvrir le détail. ADR 0066 mis à jour.
- **`list_fixes`** : la règle de la conception (« la plus grande des versions retenues ») se
  trompait quand un constat est corrigé dans plusieurs branches. Remplacée par la plus petite
  version corrigée qui couvre chaque constat, en écartant une version située entre deux branches
  sans appartenir à la branche corrigée. Au-delà de 5 000 constats, `partial` le signale.
- **Ajouts à la conception** : argument `limit` des listes ; lots JSON-RPC refusés (ils
  contournaient la limite de débit) ; reprise des paniques d'outils, que le SDK exécute hors de
  la portée du middleware ; réponse trop grosse refaite avec une page plus petite, pour garder
  des curseurs exacts.
- **SDK** : importé par `internal/mcp` et `internal/mcp/mcptest` seuls. go-sdk v1.3.1 était déjà
  dans le graphe des modules (dépendance indirecte), porté à v1.9.1.
- **Schémas** : `internal/mcp/testdata/tools.json`, réécrit par
  `go test ./internal/mcp -run ToolDefinitions -update` ; son diff se relit à chaque montée du SDK.
- **Essai réel** (Claude Code 2.1.358, modèle Haiku 5.5, vrai routeur sur un jeu d'essai) : à la
  question « quelles mises à jour dois-je faire ? » pour un dépôt donné par son URL SSH, l'agent a
  appelé `list_projects` puis `list_fixes`, proposé log4j-core 2.16.0 pour les deux CVE, et
  signalé la vulnérabilité sans correctif. Non essayé : une instance en production derrière un
  mandataire (le cas est couvert par un test qui force l'hôte), et d'autres clients.

Relecture à prévoir par l'utilisateur : les descriptions d'outils (en anglais, lues par le
modèle) et le texte d'avertissement de l'écran d'activation.
