# 0066 — Serveur MCP : lecture seule dans `lotor-server`, jetons liés à une organisation, activation explicite

- Statut : Accepté (mis en œuvre dans T29)
- Date : 2026-12-31
- Lot : T29

## Contexte

Un agent IA (assistant de développement, agent d'exploitation) doit pouvoir consulter les
vulnérabilités suivies par lotor : ce qui touche un projet, ce qu'il faut mettre à jour, où
se trouve un composant. Le Model Context Protocol (MCP) est le protocole que ces agents
savent appeler.

État des lieux, relevé dans le code :

- les lectures existent (`finding`, `search`, `project`, `dashboard`, `triage`), sous la RLS
  et le filtre par équipe ; l'API utilisateur n'expose ni la liste des constats d'un projet ni
  la fiche d'une vulnérabilité ;
- la garde de `/api/v1/orgs/{org}/` vérifie l'appartenance et les rôles d'équipe à chaque
  requête ;
- un jeton personnel (`lotor_pat_`, ADR 0025) couvre **toutes** les organisations du compte.
  Il n'est plus strictement en lecture seule : depuis T23, il importe des archives hors ligne
  si son propriétaire a `agent.manage` ;
- la spécification MCP 2026-07-28 supprime la poignée de main et l'en-tête de session : chaque
  requête se suffit. Le SDK Go officiel (`github.com/modelcontextprotocol/go-sdk` v1.9.1) la
  prend en charge, ainsi que les versions précédentes.

Trois risques dominent : des données d'organisation confiées à un agent qui peut les
transmettre à un fournisseur de modèle externe ; des textes non fiables (descriptions de CVE,
noms de paquets, chemins, commentaires) lus par un modèle ; un jeton trop puissant rangé dans
la configuration d'un poste.

## Décision

**Point d'accès**

1. `lotor-server` sert MCP sur `POST /api/v1/orgs/{org}/mcp`, en HTTP sans session
   (`Stateless`) et en réponses JSON (`JSONResponse`). L'organisation vient de l'URL ; aucun
   outil n'en prend une en paramètre.
2. Le paquet `internal/mcp` est un paquet de présentation, au même titre qu'`api` : il appelle
   les services métier et n'écrit aucun SQL. Lui seul importe le SDK (règle ajoutée à
   `internal/archtest`).
3. La protection du SDK contre le « DNS rebinding » (`DisableLocalhostProtection`) est
   désactivée : elle répond 403 à toute requête reçue sur une adresse de bouclage avec un nom
   d'hôte public, soit la configuration nginx et Apache livrée par le paquet deb. Le jeton
   obligatoire dans `Authorization`, qu'aucun navigateur n'envoie de lui-même, la remplace. Un
   en-tête `Origin` présent et absent de `cors.allowed_origins` est refusé (403). Un lot JSON-RPC,
   admis par la seule spécification 2025-03-26, est refusé (400) : il contournerait la
   limitation par requête.

**Jetons**

4. Nouvelle nature de jeton `mcp` (`lotor_mcp_…`, format de l'ADR 0014), rangée dans
   `personal_access_tokens` avec deux colonnes : `kind` (`pat` par défaut, `mcp`) et `org_id`,
   renseignée si et seulement si `kind = 'mcp'` (contrainte `CHECK`).
5. Un jeton `mcp` n'ouvre que le point MCP de **son** organisation : 404 pour une autre, 401
   sur le reste de l'API. Un jeton `pat` est refusé (401) par le point MCP. La nature est
   vérifiée en base, pas seulement au préfixe, que le porteur peut récrire.
6. Le reste suit les ADR 0025 et 0029 : création soumise à un code TOTP, durée de vie
   obligatoire (7 à 365 jours), 20 jetons actifs par compte toutes natures confondues,
   révocation immédiate, révocation d'office avec les identifiants. Droits et équipes du
   propriétaire sont relus à chaque requête : le jeton ne donne jamais plus que le compte.

**Activation**

7. `mcp.enabled` vaut `false` par défaut : la route n'est pas montée (404).
8. Sur une instance qui l'autorise, chaque organisation l'active dans ses paramètres
   (`organizations.mcp_enabled`, faux par défaut), avec la permission `org.manage`. L'écran
   avertit que les données lues peuvent partir chez le fournisseur du modèle. Le changement est
   audité (`org.mcp_enabled`, `org.mcp_disabled`). Organisation non activée : 403 `error.mcp.disabled` pour un
   membre, 404 pour tout autre compte. Désactiver coupe l'accès à la requête suivante, sans
   révoquer les jetons.

**Outils**

9. Sept outils, tous en lecture seule (`readOnlyHint`) : `get_overview`, `list_projects`,
   `list_findings`, `get_finding`, `get_vulnerability`, `search_components`, `list_fixes`.
   Aucune écriture, y compris de triage.
10. Toute réponse est structurée, bornée et paginée ; une troncature, une référence jamais
    analysée ou un constat masqué par le triage est **signalé**, pour qu'un agent ne conclue
    pas à tort à l'absence de vulnérabilité.
11. Les commentaires de triage sont exposés, coupés à 1 000 caractères. L'auteur d'une
    décision ne l'est pas : c'est une donnée personnelle, inutile à l'agent.
12. Titres d'outils et messages d'erreur passent par le catalogue de traduction. Les
    descriptions destinées au modèle sont en anglais, embarquées et versionnées avec le code,
    comme le prompt de l'ADR 0043.

**Contenu non fiable et traces**

13. Les textes issus des SBOM, du catalogue et des utilisateurs sont rendus comme valeurs de
    champs JSON, bornés en longueur, jamais mêlés aux descriptions d'outils ni aux messages. Les
    instructions du serveur rappellent que ces champs sont des données. Cela réduit le risque
    d'injection sans l'éliminer ; la barrière est l'absence de tout outil d'écriture.
14. Journal applicatif et métriques par appel : outil, issue, durée, nombre de résultats,
    identifiant public du jeton. Jamais les arguments, le contenu ni le jeton.

## Conséquences

- Aucun programme à installer sur les postes, et une seule mise à jour, celle du serveur.
- Nouvelles dépendances directes et transitives : le SDK, `github.com/segmentio/encoding`,
  `github.com/segmentio/asm`, `github.com/yosida95/uritemplate/v3`. Le SDK (Apache-2.0, avec
  du code encore sous MIT) suit un protocole qui change : ses montées de version se relisent.
- `personal_access_tokens` reste une table globale, sans RLS : `org_id` y désigne une
  organisation, comme `account_settings.default_org_id`, sans rien contenir d'elle. La colonne
  est facultative, donc hors du contrôle de démarrage des tables à `org_id NOT NULL` ; c'est la
  garde qui compare le jeton à l'organisation, et un test par outil le vérifie.
- Un jeton volé donne la lecture d'une organisation, dans les équipes du compte, jusqu'à son
  expiration ou sa révocation.
- lotor ne maîtrise pas ce que l'agent fait des données lues : l'activation est un choix de
  l'administrateur d'organisation, documenté comme tel.
- Les clients MCP qui exigent OAuth ne sont pas pris en charge.

## Alternatives écartées

- **Binaire local en stdio** (`lotor-mcp`) : un programme à distribuer et à mettre à jour par
  poste, qui rappellerait de toute façon l'API du serveur.
- **Point unique `/mcp` avec l'organisation en paramètre d'outil** : un agent abusé pourrait
  passer d'une organisation à l'autre, et la garde existante ne s'appliquerait pas telle quelle.
- **Réutiliser les jetons `lotor_pat_`** : toutes les organisations du compte et l'import
  d'archives, pour un besoin de lecture d'une seule organisation.
- **Protocole écrit à la main** : quelques méthodes JSON-RPC suffiraient aujourd'hui, mais il
  faudrait suivre seul les versions de la spécification et leur compatibilité.
- **Générer les outils depuis `api/openapi.yaml`** : l'API n'expose pas les constats, et ses
  réponses sont pensées pour des programmes, trop volumineuses pour un modèle.
- **Triage par l'agent** : une décision « non affecté » erronée masque une vraie faille, sous le
  nom du titulaire du jeton. Une proposition validée par un humain demanderait sa propre
  conception.
- **OAuth 2.1 dès maintenant** : lotor deviendrait serveur d'autorisation ou dépendrait d'un
  fournisseur d'identité ; à reconsidérer après T25.
- **Journal d'audit pour chaque appel** : volume sans rapport avec sa valeur ; l'audit garde les
  créations de jetons et l'activation.
