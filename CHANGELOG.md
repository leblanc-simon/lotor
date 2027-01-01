# Journal des modifications

Toutes les évolutions notables de lotor. Format :
[Keep a Changelog 1.1.0](https://keepachangelog.com/fr/1.1.0/) ; versions selon
[SemVer](https://semver.org/lang/fr/). Avant la v1.0, toute version est une préversion et
peut changer la configuration ou l'API ; les migrations de base restent toujours
appliquées automatiquement, sans retour arrière.

## [Non publié]

## [0.3.5] - 2027-01-01

Version corrective de l'agent serveur : les emplacements des composants sont notés avec le
chemin réel du fichier quand un lien symbolique y mène aussi.

**Mise à jour depuis 0.3.4** : aucune migration, aucun changement de configuration ni de l'API
des agents. Seul l'agent serveur change ; le serveur et l'agent dépôt 0.3.4 restent valables.
Sur les hôtes concernés, le premier scan après la mise à jour de l'agent crée un nouvel
instantané : les composants sont les mêmes, seuls des emplacements changent.

### Corrigé

- Agent serveur : un fichier atteint à la fois par son chemin et par un lien symbolique
  (`libavcodec.so.61` et `libavcodec.so`) est noté avec son chemin réel, comme le fait Syft,
  et non plus avec le lien. Sont concernés des composants reconnus par leur binaire : Python,
  FFmpeg, krb5, Qt… ([#59](https://github.com/leblanc-simon/lotor/pull/59)).
- Test de parité de l'agent serveur avec Syft (`LOTOR_PARITY_ROOT=/`) : il réussit de nouveau
  sur un hôte réel. Il nomme les binaires sans bit d'exécution, que l'agent ignore par décision
  (ADR 0055), et les composants dont un champ diffère ([#58](https://github.com/leblanc-simon/lotor/pull/58), [#59](https://github.com/leblanc-simon/lotor/pull/59)).

## [0.3.4] - 2027-01-01

Serveur MCP en lecture seule pour les agents IA, et version corrective de sécurité : Go 1.27.5
et dépendances montées.

**Mise à jour depuis 0.3.3** : la migration 029 s'applique au démarrage du serveur. Aucun
changement de l'API des agents, aucun réglage à modifier : la section `mcp` de la configuration
est facultative et le serveur MCP reste fermé sans elle. Les agents 0.3.3 restent compatibles,
mais les mettre à jour leur apporte les corrections de Go. Compiler depuis les sources demande
désormais Go 1.27.5.

### Ajouté

- Serveur MCP : un agent IA (Claude Code, par exemple) lit les vulnérabilités d'une
  organisation, retrouve le projet d'un dépôt par son URL et obtient les mises à jour
  correctives regroupées par composant. Lecture seule, désactivé par défaut sur l'instance
  (`mcp.enabled`) puis dans chaque organisation, jetons `lotor_mcp_` liés à une organisation
  (ADR 0066, [`docs/mcp.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/mcp.md)).
  Migration 029, sans changement de l'API des agents
  ([#55](https://github.com/leblanc-simon/lotor/pull/55)).

### Modifié

- Dépendances montées, dont Syft 1.58, Grype 0.124 et open-go-base v1.4.5. La copie corrigée
  de `github.com/blakesmith/ar` (ADR 0063) est retirée : plus aucune dépendance ne l'utilise
  ([#56](https://github.com/leblanc-simon/lotor/pull/56)).

### Sécurité

- Go 1.27.5, minimum désormais exigé par `go.mod` : corrige GO-2026-7037, GO-2026-7038,
  GO-2026-7039, GO-2026-7049, GO-2026-7051 et GO-2026-7052 (`net/http`, `mime/multipart`,
  `encoding/json`) ([#55](https://github.com/leblanc-simon/lotor/pull/55), [#56](https://github.com/leblanc-simon/lotor/pull/56)).
- `golang.org/x/net` v0.65.0, qui corrige aussi GO-2026-7051 (consommation de processeur
  excessive dans le traitement des noms IDNA)
  ([#55](https://github.com/leblanc-simon/lotor/pull/55), [#56](https://github.com/leblanc-simon/lotor/pull/56)).

## [0.3.3] - 2026-11-20

Version corrective du serveur : la correspondance des vulnérabilités suit les données de la
bonne distribution pour le noyau Linux de Debian et d'Ubuntu et pour les snaps, ce qui retire
des milliers de faux positifs ; la liste des projets montre leurs constats ouverts.

**Mise à jour depuis 0.3.2** : aucune migration, aucun changement de configuration ni de
l'API des agents. Seul le serveur change ; les agents 0.3.2 restent valables. Les constats
corrigés le sont à la réanalyse qui suit le prochain changement de base Grype (en pratique
dans la journée), sans nouveau scan : des constats du noyau et des snaps passent alors en
« résolus », et, sur Debian, d'autres apparaissent sur l'image du noyau, selon le suivi de
sécurité de Debian.

### Ajouté

- Liste des projets : colonne « Constats ouverts », avec le décompte par sévérité et le nombre
  de KEV de chaque projet, selon la règle de sa fiche (références actives, sans les non
  affectés ni les faux positifs) ([#51](https://github.com/leblanc-simon/lotor/pull/51)).

### Modifié

- README en anglais ; la version française devient `README.fr.md`
  ([#52](https://github.com/leblanc-simon/lotor/pull/52)).
- Outil de génération du code de l'API : kin-openapi v0.153.0 (neuf avis sur v0.142.0, tirée
  par oapi-codegen) ; aucun binaire ne l'embarque, le code généré est inchangé
  ([#50](https://github.com/leblanc-simon/lotor/pull/50)).

### Corrigé

- Noyau Linux sur Debian et Ubuntu : les CVE déjà corrigées par la distribution ne sont plus
  signalées sur `/boot/vmlinuz-*` d'après les seules versions amont de la NVD. L'image signée
  (`linux-image-*`, source `linux-signed*`) est désormais rapprochée des données de sécurité de
  la distribution ; sur Debian, elle ne l'était pas du tout. Une CVE encore ouverte est
  signalée sur les paquets de la distribution, avec sa version corrigée, et plus en double sur
  le binaire. Sur un hôte Ubuntu 26.04, environ 1 550 faux positifs disparaissent ; sur
  Debian, le décompte suit le suivi de sécurité de Debian (ADR 0064,
  [#52](https://github.com/leblanc-simon/lotor/pull/52)).
- Snaps : les paquets d'un snap (core22, snapd, snaps applicatifs) sont comparés aux données
  de sécurité de leur version d'Ubuntu, et plus à celles de l'hôte (openssl de core22, Ubuntu
  22.04, n'est plus jugé d'après les correctifs d'Ubuntu 26.04). Les binaires d'un snap
  (`/snap/core22/…/usr/bin/openssl`) suivent le paquet du snap qui les fournit au lieu des
  seules versions amont de la NVD : CVE-2022-2068 et les autres CVE corrigées par Ubuntu
  disparaissent (ADR 0065, [#52](https://github.com/leblanc-simon/lotor/pull/52)).

## [0.3.2] - 2026-11-14

Version corrective : Go 1.26.11 (vulnérabilité de `net/http`) et dépendances montées ; l'agent
dépôt accepte enfin les credentials systemd de son paquet, et un fichier de configuration
illisible n'est plus ignoré sans rien dire. Mêmes fichiers qu'en 0.3.1.

**Mise à jour depuis 0.3.1** : aucune migration, aucun changement de configuration ni de
l'API des agents ; le serveur et les agents se mettent à jour séparément. Les nouvelles
versions de Syft peuvent trouver des composants en plus ou en moins : un instantané de plus
là où l'inventaire change. Un fichier de configuration présent mais illisible par le service
arrête désormais celui-ci au lieu de le laisser démarrer sans lui : vérifier les droits avant la
mise à jour (`/etc/lotor-repo-agent` et `config.yaml` lisibles du compte dynamique).

### Sécurité

- Go 1.26.11 (GO-2026-6859, `net/http`), minimum désormais exigé par `go.mod`
  ([#48](https://github.com/leblanc-simon/lotor/pull/48)).

### Modifié

- Dépendances montées : Syft v1.57.1, Grype v0.121.3, stereoscope v0.4.1, cel-go v0.33.2,
  SDK Anthropic v2.9.0, pgx v5.13.0, `modernc.org/sqlite` v1.62.0, oapi-codegen runtime
  v1.9.0 et les dépendances indirectes ; open-go-base v1.4.3
  ([#48](https://github.com/leblanc-simon/lotor/pull/48)).

### Corrigé

- Serveur et agents : un fichier de configuration présent mais inaccessible (droits du
  fichier ou d'un répertoire parent) est une erreur explicite. Il était ignoré sans rien
  dire, et le service démarrait sur l'environnement seul, avec des erreurs de validation
  trompeuses (« server.url … », « forges : au moins une forge ») ; open-go-base v1.4.3
  ([#48](https://github.com/leblanc-simon/lotor/pull/48)).
- Agent dépôt : un secret désigné par `credential:<nom>` n'est plus refusé pour ses droits.
  Sous `DynamicUser=yes`, systemd dépose les credentials en `0440` ; l'agent installé selon
  `docs/operations.md` s'arrêtait au démarrage (« droits 0440 trop larges »). Un fichier
  désigné par son chemin doit toujours être en `0600` ou `0400`
  ([#48](https://github.com/leblanc-simon/lotor/pull/48)).

## [0.3.1] - 2026-11-09

Version corrective de sécurité : deux dépendances indirectes montées et une copie corrigée de
`github.com/blakesmith/ar`, sans version corrective en amont. Mêmes fichiers qu'en 0.3.0.

**Mise à jour depuis 0.3.0** : aucune migration, aucun changement de configuration ni de
l'API des agents ; le serveur et les agents se mettent à jour séparément. La correction de
`ar` ne concerne que l'agent dépôt, seul à cataloguer des archives `.deb`.

### Sécurité

- Dépendances indirectes montées : `github.com/andybalholm/brotli` v1.2.8 (GO-2026-6888,
  allocation excessive à la décompression) et `github.com/klauspost/compress` v1.20.3
  (GO-2026-6865, panique sur des trames à deux blocs)
  ([#46](https://github.com/leblanc-simon/lotor/pull/46)).
- `github.com/blakesmith/ar`, sans version corrective, remplacé par une copie corrigée
  (GO-2026-6905, ADR 0063) : une archive `.deb` dont un membre déclare une taille négative
  est refusée au lieu de faire paniquer la lecture. Parmi les agents, seul l'agent dépôt
  utilise ce catalogueur de Syft, qui prévoit déjà de rattraper une telle panique
  ([#46](https://github.com/leblanc-simon/lotor/pull/46)).

## [0.3.0] - 2026-11-05

Préversion intermédiaire du **lot 3** : compatibilité Dependency-Track, mode hors ligne,
licences, recherche à une date passée, inscription et emplacements des composants. Le lot
n'est pas terminé : l'agent Windows (T22), le SSO OIDC (T25) et les SBOM signés (T24) restent
à venir. Mêmes fichiers qu'en 0.2.1, plus le paquet deb de l'agent dépôt.

**Mise à jour depuis 0.2.x** :

- **À faire avant de redémarrer** : `notify.public_url` devient **`web.public_url`**, et
  `LOTOR_NOTIFY_PUBLIC_URL` devient `LOTOR_PUBLIC_URL`. L'ancienne clé et l'ancienne variable
  sont ignorées sans erreur, et les messages partent alors sans lien. La mise à jour du paquet
  deb ne déplace pas la clé : modifier le fichier à la main ou lancer
  `dpkg-reconfigure lotor-server`.
- **Agent serveur** : mettre à jour `lotor-host-agent` **en même temps que le serveur**. Un
  agent antérieur calcule l'ancienne empreinte d'inventaire, que le serveur ne reconnaît plus,
  et renvoie son SBOM à chaque cycle au lieu d'un simple compte rendu ; rien ne se perd.
- **Agent dépôt** : la version 0.2.x continue de fonctionner ; la 0.3.0 n'est nécessaire que
  pour `dependency_track.*` et `offline.dir`.
- **Base** : les migrations 024 à 028 s'appliquent au démarrage.
- **Inventaires** : au premier scan, chaque référence reçoit un nouvel ensemble d'inventaire
  (empreinte `lotor-inventory-v2`). Un hôte a donc un instantané de plus à inventaire identique :
  différence vide, constats inchangés.
- **Invitations** : l'instance reste privée (`signup.mode: private`), mais le lien d'une
  nouvelle invitation d'organisation permet désormais à une personne **sans compte** d'en créer
  un. Les invitations antérieures n'ont pas de lien : un compte existant les accepte comme avant.
- **Licences** : les constats apparaissent à la prochaine analyse de vulnérabilités de chaque
  référence, ou dès qu'une organisation modifie sa politique de licences.

Détail :
[`docs/operations.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/operations.md#mise-à-jour).

### Ajouté

- Paquet deb `lotor-repo-agent` (amd64, arm64 ; ADR 0062) : binaire, unité systemd durcie,
  `/etc/lotor-repo-agent/config.yaml`, dépendance à git 2.30 ou plus ; aucun utilisateur
  créé (compte dynamique), unité ni activée ni démarrée à l'installation, agent actif
  redémarré par une mise à jour. Credentials des forges non utilisées retirés par un
  fichier d'extension :
  [`docs/operations.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/operations.md#agent-dépôt)
  ([#44](https://github.com/leblanc-simon/lotor/pull/44)).
- Inscription (T28, ADR 0056) : `signup.mode` `private` (défaut), `invitation` (codes
  d'inscription créés par les administrateurs d'instance, usage unique, 30 jours par
  défaut, révocables, envoyés par courriel ou transmis à la main) ou `public` (adresse
  vérifiée, `signup.allowed_domains` facultatif ; exige SMTP et `web.public_url`). Chaque
  inscription crée une organisation dont le compte est administrateur ; mot de passe choisi,
  TOTP enrôlé aussitôt, codes de secours ([#39](https://github.com/leblanc-simon/lotor/pull/39)).
- Lien secret sur chaque invitation d'organisation, dans tous les modes : envoyé par
  courriel dans la langue de l'invitant, ou montré une fois sur la page des membres ; il crée
  le compte à l'adresse invitée ou fait accepter le compte connecté
  ([#39](https://github.com/leblanc-simon/lotor/pull/39)).
- Page **Administration › Inscription** (mode, envoi de courriels, codes)
  ([#39](https://github.com/leblanc-simon/lotor/pull/39)).
- Courriels en HTML (notifications et inscription) : gabarit commun vérifié dans
  Thunderbird en clair et en sombre, logo joint au message, version texte conservée
  ([#39](https://github.com/leblanc-simon/lotor/pull/39)).
- Emplacements des composants (ADR 0057) : fichiers où Syft a trouvé chaque composant
  (chemin réel, chemin d'accès, couche, preuve secondaire), montrés dans les listes de
  constats, la fiche d'un constat, la recherche, les composants d'un instantané et la
  fiche composant ; champ `locations` de l'API de recherche et de l'export (dernière
  colonne CSV). Les inventaires antérieurs n'en ont pas : ils apparaissent au scan suivant
  ([#41](https://github.com/leblanc-simon/lotor/pull/41)).
- Point compatible Dependency-Track (T19, ADR 0058) : les outils configurés pour
  Dependency-Track envoient à `https://<serveur>/dt` (`PUT`/`POST /api/v1/bom`, suivi par
  `/api/v1/event/token/{uuid}`), avec le jeton d'un agent dépôt comme clé d'API ; le nom
  du projet désigne un dépôt confié à l'agent, la version une **version** du dépôt
  (nouvelle nature de référence, sans commit, saisissable dans les réglages du projet).
  Création automatique (`autoCreate`) autorisée par agent d'équipe, sur sa fiche, et
  auditée. Guide : `docs/dependency-track.md` ([#42](https://github.com/leblanc-simon/lotor/pull/42)).
- Sortie vers Dependency-Track des agents (`dependency_track.*`, désactivée par défaut) :
  l'agent serveur envoie le SBOM de l'hôte en CycloneDX 1.6 quand son inventaire change,
  en plus de lotor ou à sa place (`only: true`) ; l'agent dépôt envoie le SBOM du commit de
  tête de chaque référence après lotor. Clé d'API en fichier `0600` ou credential systemd
  `dependency-track-api-key`. `make test-dtrack` : recette contre un vrai Dependency-Track 5
  ([#42](https://github.com/leblanc-simon/lotor/pull/42)).
- Mode hors ligne (T23, ADR 0060, guide `docs/site-isole.md`) : l'agent serveur écrit une
  archive (`.lotor`, SBOM et contexte signés par l'empreinte de son jeton) à chaque
  inventaire changé, en plus de ses envois (`offline.dir`) ou à leur place
  (`offline.only`, sans réseau ; un agent jamais inscrit s'inscrit par sa première
  archive) ; l'agent dépôt peut aussi en écrire une par envoi. Le serveur les importe par
  **Agents › Importer des archives**, par `POST /api/v1/orgs/{org}/archives` (jeton
  personnel d'un compte qui gère des agents) ou par un répertoire surveillé
  (`offline.watch_dir`) ; une archive importée deux fois ne crée rien
  ([#42](https://github.com/leblanc-simon/lotor/pull/42)).
- Recherche à une date passée (T21, ADR 0059) : champ **À la date du** de l'écran de
  recherche et paramètre `at` de l'API (`AAAA-MM-JJ`, fin de journée UTC, ou RFC 3339).
  Pour chaque référence, l'instantané en vigueur à cette date, projets archivés et
  références retirées compris, avec sa date ; composants seulement (les constats d'alors ne
  sont pas conservés) ; avertissement « résultat partiel » avant l'horizon de la rétention
  (`partial` et `retention_horizon` dans l'API) ([#42](https://github.com/leblanc-simon/lotor/pull/42)).
- Licences (T20, ADR 0061) : politique de licences par organisation (page **Licences** :
  licences refusées, à revoir, acceptées, règle des licences SPDX non citées, composant sans
  licence à revoir ou non) ; **par défaut, toute licence SPDX connue est acceptée**, une
  licence inconnue ou en texte libre est à revoir. Expressions SPDX évaluées
  (`MIT OR GPL-3.0-only` conforme si MIT est acceptée). Constats de licence par référence,
  onglet **Licences** de chaque projet, recherche `license:AGPL-3.0-only`, règles de
  politique de sujet « constats de licence » et modèle « Licence AGPL dans un produit
  distribué » désormais disponible (bloquant) ([#42](https://github.com/leblanc-simon/lotor/pull/42)).

### Modifié

- `web.public_url` remplace `notify.public_url` (liens des notifications, des verdicts et
  des courriels) ; le paquet deb écrit la nouvelle clé à l'installation et par
  `dpkg-reconfigure` ([#39](https://github.com/leblanc-simon/lotor/pull/39)).
- API : `SearchRef.kind` peut valoir `version`, la nouvelle nature de référence
  ([#42](https://github.com/leblanc-simon/lotor/pull/42)).
- Pages de connexion et de second facteur : le focus est posé sur le premier champ
  ([#43](https://github.com/leblanc-simon/lotor/pull/43)).
- Favicon : ajout des yeux, agrandis pour rester lisibles de 16 à 56 px
  ([#40](https://github.com/leblanc-simon/lotor/pull/40)).

### Corrigé

- Rangées de formulaire avec une aide (création d'organisation, filtres des projets) : les
  champs, les cases et les boutons sont de nouveau alignés
  ([#43](https://github.com/leblanc-simon/lotor/pull/43)).
- Installation manuelle de l'agent dépôt : `/etc/lotor-repo-agent` en `0755` et non plus
  `0700`. Le compte dynamique de l'unité ne pouvait pas lire `config.yaml`, et l'agent
  démarrait sans sa configuration ([#44](https://github.com/leblanc-simon/lotor/pull/44)).

## [0.2.1] - 2026-11-04

Version corrective : le scan de l'agent serveur tient sur un serveur réel (sur la racine
d'un hôte, 1 min 32 s et 564 Mio au lieu de 8 min 42 s et 2 034 Mio) ; l'instance présente
aussi lotor aux visiteurs non connectés. Mêmes fichiers qu'en 0.2.0.

**Mise à jour depuis 0.2.0** : aucune migration ni changement de l'API des agents ; le
serveur et les agents se mettent à jour séparément, et seul l'agent serveur 0.2.1 apporte
le nouveau scan. Avec lui, tout logiciel installé sous un répertoire désormais exclu sort
de l'inventaire (voir « Modifié »). Sur le serveur, `/` ne renvoie plus un visiteur non
connecté vers `/login` : il affiche une page publique, sans donnée de l'instance hormis son
numéro de version.

### Ajouté

- Page de présentation sur l'accueil (`/`) pour un visiteur non connecté (ADR 0054) :
  fonctions, visite guidée par captures d'écran, sécurité, installation, lien « Se connecter » ; en
  français et en anglais. Un compte connecté garde son accueil. README réécrit autour des
  fonctions et des mêmes captures ([#35](https://github.com/leblanc-simon/lotor/pull/35)).

### Modifié

- Agent serveur : les répertoires de données sont exclus par défaut du scan (`/tmp`,
  `/var/tmp`, `/var/log`, `/var/cache`, `/var/spool`, `/var/mail`, `/var/backups`,
  `/var/crash`, `/lost+found`, `/var/lib/apt/lists`, `~/.cache`, données de PostgreSQL,
  MySQL/MariaDB, MongoDB, Redis, Elasticsearch, OpenSearch, ClickHouse, InfluxDB,
  Cassandra, RabbitMQ et Prometheus), ainsi que les systèmes de fichiers virtuels du noyau
  où qu'ils soient montés. Un hôte dont l'inventaire change de ce fait renvoie un SBOM
  complet à son premier scan après la mise à jour
  ([#36](https://github.com/leblanc-simon/lotor/pull/36)).
- Agent serveur : syntaxe des motifs de `scan.exclude` documentée, avec exemples
  (`/home/*/www`, `/home/**/www`, `/home/*/{www,public_html}`, `/srv/data/**/cache` ;
  `docs/operations.md`, « Agent serveur ») et couverte par un test
  ([#36](https://github.com/leblanc-simon/lotor/pull/36)).

### Corrigé

- Agent serveur : le scan d'un serveur réel n'échoue plus faute de mémoire ou de temps
  (ADR 0055). La source « répertoire » de Syft ouvrait chaque fichier de l'hôte et en
  gardait un arbre en mémoire ; l'agent parcourt désormais l'arborescence une seule fois,
  sans ouvrir les fichiers, et Syft ne lit que ceux qui l'intéressent. Même inventaire
  qu'avant, vérifié sur la racine d'un hôte réel
  ([#36](https://github.com/leblanc-simon/lotor/pull/36)).
- File de traitements : à l'arrêt d'une instance, un job dont le handler rendait la main
  dès son annulation pouvait garder son bail jusqu'à expiration (repris environ 30 s plus
  tard au lieu de tout de suite) ; `Stop` libère désormais aussi son bail. Cause des échecs
  intermittents de `TestStopReturnsInTimeAndReleasesLeases` en CI
  ([#37](https://github.com/leblanc-simon/lotor/pull/37)).

## [0.2.0] - 2026-11-04

Préversion du **lot 2 · IA et triage** : équipes et droits, conteneurs des serveurs,
triage et VEX, politiques et alertes, différences d'instantanés et rétention,
enrichissement IA prouvé de l'agent dépôt, codes de secours du second facteur. Mêmes
fichiers qu'en 0.1.0 (trois rôles, linux amd64 et arm64, paquets deb et rpm de l'agent
serveur, sommes SHA-256), plus le paquet deb du serveur.

**Mise à jour depuis 0.1.0** : les migrations 016 à 023 s'appliquent au démarrage (équipe
« Général » créée dans chaque organisation, avec tous ses projets et tous ses membres à
leur ancien rôle) ; la rétention nocturne réduit dès la première nuit l'historique
antérieur à 90 jours (un instantané par mois) et supprime les conteneurs archivés pour
absence depuis 180 jours : régler `retention.*` et `containers.purge_after` avant la mise
à jour si une autre politique est voulue ; les comptes existants n'ont pas de codes de
secours (à générer depuis **Mon compte › Second facteur**) ; les ports par défaut changent
(1758, 1761 et 1762, voir « Modifié ») pour une installation qui ne les fixe pas. Détail :
[`docs/operations.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/operations.md#mise-à-jour).

### Ajouté

- Paquet deb `lotor-server` (amd64, arm64 ; T27, ADR 0053) : sur Debian 13 ou Ubuntu 24.04,
  `apt install` crée les rôles et la base PostgreSQL en local, les secrets, le premier
  administrateur avec un mot de passe temporaire affiché une fois, et le site nginx ou Apache,
  avec un certificat existant ou autosigné. Base distante par chaînes de connexion,
  installation sans terminal par réponses prérenseignées. Une mise à jour ne redémarre pas le
  serveur ; une purge garde la base et la clé de chiffrement. Voir
  [`docs/operations.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/operations.md#installation-par-le-paquet-deb).
- Codes de secours du second facteur (T18, ADR 0048 ; open-go-base v1.4.0) : dix codes à
  usage unique, hachés, montrés une seule fois à l'enrôlement ; connexion par « Utiliser
  un code de secours » ; page **Mon compte › Second facteur** : codes restants,
  régénération (code TOTP exigé), changement d'application d'authentification par un code
  TOTP ou un code de secours (nouvel enrôlement imposé). Réglage `mfa.recovery_codes`
  ([#27](https://github.com/leblanc-simon/lotor/pull/27)).
- Recherche (T18, ADR 0050) : filtre « équipe » (`team`) et équipe de chaque projet ;
  statut de triage de chaque constat d'une recherche par vulnérabilité, filtre `triage` ;
  colonnes `team` et `triage_status` ajoutées en fin d'export ([#27](https://github.com/leblanc-simon/lotor/pull/27)).
- Purge des conteneurs archivés pour absence depuis 180 jours, avec leur historique, par la
  rétention nocturne (T18, ADR 0049) ; réglage `containers.purge_after` (`0` : jamais)
  ([#27](https://github.com/leblanc-simon/lotor/pull/27)).

- Politiques, alertes et statuts de commit (T15, ADR 0045 à 0047) : règles en CEL sur les
  constats ou les agents, vérifiées avant l'enregistrement (position de l'erreur, coût
  borné) avec un aperçu du nombre de violations ; modèles fournis (KEV sur un projet de
  production, critique avec correctif depuis plus de 30 jours, agent muet depuis 7 jours) ;
  violations datées, écran des violations et section « Alertes » du tableau de bord ;
  canaux par organisation (e-mail par SMTP, webhook générique signé en HMAC avec
  horodatage, Matrix, Mattermost, Slack), secrets chiffrés, envoi immédiat ou résumé
  quotidien, sans doublon et réessayé, bouton « Envoyer un test » ; verdict d'un
  instantané `GET /api/v1/agent/snapshots/{id}/verdict` ; l'agent dépôt peut publier le
  verdict comme statut de commit sur GitHub et GitLab (`status.enabled`). Réglages
  `notify.*` et `smtp.*` ; format du webhook :
  [`docs/notifications.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/notifications.md) ([#26](https://github.com/leblanc-simon/lotor/pull/26)).

- Équipes et droits (T16, ADR 0034) : chaque projet appartient à une équipe ; un membre ne
  voit que les projets de ses équipes, sur toutes les surfaces (listes, fiches, recherche
  et exports, API utilisateur, tableau de bord, vulnérabilités, composants, agents), et y
  agit selon son rôle d'équipe (lecteur, analyste, administrateur d'équipe) ; écrans des
  équipes et de leurs membres, rattachement d'un projet à une autre équipe, agents et
  jetons d'inscription rattachés à une équipe ; matrice des droits
  [`docs/security/permissions.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/security/permissions.md),
  générée depuis le code ([#21](https://github.com/leblanc-simon/lotor/pull/21)).
- Invitations : un administrateur d'organisation invite une adresse, le compte accepte ou
  décline depuis « Mon compte » → « Invitations » ([#21](https://github.com/leblanc-simon/lotor/pull/21)).
- Enrichissement IA de l'agent dépôt (T12, ADR 0042 à 0044) : un modèle (Ollama en local,
  ou Anthropic, `claude-sonnet-5-5` par défaut) trouve les composants qu'aucun manifeste ne
  déclare (bibliothèques recopiées, images de base, scripts de CDN, outils installés par
  script) ; aucun composant n'est retenu sans preuve relue dans le fichier par un
  vérificateur déterministe ; fichiers sensibles jamais envoyés ; budget par analyse,
  repli sur le SBOM Syft seul marqué « enrichissement incomplet » ; analyse incrémentale.
  Réglage par dépôt (IA désactivée par défaut ; fournisseur externe autorisé par un
  administrateur d'organisation, audité ; `ai.forbid_external` sur l'instance). Bloc
  « preuve » sur la fiche composant, inventaire par origine sur la fiche projet, statut
  d'enrichissement des instantanés. Corpus d'évaluation annoté (`testdata/ai-corpus`) et
  cible `make eval-ai`. Nouvelle dépendance : SDK Go officiel d'Anthropic (v2.4.0)
  ([#25](https://github.com/leblanc-simon/lotor/pull/25)).
- Différences d'instantanés (T17, ADR 0038) : la frise des instantanés d'une référence
  indique les composants ajoutés, retirés, montés ou descendus de version depuis le
  précédent ; écran de comparaison de deux instantanés quelconques d'un projet, avec
  l'effet sur la sécurité (constats introduits et résolus) ; routes d'API
  `GET /api/v1/orgs/{org}/projects/{project}/snapshots` et `…/compare` ([#22](https://github.com/leblanc-simon/lotor/pull/22)).
- Rétention des instantanés (T17, ADR 0039) : tout est gardé 90 jours, puis le dernier
  instantané de chaque mois, sans limite de durée ; le dernier instantané d'une référence
  n'est jamais supprimé ; les réceptions hors fenêtre, puis les ensembles d'inventaire et
  SBOM devenus orphelins sont supprimés chaque nuit. Réglages `retention.*` ([#22](https://github.com/leblanc-simon/lotor/pull/22)).
- Triage et VEX (T14, ADR 0035 à 0037) : chaque constat a un statut de triage (à
  analyser, affecté, non affecté avec justification VEX, faux positif, risque accepté
  jusqu'à une date, corrigé), décidé pour un projet ou pour toute l'organisation (une
  décision de projet surcharge celle de l'organisation) et hérité par les constats à
  venir ; fiche d'un constat avec son panneau de triage et son historique, filtre par
  statut, constats non affectés et faux positifs masqués par défaut ; échéance
  automatique des risques acceptés ; export OpenVEX et CycloneDX VEX d'un projet
  (interface et `GET /api/v1/orgs/{org}/projects/{project}/vex`), import des VEX
  d'éditeurs pour un projet ou pour l'organisation ; chaque décision est journalisée
  ([#23](https://github.com/leblanc-simon/lotor/pull/23)).
- Conteneurs en projets enfants (T13, ADR 0040 et 0041) : l'agent serveur inventorie les
  conteneurs Docker et Podman en cours d'exécution (option `containers.enabled`,
  **désactivée par défaut** : l'accès à la socket d'un moteur équivaut à root) ; chaque
  service Compose, ou chaque conteneur hors Compose, devient un projet enfant du serveur,
  dans son équipe, avec son SBOM ; une image partagée n'est analysée qu'une fois. Fiche du
  serveur avec ses conteneurs et leurs constats par périmètre ; filtre « Inclure les
  conteneurs » des listes de projets et de la recherche (écran et API, `containers=1`) ;
  un conteneur absent depuis `containers.archive_after` (7 jours) est archivé et revient
  s'il redémarre. Nouvelle opération de l'API des agents `reportContainers` ([#24](https://github.com/leblanc-simon/lotor/pull/24)).

- Évaluation de l'enrichissement IA (T18) : échantillon pilote annoté des quatre dépôts
  publics du parc pilote (`testdata/ai-pilot`, `scripts/ai-pilot-fetch.sh`), deux cas de
  plus au corpus, `make eval-ai` par jeu (corpus, pilote) avec revérification de chaque
  preuve et contrôle à blanc sans clé (`LOTOR_EVAL_AI_PROVIDER=credulous`) ; jeu de mesure
  complété des équipes, conteneurs et décisions de triage (`benchdata.AddTeamsAndContainers`).

### Corrigé

- Un composant trouvé par l'IA qui est une image de conteneur (image de base d'un
  Dockerfile, image de l'intégration continue) disparaissait à l'ingestion : l'agent
  l'émettait avec le type CycloneDX « container », que le décodeur du serveur ignore. Les
  composants IA sont désormais tous de type « library », le purl `pkg:docker/…` disant la
  nature (T18).
- Deux envois de notification simultanés du même canal pouvaient envoyer deux fois le
  même lot de violations (même `X-Lotor-Delivery`) : chaque envoi réserve désormais son
  lot avant l'appel réseau (T18, ADR 0052, migration 023).
- `make bench-search` échouait dans son dernier pas (plans `EXPLAIN ANALYZE` sans la
  visibilité des équipes) depuis l'arrivée des équipes (T18).
- `--help` annonce les défauts réels de lotor (port, nom du cookie de session, langue,
  niveau de journal…) au lieu de ceux des fragments d'open-go-base (open-go-base v1.4.2).

### Modifié

- Nouveaux ports par défaut : **1758** pour l'interface et l'API de `lotor-server` (au lieu
  de 8080), **1761** pour son écoute de gestion (au lieu de 8081), **1762** pour le
  récepteur de webhooks de `lotor-repo-agent` (au lieu de 8080). Une installation qui ne
  fixe pas `web.port` (`LOTOR_PORT`), `management.port` (`LOTOR_MANAGEMENT_PORT`) ou
  `webhook.listen` (`LOTOR_REPO_WEBHOOK_LISTEN`) change donc de port à la mise à jour : les
  fixer pour garder les anciens, ou adapter le mandataire inverse, les sondes, la collecte
  des métriques et l'adresse des webhooks déclarée dans les forges.
- La recherche par composant ne compte plus les constats « non affecté » ni « faux
  positif » parmi les vulnérabilités ouvertes d'une occurrence (T18) ; le filtre `triage`
  sur une recherche qui n'est pas par vulnérabilité répond 400 ([#27](https://github.com/leblanc-simon/lotor/pull/27)).
- L'enrôlement du TOTP montre désormais les codes de secours avant de continuer (réponse
  200 au lieu d'une redirection). La migration 022 accorde les droits sur
  `mfa_recovery_codes` ([#27](https://github.com/leblanc-simon/lotor/pull/27)).
- Le tableau de bord ne compte plus les constats « non affecté » ni « faux positif »
  parmi les constats ouverts (T14, [#23](https://github.com/leblanc-simon/lotor/pull/23)).
- Le rôle d'organisation vaut désormais « membre » ou « administrateur » (les rôles
  `viewer` et `analyst` disparaissent). La migration 016 crée une équipe « Général » par
  organisation, y rattache projets, jetons d'inscription et agents serveur, et y fait
  entrer chaque membre avec son ancien rôle : aucun accès n'est perdu ([#21](https://github.com/leblanc-simon/lotor/pull/21)).
- La migration 017 rend facultatif l'instantané d'un constat et de son historique : un
  constat dont la rétention supprime le dernier instantané reste, sans lien vers lui
  ([#22](https://github.com/leblanc-simon/lotor/pull/22)).
- Le scan de l'hôte par l'agent serveur se fait hors ligne, comme celui des images : Syft
  n'exécute plus `go list` sur les modules Go trouvés sous `/` et ne cherche plus de
  licences sur le réseau. L'inventaire d'un hôte qui porte des modules Go peut changer une
  fois (renvoi de son SBOM) ([#24](https://github.com/leblanc-simon/lotor/pull/24)).

### Sécurité

- SEC-09 corrigé : l'ajout d'un membre passe par une invitation à accepter, avec une
  réponse identique que le compte existe ou non ([#21](https://github.com/leblanc-simon/lotor/pull/21)).
- Revue de sécurité du lot 2 (T18, ADR 0051 ; open-go-base v1.4.1) : l'enrôlement du TOTP
  ne « réactive » plus un second facteur actif et compte ses codes faux dans le
  verrouillage par compte (SEC2-01) ; « Changer d'application d'authentification » exige
  un nouveau mot de passe (SEC2-06) ; un jeton d'inscription ne rattache par le nom d'hôte
  que les projets de son équipe (SEC2-02) ; changer le dépôt d'un projet sans le droit
  `ai.external` ramène son IA à « désactivée » (SEC2-03) ; le secret d'un canal Matrix ou
  webhook est à ressaisir quand sa destination change (SEC2-04) ; projets de conteneurs
  bornés par hôte, réglage `containers.max_per_host` (1 000, SEC2-05) ; les fichiers
  exclus ne sont plus nommés au fournisseur de modèle (SEC2-07) ; garde SSRF étendue aux
  adresses NAT64, 6to4 et aux plages réservées (SEC2-08) ; outil de recherche de l'IA
  sous délai et budget, 20 appels d'outils par réponse (SEC2-09) ([#28](https://github.com/leblanc-simon/lotor/pull/28)).

### Accessibilité

- Audit RGAA des écrans du lot 2 : 100 % des critères applicables conformes après
  corrections ([grille](https://github.com/leblanc-simon/lotor/blob/main/docs/accessibilite/grille-rgaa-lot2.md),
  T18). Panneau de triage : champs complémentaires hors de l'étiquette du statut ; fiche
  composant lisible à 320 px avec une version longue ; titre des fiches de constat avec
  le projet et la référence ; statut traduit sur la confirmation du retrait d'une
  décision ; décomptes accordés (équipe, alertes du tableau de bord) ([#29](https://github.com/leblanc-simon/lotor/pull/29)).

## [0.1.0] - 2026-11-01

Préversion du **lot 1 · MVP inventaire** : un parc de serveurs et de dépôts inventorié,
analysé chaque jour avec Grype et interrogé. Binaires des trois rôles (linux amd64 et
arm64), paquets deb et rpm de l'agent serveur, sommes SHA-256. Installation :
[`docs/operations.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/operations.md) ; premiers pas :
[`docs/demarrage.md`](https://github.com/leblanc-simon/lotor/blob/main/docs/demarrage.md) ([English](https://github.com/leblanc-simon/lotor/blob/main/docs/getting-started.md)).

### Ajouté

#### Fondations (T00, T01, T02)

- Dépôt, outillage qualité et CI identique à `make ci` : formatage, code généré, `go vet`
  et staticcheck sur toutes les étiquettes de test, tests unitaires avec `-race`, tests
  d'intégration PostgreSQL, govulncheck, construction amd64 et arm64, autoanalyse des
  binaires par Syft et Grype ([#1](https://github.com/leblanc-simon/lotor/pull/1),
  [#2](https://github.com/leblanc-simon/lotor/pull/2)).
- Serveur `lotor-server` sur open-go-base : configuration YAML et `LOTOR_*`, migrations
  sous verrou et immuables (somme SHA-256), deux rôles PostgreSQL (propriétaire et
  exécution, refus d'un rôle qui contournerait la RLS), TLS natif ou mandataire inverse,
  en-têtes de sécurité et CSP stricte, sondes `/healthz` et `/readyz`, métriques
  Prometheus, interface traduite en français et en anglais, thèmes clair et sombre
  ([#3](https://github.com/leblanc-simon/lotor/pull/3)).
- File de traitements PostgreSQL : baux renouvelés, réessais exponentiels, priorités,
  plafond par organisation, échéances uniques sur un parc d'instances, arrêt propre
  ([#4](https://github.com/leblanc-simon/lotor/pull/4)).

#### Comptes, organisations et agents (T03, T04)

- Comptes locaux avec TOTP obligatoire, premier administrateur par variables de démarrage,
  procédure de secours tracée, administration des comptes ; organisations isolées par la
  sécurité au niveau des lignes de PostgreSQL (RLS forcée), rôles lecteur, analyste,
  administrateur ; journal d'audit ([#5](https://github.com/leblanc-simon/lotor/pull/5)).
- Projets (dépôts et serveurs), agents, jetons d'agent et jetons d'inscription, API des
  agents générée depuis `api/openapi.yaml`, limitation de débit par jeton
  ([#6](https://github.com/leblanc-simon/lotor/pull/6)).

#### Inventaire et analyse (T05, T06)

- Ingestion des SBOM CycloneDX JSON 1.5 à 1.7, SPDX JSON 2.3 et Syft JSON : bornes de
  taille, de profondeur et de composants, décodage dans un worker, inventaire normalisé
  (purl canoniques), instantanés par référence, téléchargement du SBOM reçu ou réencodé
  en CycloneDX 1.6 ou SPDX 2.3 ([#7](https://github.com/leblanc-simon/lotor/pull/7)).
- Analyse de vulnérabilités par Grype : base v6 commune à toutes les instances, rangée par
  blocs dans PostgreSQL, vérifiée et synchronisée sans interruption ; réanalyse de tout
  le parc à chaque nouvelle base ; constats avec sévérité, CVSS, EPSS, KEV et versions
  corrigées ; onglet « Constats », fiches vulnérabilité et composant
  ([#9](https://github.com/leblanc-simon/lotor/pull/9)).

#### Agents (T07, T08)

- Agent serveur `lotor-host-agent` (Linux amd64 et arm64) : inscription par jeton,
  inventaire Syft de l'hôte (paquets du système et des langages), envoi seulement quand
  l'inventaire change, scan à la demande, mTLS, démon ou timer systemd sans root
  (`CAP_DAC_READ_SEARCH`), paquets deb et rpm
  ([#10](https://github.com/leblanc-simon/lotor/pull/10)).
- Agent dépôt `lotor-repo-agent` : GitHub App et compte de service GitLab, webhooks
  signés, rattrapage des commits manqués, clonage du seul commit visé dans un
  environnement git maîtrisé, analyse Syft sans exécuter de code du dépôt, SBOM
  déterministe ([#8](https://github.com/leblanc-simon/lotor/pull/8)).

#### Exploitation des données (T09, T10)

- Tableau de bord d'organisation et en-tête de projet : constats ouverts par sévérité,
  KEV, tendance sur 30, 90 ou 365 jours, délai médian de correction, agents muets,
  projets et composants les plus exposés
  ([#11](https://github.com/leblanc-simon/lotor/pull/11)).
- Recherche transverse par nom, purl, plage de versions `vers`, vulnérabilité (CVE ou
  GHSA) et empreinte, filtres, export CSV et JSON ; API utilisateur en lecture avec jetons
  d'accès personnels ([#12](https://github.com/leblanc-simon/lotor/pull/12)).

#### Recette du lot 1 (T11)

- Administration de l'instance : traitements en échec (relancer, abandonner), état de la
  base de vulnérabilités par instance, import manuel d'une archive pour les sites isolés,
  purge des archives ([#13](https://github.com/leblanc-simon/lotor/pull/13)).
- Page de confirmation des actions irréversibles, plan du site, titres de page distincts
  ([#14](https://github.com/leblanc-simon/lotor/pull/14)).
- Unité systemd du serveur, workflow de publication et cible `make release`, guide
  d'exploitation complété (installation, sauvegarde et restauration, mise à jour,
  supervision), guides de démarrage en français et en anglais
  ([#16](https://github.com/leblanc-simon/lotor/pull/16)).

### Sécurité

- Revue de sécurité du lot 1 (OWASP Risk Rating, aucune faiblesse haute ni critique) et
  corrections : verrouillage par compte des codes TOTP, révocation des jetons personnels
  à toute réinitialisation, mot de passe temporaire imposé après réinitialisation du TOTP,
  durée absolue de session, jeton CSRF lié à la session et protection inter-origines,
  cookies `__Host-`, journaux d'audit en ajout seul, quotas d'ingestion, périmètre
  obligatoire de l'agent dépôt ([#15](https://github.com/leblanc-simon/lotor/pull/15)).

### Accessibilité

- Audit RGAA de tous les écrans du lot 1 : 100 % des critères applicables conformes après
  corrections ([grille](https://github.com/leblanc-simon/lotor/blob/main/docs/accessibilite/grille-rgaa-lot1.md),
  [#14](https://github.com/leblanc-simon/lotor/pull/14)).

[Non publié]: https://github.com/leblanc-simon/lotor/compare/v0.3.5...HEAD
[0.3.5]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.5
[0.3.4]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.4
[0.3.3]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.3
[0.3.2]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.2
[0.3.1]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.1
[0.3.0]: https://github.com/leblanc-simon/lotor/releases/tag/v0.3.0
[0.2.1]: https://github.com/leblanc-simon/lotor/releases/tag/v0.2.1
[0.2.0]: https://github.com/leblanc-simon/lotor/releases/tag/v0.2.0
[0.1.0]: https://github.com/leblanc-simon/lotor/releases/tag/v0.1.0
