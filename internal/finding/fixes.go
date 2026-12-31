package finding

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"leblanc.io/lotor/internal/db"
	"leblanc.io/lotor/internal/sbom"
	"leblanc.io/lotor/internal/tenant"
	"leblanc.io/lotor/internal/version"
	"leblanc.io/lotor/internal/vuln"
)

// FixRowsMax borne les constats lus pour calculer les correctifs d'un projet ; les plus
// risqués sont lus d'abord.
const FixRowsMax = 5000

// Fix regroupe les constats d'un composant (une version exacte, dans une référence) et la
// mise à jour qui les corrige (T29).
type Fix struct {
	RefID     uuid.UUID
	RefKind   string
	RefName   string
	Name      string
	Version   string
	PURL      string
	Type      string
	Locations []sbom.Location
	// Target est la plus petite version connue qui corrige tous les constats de Fixed ;
	// vide si aucun constat n'a de correctif, ou si une version est illisible dans
	// l'écosystème : Candidates donne alors les versions corrigées telles quelles.
	Target     string
	Candidates []string
	// Fixed et Unfixed partagent les constats selon que Target (ou à défaut une version
	// publiée) les corrige, par risque décroissant.
	Fixed   []Row
	Unfixed []Row
	Worst   vuln.Severity
	KEV     bool
	Risk    float64
}

// Fixes regroupe des constats ouverts par référence et composant exact, et propose pour
// chacun une version cible. Tri : KEV d'abord, puis risque décroissant, puis nom.
func Fixes(rows []Row, c version.Comparer) []Fix {
	type key struct {
		ref  uuid.UUID
		purl string
	}
	groups := map[key][]Row{}
	for _, r := range rows {
		k := key{r.RefID, r.ComponentPURL}
		groups[k] = append(groups[k], r)
	}
	out := make([]Fix, 0, len(groups))
	for _, g := range groups {
		out = append(out, fixOf(g, c))
	}
	slices.SortFunc(out, compareFixes)
	return out
}

// compareFixes est l'ordre total des correctifs, celui de leur pagination.
func compareFixes(a, b Fix) int {
	if a.KEV != b.KEV {
		if a.KEV {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(b.Risk, a.Risk), cmp.Compare(a.Name, b.Name), cmp.Compare(a.PURL, b.PURL),
		slices.Compare(a.RefID[:], b.RefID[:]))
}

func fixOf(rows []Row, c version.Comparer) Fix {
	slices.SortFunc(rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(b.Risk, a.Risk), cmp.Compare(a.VulnID, b.VulnID))
	})
	r := rows[0]
	f := Fix{RefID: r.RefID, RefKind: r.RefKind, RefName: r.RefName, Name: r.ComponentName, Version: r.ComponentVersion,
		PURL: r.ComponentPURL, Type: r.ComponentType, Locations: r.Locations, Worst: r.Severity}
	scheme := version.ForPURLType(purlType(r.ComponentPURL))
	installed := version.Valid(c, scheme, r.ComponentVersion)
	readable := installed
	var fixes [][]string // versions corrigées de chaque constat de Fixed, triées
	var all []string
	for _, r := range rows {
		f.KEV, f.Risk = f.KEV || r.KEV, max(f.Risk, r.Risk)
		if r.Severity.Rank() > f.Worst.Rank() {
			f.Worst = r.Severity
		}
		if len(r.FixedVersions) == 0 {
			f.Unfixed = append(f.Unfixed, r)
			continue
		}
		all = append(all, r.FixedVersions...)
		sorted, unreadable := version.Sort(c, scheme, r.FixedVersions)
		if installed {
			sorted = slices.DeleteFunc(sorted, func(v string) bool { return compare(c, scheme, v, r.ComponentVersion) <= 0 })
		}
		switch {
		case len(sorted) > 0:
			fixes = append(fixes, sorted)
		case len(unreadable) > 0:
			readable = false
		default:
			// Corrigé dans une version antérieure seulement (autre branche) : aucune mise à
			// jour ne corrige ce constat.
			f.Unfixed = append(f.Unfixed, r)
			continue
		}
		f.Fixed = append(f.Fixed, r)
	}
	if readable && len(fixes) > 0 {
		f.Target = target(fixes, scheme, c)
		return f
	}
	if len(f.Fixed) > 0 {
		slices.Sort(all)
		f.Candidates = slices.Compact(all)
	}
	return f
}

// target choisit la plus petite des versions corrigées qui corrige tous les constats. La
// plus grande convient toujours : une cible existe.
func target(fixes [][]string, s version.Scheme, c version.Comparer) string {
	var all []string
	for _, f := range fixes {
		all = append(all, f...)
	}
	sorted, _ := version.Sort(c, s, all)
	for _, v := range sorted {
		if !slices.ContainsFunc(fixes, func(f []string) bool { return !covers(v, f, s, c) }) {
			return v
		}
	}
	return sorted[len(sorted)-1]
}

// covers indique si passer à la version v corrige un constat dont les versions corrigées
// sont fixed (triées, une par branche maintenue). Au moins égale à la dernière, v le
// corrige. Entre deux branches, être plus grande ne suffit pas : 2.0.0 est postérieure à
// 1.2.5 mais reste touchée si la branche 2 n'est corrigée qu'en 2.0.1. v compte alors comme
// corrigée seulement si elle ressemble plus à la branche corrigée qu'à la suivante ; dans le
// doute, non.
func covers(v string, fixed []string, s version.Scheme, c version.Comparer) bool {
	below := -1
	for i, f := range fixed {
		switch n := compare(c, s, v, f); {
		case n == 0:
			return true
		case n > 0:
			below = i
		}
	}
	if below < 0 {
		return false
	}
	return below == len(fixed)-1 || sharedParts(v, fixed[below]) > sharedParts(v, fixed[below+1])
}

// sharedParts compte les premiers éléments communs de deux versions (1.2.6 et 1.2.5 : 2).
func sharedParts(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(strings.TrimPrefix(s, "v"), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	x, y := split(a), split(b)
	n := 0
	for n < len(x) && n < len(y) && x[n] == y[n] {
		n++
	}
	return n
}

// compare compare deux versions déjà reconnues lisibles.
func compare(c version.Comparer, s version.Scheme, a, b string) int {
	n, _ := c.Compare(s, a, b)
	return n
}

func purlType(purl string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return t
}

// FixFilter restreint les correctifs d'un projet.
type FixFilter struct {
	// RefID : une seule référence (nul : toutes).
	RefID uuid.UUID
	// MinSeverity ne garde que les constats au moins aussi graves (vide : tous).
	MinSeverity vuln.Severity
}

// Fixes renvoie les correctifs des constats ouverts d'un projet, hors « non affecté » et
// « faux positif ». truncated indique que le projet a plus de FixRowsMax constats : les
// moins risqués n'ont pas été lus. L'appelant a vérifié que le compte voit le projet.
func (s *Service) Fixes(ctx context.Context, org tenant.OrgID, projectID uuid.UUID, f FixFilter, c version.Comparer) (fixes []Fix, truncated bool, err error) {
	severities := []string{}
	for _, sev := range vuln.Severities() {
		if f.MinSeverity == "" || sev.Rank() >= f.MinSeverity.Rank() {
			severities = append(severities, string(sev))
		}
	}
	var ref uuid.NullUUID
	if f.RefID != uuid.Nil {
		ref = uuid.NullUUID{UUID: f.RefID, Valid: true}
	}
	var rows []Row
	err = s.read(ctx, org, func(tx *db.OrgTx) error {
		rows, err = scanRows(tx.QueryContext(ctx, `SELECT `+rowColumns+rowFrom+` WHERE f.project_id = $1 AND f.status = 'open'
			  AND ($2::uuid IS NULL OR f.ref_id = $2::uuid) AND f.severity = ANY($3::text[]) AND f.triage_status <> ALL($4::text[])
			ORDER BY f.risk DESC, f.id LIMIT `+strconv.Itoa(FixRowsMax+1), projectID, ref, severities, hiddenStatuses()))
		return err
	})
	if err != nil {
		return nil, false, wrap("correctifs d'un projet", err)
	}
	if len(rows) > FixRowsMax {
		rows, truncated = rows[:FixRowsMax], true
	}
	return Fixes(rows, c), truncated, nil
}

// FixCursor désigne un correctif dans l'ordre de Fixes, pour reprendre après lui.
type FixCursor struct {
	KEV  bool      `json:"k,omitempty"`
	Risk float64   `json:"r"`
	Name string    `json:"n"`
	PURL string    `json:"p"`
	Ref  uuid.UUID `json:"i"`
}

// Cursor renvoie la clé d'ordre du correctif.
func (f Fix) Cursor() FixCursor {
	return FixCursor{KEV: f.KEV, Risk: f.Risk, Name: f.Name, PURL: f.PURL, Ref: f.RefID}
}

// FixesAfter renvoie les correctifs qui suivent le curseur.
func FixesAfter(fixes []Fix, c FixCursor) []Fix {
	at := Fix{KEV: c.KEV, Risk: c.Risk, Name: c.Name, PURL: c.PURL, RefID: c.Ref}
	i := slices.IndexFunc(fixes, func(f Fix) bool { return compareFixes(f, at) > 0 })
	if i < 0 {
		return nil
	}
	return fixes[i:]
}
