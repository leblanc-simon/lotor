package finding

import (
	"slices"
	"testing"

	"leblanc.io/lotor/internal/version/grypeversion"
	"leblanc.io/lotor/internal/vuln"
)

func row(purl, installed, id string, risk float64, fixed ...string) Row {
	return Row{ComponentPURL: purl, ComponentName: purl, ComponentVersion: installed, VulnID: id, Risk: risk,
		Severity: vuln.SeverityHigh, FixedVersions: fixed}
}

func TestFixTarget(t *testing.T) {
	for _, c := range []struct {
		name, purl, installed string
		fixed                 [][]string
		target                string
		candidates            []string
		fixedCount, unfixed   int
	}{
		{"une seule version", "pkg:npm/a@1.0.0", "1.0.0", [][]string{{"1.0.1"}}, "1.0.1", nil, 1, 0},
		{"la plus grande des versions requises", "pkg:npm/a@1.0.0", "1.0.0", [][]string{{"1.0.1"}, {"1.4.0"}, {"1.2.0"}}, "1.4.0", nil, 3, 0},
		{"reste sur la branche installée", "pkg:npm/a@1.2.0", "1.2.0", [][]string{{"2.0.1", "1.2.5"}, {"1.2.6", "2.0.0"}}, "1.2.6", nil, 2, 0},
		// 2.0.0 dépasse 1.2.5 mais la branche 2 n'est corrigée qu'en 2.0.1.
		{"version postérieure encore touchée", "pkg:npm/a@1.2.0", "1.2.0", [][]string{{"1.2.5", "2.0.1"}, {"2.0.0"}}, "2.0.1", nil, 2, 0},
		{"branche ambiguë écartée", "pkg:npm/a@1.2.0", "1.2.0", [][]string{{"1.2.5", "1.4.1"}, {"1.3.0"}}, "1.4.1", nil, 2, 0},
		{"versions antérieures ignorées", "pkg:npm/a@2.0.0", "2.0.0", [][]string{{"1.9.9", "2.0.3"}}, "2.0.3", nil, 1, 0},
		{"corrigé ailleurs seulement", "pkg:npm/a@2.0.0", "2.0.0", [][]string{{"1.9.9"}}, "", nil, 0, 1},
		{"sans correctif", "pkg:npm/a@1.0.0", "1.0.0", [][]string{{}}, "", nil, 0, 1},
		{"correctif partiel", "pkg:npm/a@1.0.0", "1.0.0", [][]string{{}, {"1.1.0"}}, "1.1.0", nil, 1, 1},
		{"version installée illisible", "pkg:npm/a@latest", "latest", [][]string{{"1.0.1"}, {"1.2.0"}}, "", []string{"1.0.1", "1.2.0"}, 2, 0},
		{"version corrigée illisible", "pkg:npm/a@1.0.0", "1.0.0", [][]string{{"next"}, {"1.2.0"}}, "", []string{"1.2.0", "next"}, 2, 0},
		{"époque Debian", "pkg:deb/debian/a@1:2.0-1", "1:2.0-1", [][]string{{"1:2.0-1+deb12u2"}, {"1:2.0-1+deb12u10"}}, "1:2.0-1+deb12u10", nil, 2, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var rows []Row
			for i, f := range c.fixed {
				rows = append(rows, row(c.purl, c.installed, string(rune('A'+i)), 1, f...))
			}
			got := Fixes(rows, grypeversion.New())
			if len(got) != 1 {
				t.Fatalf("%d groupes", len(got))
			}
			f := got[0]
			if f.Target != c.target || !slices.Equal(f.Candidates, c.candidates) || len(f.Fixed) != c.fixedCount || len(f.Unfixed) != c.unfixed {
				t.Errorf("cible %q, candidates %q, %d corrigés, %d sans correctif", f.Target, f.Candidates, len(f.Fixed), len(f.Unfixed))
			}
		})
	}
}

func TestFixesOrderAndCursor(t *testing.T) {
	kev := row("pkg:npm/kev@1", "1.0.0", "K", 2, "1.0.1")
	kev.KEV, kev.Severity = true, vuln.SeverityLow
	critical := row("pkg:npm/b@1", "1.0.0", "Y", 3)
	critical.Severity = vuln.SeverityCritical
	fixes := Fixes([]Row{row("pkg:npm/b@1", "1.0.0", "X", 9), row("pkg:npm/a@1", "1.0.0", "X", 9), critical, kev,
		row("pkg:npm/c@1", "1.0.0", "Z", 1)}, grypeversion.New())
	var names []string
	for _, f := range fixes {
		names = append(names, f.Name)
	}
	if want := []string{"pkg:npm/kev@1", "pkg:npm/a@1", "pkg:npm/b@1", "pkg:npm/c@1"}; !slices.Equal(names, want) {
		t.Fatalf("ordre %v", names)
	}
	if b := fixes[2]; b.Worst != vuln.SeverityCritical || b.Risk != 9 || len(b.Unfixed) != 2 {
		t.Errorf("groupe b : %+v", b)
	}
	for i, f := range fixes {
		if rest := FixesAfter(fixes, f.Cursor()); len(rest) != len(fixes)-i-1 {
			t.Errorf("après %s : %d restants", f.Name, len(rest))
		}
	}
}
