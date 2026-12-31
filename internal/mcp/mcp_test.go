package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/text/language"

	"leblanc.io/lotor/internal/locale"
	"leblanc.io/lotor/internal/pagination"
	"leblanc.io/lotor/internal/tenant"
	"leblanc.io/lotor/locales"
)

var update = flag.Bool("update", false, "réécrit testdata/tools.json")

func testToolset(t *testing.T, logs *bytes.Buffer) *toolset {
	t.Helper()
	cat, err := locale.New(locales.FS, ".", "fr")
	if err != nil {
		t.Fatal(err)
	}
	return &toolset{Options: Options{Catalog: cat, Logger: slog.New(slog.NewJSONHandler(logs, nil)), Version: "test", Timeout: time.Second},
		metrics: newMetrics(prometheus.NewRegistry())}
}

func testAccess(t *testing.T) tenant.Access {
	t.Helper()
	id, err := tenant.NewOrgID()
	if err != nil {
		t.Fatal(err)
	}
	return tenant.Access{Org: id, Slug: "org-a"}
}

// connect relie un client en mémoire à s ; withAccess pose l'accès qu'établit la garde.
func connect(t *testing.T, s *sdk.Server, withAccess bool) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	if withAccess {
		ctx = tenant.WithAccess(ctx, testAccess(t))
	}
	st, ct := sdk.NewInMemoryTransports()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	c, err := sdk.NewClient(&sdk.Implementation{Name: "t", Version: "1"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestToolDefinitions compare ce que voit un agent (noms, descriptions, schémas) à une copie
// de référence : go test ./internal/mcp -run ToolDefinitions -update la réécrit.
func TestToolDefinitions(t *testing.T) {
	ts := testToolset(t, &bytes.Buffer{})
	res, err := connect(t, ts.server(language.English), false).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if a := tool.Annotations; a == nil || !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint {
			t.Errorf("%s n'est pas annoncé en lecture seule", tool.Name)
		}
		if strings.HasPrefix(tool.Title, "mcp.") || tool.Title == "" {
			t.Errorf("%s : titre %q", tool.Name, tool.Title)
		}
	}
	got, err := json.MarshalIndent(res.Tools, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "tools.json")
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("les outils ont changé : relire le diff de %s après -update", path)
	}
	fr, err := connect(t, ts.server(language.French), false).ListTools(context.Background(), nil)
	if err != nil || fr.Tools[0].Title == res.Tools[0].Title {
		t.Errorf("titres non traduits : %v, %v", fr, err)
	}
}

type fakeIn struct {
	page
	Secret string `json:"secret,omitempty"`
}

type fakeOut struct {
	Items []string `json:"items"`
}

func (o fakeOut) count() int { return len(o.Items) }

// TestToolEnvelope : panique, délai et erreur interne deviennent des résultats en erreur qui
// ne disent rien de leur cause ; ni arguments ni contenu au journal.
func TestToolEnvelope(t *testing.T) {
	logs := &bytes.Buffer{}
	ts := testToolset(t, logs)
	ts.Timeout = 50 * time.Millisecond
	s := sdk.NewServer(&sdk.Implementation{Name: "t", Version: "1"}, nil)
	loc := ts.Catalog.Localizer(language.French)
	behaviours := map[string]func(context.Context) (fakeOut, error){
		"get_overview":  func(context.Context) (fakeOut, error) { panic("boum") },
		"list_projects": func(ctx context.Context) (fakeOut, error) { <-ctx.Done(); return fakeOut{}, errors.New("annulée") },
		"list_findings": func(context.Context) (fakeOut, error) { return fakeOut{}, errors.New("détail interne") },
		"get_finding":   func(context.Context) (fakeOut, error) { return fakeOut{Items: []string{"contenu-lu"}}, nil },
	}
	for name, f := range behaviours {
		addTool(ts, s, loc, name, "test", func(ctx context.Context, _ tenant.Access, _ fakeIn, _ int) (fakeOut, error) { return f(ctx) })
	}
	c := connect(t, s, true)
	for name, want := range map[string]struct{ text, outcome string }{
		"get_overview": {"error.internal: ", "error"}, "list_projects": {"error.mcp.timeout: ", "refused"},
		"list_findings": {"error.internal: ", "error"}, "get_finding": {`{"items":["contenu-lu"]}`, "ok"},
	} {
		res, err := c.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: map[string]any{"secret": "valeur-secrete"}})
		if err != nil {
			t.Fatal(err)
		}
		text := res.Content[0].(*sdk.TextContent).Text
		if !strings.HasPrefix(text, want.text) || res.IsError != (want.outcome != "ok") ||
			strings.Contains(text, "boum") || strings.Contains(text, "détail interne") {
			t.Errorf("%s : %v %s", name, res.IsError, text)
		}
		if n := testutil.ToFloat64(ts.metrics.calls.WithLabelValues(name, want.outcome)); n != 1 {
			t.Errorf("%s : %v appels « %s »", name, n, want.outcome)
		}
	}
	if s := logs.String(); strings.Contains(s, "valeur-secrete") || strings.Contains(s, "contenu-lu") || !strings.Contains(s, "boum") {
		t.Errorf("journal : %s", s)
	}
}

func TestCallShrinksAndBounds(t *testing.T) {
	ctx := tenant.WithAccess(context.Background(), testAccess(t))
	n := 50
	item := strings.Repeat("x", 4<<10)
	list := func(_ context.Context, _ tenant.Access, _ fakeIn, limit int) (fakeOut, error) {
		out := fakeOut{}
		for range limit {
			out.Items = append(out.Items, item)
		}
		return out, nil
	}
	out, err := call(ctx, fakeIn{page: page{Limit: &n}}, list)
	if err != nil || len(out.Items) != 12 {
		t.Errorf("réponse réduite à %d éléments, %v", len(out.Items), err)
	}
	item = strings.Repeat("x", maxResult)
	var te *toolError
	if _, err := call(ctx, fakeIn{}, list); !errors.As(err, &te) || te.key != KeyTooLarge {
		t.Errorf("élément trop gros : %v", err)
	}
	for _, bad := range []int{0, 51} {
		var le *pagination.LimitError
		if _, err := call(ctx, fakeIn{page: page{Limit: &bad}}, list); !errors.As(err, &le) || le.Max != maxPage {
			t.Errorf("limite %d : %v", bad, err)
		}
	}
	// Sans accès établi par la garde, rien ne s'exécute.
	if _, err := call(context.Background(), fakeIn{}, list); err == nil {
		t.Error("appel sans accès accepté")
	}
}

func TestCut(t *testing.T) {
	for _, c := range []struct {
		in, want string
		cut      bool
	}{{"", "", false}, {"été", "été", false}, {"étés", "été…", true}, {"日本語版", "日本語…", true}} {
		if got, ok := cut(c.in, 3); got != c.want || ok != c.cut {
			t.Errorf("cut(%q) = %q, %v", c.in, got, ok)
		}
	}
}
