package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"time"
	"unicode/utf8"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"

	"leblanc.io/open-go-base/i18n"

	"leblanc.io/lotor/internal/api"
	"leblanc.io/lotor/internal/locale"
	"leblanc.io/lotor/internal/pagination"
	"leblanc.io/lotor/internal/tenant"
	"leblanc.io/lotor/internal/web/middleware"
)

// Bornes des réponses.
const (
	defaultPage = 20
	maxPage     = 50
	// maxResult borne le JSON d'une réponse : au-delà, elle encombre le contexte de l'agent.
	maxResult = 64 << 10

	maxDescription = 2000
	maxComment     = 1000
	maxText        = 500 // chemins, noms, versions
	maxLocations   = 5
	maxVersions    = 10
)

type metrics struct {
	calls    *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func newMetrics(reg prometheus.Registerer) *metrics {
	m := &metrics{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "lotor", Subsystem: "mcp", Name: "tool_calls_total",
			Help: "MCP tool calls, by tool and outcome (ok, refused, error).",
		}, []string{"tool", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "lotor", Subsystem: "mcp", Name: "tool_duration_seconds",
			Help:    "MCP tool call duration, by tool.",
			Buckets: prometheus.DefBuckets,
		}, []string{"tool"}),
	}
	reg.MustRegister(m.calls, m.duration)
	return m
}

// toolset porte les outils et ce qu'ils lisent.
type toolset struct {
	Options
	metrics *metrics
}

// paged est un argument de liste : le nombre d'éléments demandés.
type paged interface{ size() *int }

// counted est une réponse qui sait combien d'éléments elle porte, pour le journal.
type counted interface{ count() int }

// addTool enregistre un outil. fn reçoit l'accès du compte et le nombre d'éléments à
// rendre ; elle est rappelée avec un nombre plus petit si sa réponse dépasse maxResult, si
// bien que les curseurs restent exacts.
func addTool[In paged, Out counted](t *toolset, s *sdk.Server, loc *i18n.Localizer, name, description string,
	fn func(ctx context.Context, acc tenant.Access, in In, limit int) (Out, error)) {
	closed := false
	sdk.AddTool(s, &sdk.Tool{
		Name: name, Title: loc.T("mcp.tool." + name), Description: description,
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &closed, OpenWorldHint: &closed},
	}, func(ctx context.Context, _ *sdk.CallToolRequest, in In) (*sdk.CallToolResult, Out, error) {
		start := time.Now()
		callCtx, cancel := context.WithTimeout(ctx, t.Timeout)
		defer cancel()
		out, err := call(callCtx, in, fn)
		if err != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			// Le pilote PostgreSQL peut rendre sa propre erreur d'annulation.
			err = context.DeadlineExceeded
		}
		elapsed := time.Since(start)

		p, _ := api.PrincipalFrom(ctx)
		log := middleware.Logger(ctx, t.Logger).With("tool", name, "token", p.PublicID, "duration", elapsed)
		outcome := "ok"
		var shown error
		if err == nil {
			log.Info("outil mcp", "outcome", outcome, "results", out.count())
		} else {
			l := localizer(ctx, loc)
			key, message, refused := refusal(l, err)
			if refused {
				outcome = "refused"
				log.Info("outil mcp", "outcome", outcome, "key", key)
			} else {
				outcome, message = "error", internalMessage(ctx, l)
				log.Error("outil mcp", "outcome", outcome, "err", err)
			}
			shown = errors.New(key + ": " + message)
		}
		t.metrics.calls.WithLabelValues(name, outcome).Inc()
		t.metrics.duration.WithLabelValues(name).Observe(elapsed.Seconds())
		return nil, out, shown
	})
}

func localizer(ctx context.Context, fallback *i18n.Localizer) *i18n.Localizer {
	if l, ok := locale.FromContext(ctx); ok {
		return l
	}
	return fallback
}

// call exécute un outil en réduisant sa page jusqu'à tenir dans maxResult. Une panique est
// rendue en erreur : le SDK appelle les outils hors de la portée du middleware qui les
// reprend, elle arrêterait le serveur.
func call[In paged, Out counted](ctx context.Context, in In, fn func(context.Context, tenant.Access, In, int) (Out, error)) (out Out, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("mcp: panique : %v\n%s", v, debug.Stack())
		}
	}()
	acc, ok := tenant.AccessFrom(ctx)
	if !ok {
		return out, errors.New("mcp: requête sans accès établi par la garde")
	}
	limit, err := pagination.Limit(in.size(), defaultPage, maxPage)
	if err != nil {
		return out, err
	}
	for {
		if out, err = fn(ctx, acc, in, limit); err != nil {
			return out, err
		}
		body, err := json.Marshal(out)
		if err != nil {
			return out, err
		}
		if len(body) <= maxResult {
			return out, nil
		}
		if limit == 1 {
			return out, &toolError{key: KeyTooLarge}
		}
		limit /= 2
	}
}

// cut coupe un texte libre à n caractères et indique s'il l'a fait.
func cut(s string, n int) (string, bool) {
	if len(s) <= n || utf8.RuneCountInString(s) <= n {
		return s, false
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos] + "…", true
		}
		i++
	}
	return s, false
}

// short coupe un texte court par nature (nom, version, chemin).
func short(s string) string {
	s, _ = cut(s, maxText)
	return s
}

// first renvoie les n premiers éléments, jamais nil : le schéma d'une liste exclut null.
func first[T any](s []T, n int) []T {
	if len(s) > n {
		s = s[:n]
	}
	return append([]T{}, s...)
}
