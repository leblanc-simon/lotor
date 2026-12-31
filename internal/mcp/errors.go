package mcp

import (
	"context"
	"errors"
	"strings"

	"leblanc.io/open-go-base/i18n"

	"leblanc.io/lotor/internal/account"
	"leblanc.io/lotor/internal/api/problem"
	"leblanc.io/lotor/internal/finding"
	"leblanc.io/lotor/internal/pagination"
	"leblanc.io/lotor/internal/project"
	"leblanc.io/lotor/internal/search"
	"leblanc.io/lotor/internal/triage"
	"leblanc.io/lotor/internal/vuln"
	"leblanc.io/lotor/internal/web/middleware"
)

// Clés d'erreur du serveur MCP : stables, traduites par <clé>.title et <clé>.text.
const (
	// Refus de la requête (problème RFC 9457).
	KeyDisabled = "error.mcp.disabled"
	KeyOrigin   = "error.mcp.origin"
	KeyBatch    = "error.mcp.batch"
	// Erreurs d'outil (résultat isError).
	KeyProjectNotFound       = "error.mcp.project_not_found"
	KeyFindingNotFound       = "error.mcp.finding_not_found"
	KeyVulnerabilityNotFound = "error.mcp.vulnerability_not_found"
	KeyRefInvalid            = "error.mcp.ref_invalid"
	KeyArgumentInvalid       = "error.mcp.argument_invalid"
	KeyTimeout               = "error.mcp.timeout"
	KeyTooLarge              = "error.mcp.too_large"
)

// Keys liste les clés du paquet, pour les tests de traduction.
func Keys() []string {
	return []string{KeyDisabled, KeyOrigin, KeyBatch, KeyProjectNotFound, KeyFindingNotFound, KeyVulnerabilityNotFound,
		KeyRefInvalid, KeyArgumentInvalid, KeyTimeout, KeyTooLarge}
}

// toolError est un refus dont la cause est l'appel lui-même ; l'agent peut le corriger.
type toolError struct {
	key    string
	params map[string]any
}

func (e *toolError) Error() string { return e.key }

// badArgument refuse la valeur d'un argument et dit celles qui sont acceptées.
func badArgument[T ~string](name string, allowed []T) error {
	values := make([]string, len(allowed))
	for i, v := range allowed {
		values[i] = string(v)
	}
	return &toolError{KeyArgumentInvalid, map[string]any{"Argument": name, "Allowed": strings.Join(values, ", ")}}
}

// refusal renvoie la clé et le message traduit d'une erreur due à l'appel ; ok est faux pour
// une erreur interne, dont le détail reste au journal.
func refusal(loc *i18n.Localizer, err error) (key, message string, ok bool) {
	var te *toolError
	var le *pagination.LimitError
	switch {
	case errors.As(err, &te):
	case errors.As(err, &le):
		te = &toolError{problem.KeyInvalidLimit, map[string]any{"Max": le.Max}}
	case errors.Is(err, pagination.ErrInvalidCursor):
		te = &toolError{key: problem.KeyInvalidCursor}
	case errors.Is(err, project.ErrNotFound):
		te = &toolError{key: KeyProjectNotFound}
	case errors.Is(err, finding.ErrNotFound), errors.Is(err, triage.ErrNotFound):
		te = &toolError{key: KeyFindingNotFound}
	case errors.Is(err, vuln.ErrNotFound):
		te = &toolError{key: KeyVulnerabilityNotFound}
	case errors.Is(err, context.DeadlineExceeded):
		te = &toolError{key: KeyTimeout}
	default:
		if e, found := search.IsError(err); found {
			te = &toolError{key: e.Key}
			break
		}
		if v, found := account.IsValidation(err); found {
			return v.Key, loc.T(v.Key), true
		}
		return problem.KeyInternal, "", false
	}
	if te.params == nil {
		return te.key, loc.T(te.key + ".text"), true
	}
	return te.key, loc.T(te.key+".text", te.params), true
}

// internalMessage est le seul texte montré d'une erreur interne, avec l'identifiant qui
// permet de la retrouver au journal.
func internalMessage(ctx context.Context, loc *i18n.Localizer) string {
	return loc.T(problem.KeyInternal+".text") + " (request_id: " + middleware.RequestIDFrom(ctx) + ")"
}
