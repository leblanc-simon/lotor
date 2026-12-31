package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"leblanc.io/open-go-base/mfax"

	"leblanc.io/lotor/internal/account"
	"leblanc.io/lotor/internal/db/crossorg"
	"leblanc.io/lotor/internal/render"
	"leblanc.io/lotor/internal/token"
)

type personalTokenRow struct {
	ID       uuid.UUID
	Name     string
	Prefix   string
	KindKey  string // tokens.type_pat, tokens.type_mcp
	Org      string // organisation d'un jeton MCP
	Created  *stamp
	LastUsed *stamp
	Expires  *stamp
	Revoked  *stamp
	Active   bool
}

type personalTokensView struct {
	render.Page
	Tokens    []personalTokenRow
	Lifetimes []option
	scope     string
	Name      string
	Max       int
	// MCP : l'instance sert le serveur MCP. Scopes : ce que le jeton ouvre — l'API
	// personnelle, ou le serveur MCP d'une organisation qui l'a activé.
	MCP      bool
	Scopes   []tokenScope
	FlashKey string
	Error    formError
	// Plaintext : le jeton qui vient d'être créé, montré une seule fois.
	Plaintext string
	Created   *personalTokenRow
	// ConnectCommand connecte Claude Code avec le jeton MCP qui vient d'être créé.
	ConnectCommand string
}

// tokenScope est un choix de portée : Org vide pour un jeton personnel.
type tokenScope struct {
	Value    string
	Org      string
	Selected bool
}

// scopePersonal est la portée d'un jeton personnel ; une autre valeur est l'identifiant
// d'URL d'une organisation (qui ne contient jamais de « : »).
const scopePersonal = "api:personal"

func personalTokenLifetimes(selected int) []option {
	var out []option
	for _, d := range account.PersonalTokenDays() {
		out = append(out, option{Value: strconv.Itoa(d), LabelKey: "tokens.expiry_" + strconv.Itoa(d), Selected: d == selected})
	}
	return out
}

func patRow(t account.PersonalToken, active bool, orgs []crossorg.OrgRef) personalTokenRow {
	row := personalTokenRow{KindKey: "tokens.type_" + string(t.Kind),
		ID: t.ID, Name: t.Name, Prefix: t.Prefix(), Created: stampAt(t.CreatedAt), LastUsed: stampOf(t.LastUsedAt),
		Expires: dateOf(&t.ExpiresAt), Revoked: stampOf(t.RevokedAt), Active: active}
	for _, o := range orgs {
		if o.Org == t.Org {
			row.Org = o.Name
		}
	}
	return row
}

// mcpOrgs renvoie les organisations du compte où un jeton MCP peut être créé.
func (id *identity) mcpOrgs(r *http.Request) ([]crossorg.OrgRef, error) {
	if !id.MCP {
		return nil, nil
	}
	return id.Orgs.MCPOrgs(r.Context(), viewerFrom(r).state.Orgs)
}

// mcpConnectCommand est la commande qui connecte Claude Code au serveur MCP de
// l'organisation slug.
func (id *identity) mcpConnectCommand(slug, plaintext string) string {
	return "claude mcp add --transport http lotor " + strings.TrimSuffix(id.PublicURL, "/") + "/api/v1/orgs/" + slug +
		`/mcp --header "Authorization: Bearer ` + plaintext + `"`
}

// renderTokens affiche les jetons personnels du compte et le formulaire de création.
func (id *identity) renderTokens(w http.ResponseWriter, r *http.Request, status int, view *personalTokensView) {
	v := viewerFrom(r)
	tokens, err := id.Accounts.PersonalTokens(r.Context(), v.user.ID)
	if err != nil {
		id.serverError(w, r, err)
		return
	}
	mcp, err := id.mcpOrgs(r)
	if err != nil {
		id.serverError(w, r, err)
		return
	}
	view.MCP = id.MCP
	view.Scopes = []tokenScope{{Value: scopePersonal, Selected: view.scope == "" || view.scope == scopePersonal}}
	for _, o := range mcp {
		view.Scopes = append(view.Scopes, tokenScope{Value: o.Slug, Org: o.Name, Selected: view.scope == o.Slug})
	}
	at := time.Now()
	for _, t := range tokens {
		view.Tokens = append(view.Tokens, patRow(t, t.Active(at), v.state.Orgs))
	}
	view.Page = render.Page{TitleKey: "tokens.title", Nav: accountNav("tokens")}
	view.Max = account.MaxPersonalTokens
	if view.Lifetimes == nil {
		view.Lifetimes = personalTokenLifetimes(account.DefaultPersonalTokenDays)
	}
	id.rd.Render(w, r, status, "account/tokens", view)
}

// personalTokens est la page des jetons d'accès personnels du profil.
func (id *identity) personalTokens(w http.ResponseWriter, r *http.Request) {
	id.renderTokens(w, r, http.StatusOK, &personalTokensView{FlashKey: flashKey(r)})
}

// createPersonalToken tire un jeton ; son secret n'est montré que dans cette réponse
// (pas de redirection, page non mise en cache). Un jeton dure jusqu'à un an : sa création
// exige un code TOTP (réauthentification), pour qu'une session volée un instant ne
// devienne pas un accès durable. Les codes faux comptent dans le verrouillage du compte.
func (id *identity) createPersonalToken(w http.ResponseWriter, r *http.Request) {
	if !id.parseForm(w, r) {
		return
	}
	v := viewerFrom(r)
	name := r.PostForm.Get("name")
	days := atoiDefault(r.PostForm.Get("expires_in"), -1)
	scope := r.PostForm.Get("scope")
	refuse := func(fe formError) {
		id.renderTokens(w, r, http.StatusUnprocessableEntity, &personalTokensView{Name: name, Error: fe, scope: scope,
			Lifetimes: personalTokenLifetimes(days)})
	}
	// La portée se vérifie avant le code TOTP, qui ne sert qu'une fois.
	var target *crossorg.OrgRef
	if scope != "" && scope != scopePersonal {
		orgs, err := id.mcpOrgs(r)
		if err != nil {
			id.serverError(w, r, err)
			return
		}
		i := slices.IndexFunc(orgs, func(o crossorg.OrgRef) bool { return o.Slug == scope })
		if i < 0 {
			refuse(formError{Field: "org", Key: account.KeyTokenOrgInvalid})
			return
		}
		target = &orgs[i]
	}
	ok, err := id.mfa.Confirm(r, v.user, strings.TrimSpace(r.PostForm.Get("code")))
	switch {
	case errors.Is(err, mfax.ErrLocked):
		refuse(formError{Field: "code", Key: "tokens.error.locked"})
		return
	case err != nil:
		id.serverError(w, r, err)
		return
	case !ok:
		refuse(formError{Field: "code", Key: "tokens.error.invalid_code"})
		return
	}
	var t account.PersonalToken
	var issued token.Issued
	if target != nil {
		t, issued, err = id.Accounts.CreateMCPToken(r.Context(), id.actor(r), v.user.ID, target.Org, name, days)
	} else {
		t, issued, err = id.Accounts.CreatePersonalToken(r.Context(), id.actor(r), v.user.ID, name, days)
	}
	if err != nil {
		if fe, ok := validationOf(err); ok {
			refuse(fe)
			return
		}
		id.serverError(w, r, err)
		return
	}
	row := patRow(t, true, v.state.Orgs)
	view := &personalTokensView{Plaintext: issued.Plaintext, Created: &row}
	if target != nil && id.PublicURL != "" {
		view.ConnectCommand = id.mcpConnectCommand(target.Slug, issued.Plaintext)
	}
	id.renderTokens(w, r, http.StatusOK, view)
}

// revokePersonalToken révoque un jeton du compte ; un jeton d'un autre compte n'existe pas
// pour lui (404).
func (id *identity) revokePersonalToken(w http.ResponseWriter, r *http.Request) {
	tid, err := uuid.Parse(chi.URLParam(r, "tokenID"))
	if err != nil {
		id.rd.Error(w, r, http.StatusNotFound)
		return
	}
	err = id.Accounts.RevokePersonalToken(r.Context(), id.actor(r), viewerFrom(r).user.ID, tid)
	switch {
	case errors.Is(err, account.ErrTokenNotFound):
		id.rd.Error(w, r, http.StatusNotFound)
	case err != nil:
		id.serverError(w, r, err)
	default:
		redirectDone(w, r, pathTokens, "personal_token_revoked")
	}
}
