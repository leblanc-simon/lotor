package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"leblanc.io/open-go-base/ratelimit"

	"leblanc.io/lotor/internal/account"
	"leblanc.io/lotor/internal/api/problem"
	"leblanc.io/lotor/internal/locale"
	"leblanc.io/lotor/internal/org"
	"leblanc.io/lotor/internal/tenant"
	"leblanc.io/lotor/internal/web/middleware"
)

// GuardOptions décrit la garde des routes de /api/v1/orgs/{org} ouvertes par le jeton d'un
// compte : l'API utilisateur et le serveur MCP.
type GuardOptions struct {
	// Authenticate vérifie le jeton d'une nature (account.Service.AuthenticateToken ou
	// AuthenticateMCPToken).
	Authenticate func(ctx context.Context, raw string) (account.TokenPrincipal, error)
	Orgs         *org.Service
	Catalog      *locale.Catalog
	Logger       *slog.Logger
	// RateLimit borne les requêtes par minute et par jeton, FailureRateLimit les jetons
	// refusés par minute et par IP (0 : sans limite).
	RateLimit        int
	FailureRateLimit int
	TrustedProxies   []string
}

type tokenGuard struct {
	GuardOptions
	refuse http.Handler
}

type accountTokenKey struct{}

// PrincipalFrom renvoie le compte et le jeton établis par NewGuard.
func PrincipalFrom(ctx context.Context) (account.TokenPrincipal, bool) {
	p, ok := ctx.Value(accountTokenKey{}).(account.TokenPrincipal)
	return p, ok
}

// NewGuard renvoie la chaîne qui vérifie, à chaque requête, le jeton, sa limite de débit et
// l'accès du compte à l'organisation de l'URL. Elle place dans le contexte le principal
// (PrincipalFrom) et l'accès (tenant.AccessFrom).
func NewGuard(o GuardOptions) (chi.Middlewares, error) {
	if o.Authenticate == nil || o.Orgs == nil || o.Catalog == nil || o.Logger == nil {
		return nil, errors.New("api: dépendances de la garde incomplètes")
	}
	g := &tokenGuard{GuardOptions: o}
	tooMany := problem.Handler(o.Catalog, http.StatusTooManyRequests, problem.KeyTooManyRequests)
	perToken, err := ratelimit.New(o.RateLimit, o.TrustedProxies, ratelimit.WithLimitHandler(tooMany),
		ratelimit.WithKeyFunc(func(r *http.Request) string {
			if p, ok := PrincipalFrom(r.Context()); ok {
				return p.RateKey()
			}
			return ""
		}))
	if err != nil {
		return nil, err
	}
	failures, err := ratelimit.New(o.FailureRateLimit, o.TrustedProxies, ratelimit.WithLimitHandler(tooMany))
	if err != nil {
		return nil, err
	}
	g.refuse = failures.Middleware(http.HandlerFunc(g.writeRefusal))
	return chi.Middlewares{g.authenticate, perToken.Middleware, g.orgGuard}, nil
}

// authenticate vérifie le jeton ; un refus répond 401 (limité par IP).
func (g *tokenGuard) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := g.Authenticate(r.Context(), bearer(r))
		if err != nil {
			var te *account.TokenError
			if !errors.As(err, &te) {
				g.internal(w, r, err)
				return
			}
			g.refuse.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), refusalKey{}, te.Key)))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accountTokenKey{}, p)))
	})
}

func (g *tokenGuard) writeRefusal(w http.ResponseWriter, r *http.Request) {
	key, _ := r.Context().Value(refusalKey{}).(string)
	if key == "" {
		key = account.KeyTokenInvalid
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="lotor"`)
	problem.Write(w, r, g.Catalog, http.StatusUnauthorized, key, nil)
}

// orgGuard vérifie, à chaque requête, que le propriétaire du jeton est membre de
// l'organisation de l'URL (active), et qu'un jeton lié à une organisation est bien celui de
// celle-ci : sinon 404, comme l'interface, pour ne rien révéler. Ses rôles d'équipe du
// moment bornent ce que le jeton voit (ADR 0034).
func (g *tokenGuard) orgGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		acc, err := g.Orgs.Access(r.Context(), chi.URLParam(r, "org"), p.UserID)
		if errors.Is(err, org.ErrNoAccess) || err == nil && !p.Org.IsZero() && p.Org != acc.Org {
			problem.Write(w, r, g.Catalog, http.StatusNotFound, problem.KeyNotFound, nil)
			return
		}
		if err != nil {
			g.internal(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(tenant.WithAccess(r.Context(), acc)))
	})
}

func (g *tokenGuard) internal(w http.ResponseWriter, r *http.Request, err error) {
	middleware.Logger(r.Context(), g.Logger).Error("garde de l'api", "err", err)
	problem.Write(w, r, g.Catalog, http.StatusInternalServerError, problem.KeyInternal, nil)
}
