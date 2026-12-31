// Package mcptest donne aux tests un client du protocole MCP : internal/web, qui teste le
// vrai routeur, n'importe pas le SDK lui-même (internal/archtest).
package mcptest

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Versions de la spécification contrôlées par les tests.
const (
	Latest = "2026-07-28" // sans session
	Older  = "2025-06-18" // avec initialize
)

// Client est une connexion d'un agent au serveur MCP.
type Client struct {
	t       testing.TB
	session *sdk.ClientSession
}

// Tool est un outil annoncé par le serveur.
type Tool struct {
	Name, Title, Description string
	ReadOnly                 bool
	// Definition est l'annonce complète, schémas compris.
	Definition json.RawMessage
}

// Result est la réponse d'un outil.
type Result struct {
	IsError bool
	Text    string
	JSON    json.RawMessage
}

type transport struct{ header http.Header }

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.header {
		r.Header[k] = v
	}
	return http.DefaultTransport.RoundTrip(r)
}

// Dial connecte un client à endpoint avec le jeton token et la version version de la
// spécification. lang est la langue demandée (vide : aucune).
func Dial(t testing.TB, endpoint, token, version, lang string) (*Client, error) {
	h := http.Header{"Authorization": {"Bearer " + token}}
	if lang != "" {
		h.Set("Accept-Language", lang)
	}
	c := sdk.NewClient(&sdk.Implementation{Name: "lotor-test", Version: "1"}, nil)
	s, err := c.Connect(context.Background(), &sdk.StreamableClientTransport{Endpoint: endpoint,
		HTTPClient: &http.Client{Transport: transport{h}}, MaxRetries: -1, DisableStandaloneSSE: true},
		&sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = s.Close() })
	return &Client{t, s}, nil
}

// Tools liste les outils annoncés.
func (c *Client) Tools() []Tool {
	c.t.Helper()
	res, err := c.session.ListTools(context.Background(), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	var out []Tool
	for _, tool := range res.Tools {
		def, err := json.Marshal(tool)
		if err != nil {
			c.t.Fatal(err)
		}
		out = append(out, Tool{Name: tool.Name, Title: tool.Title, Description: tool.Description,
			ReadOnly: tool.Annotations != nil && tool.Annotations.ReadOnlyHint, Definition: def})
	}
	return out
}

// Call appelle un outil.
func (c *Client) Call(name string, args map[string]any) Result {
	c.t.Helper()
	res, err := c.session.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		c.t.Fatalf("%s : %v", name, err)
	}
	out := Result{IsError: res.IsError}
	for _, content := range res.Content {
		if text, ok := content.(*sdk.TextContent); ok {
			out.Text += text.Text
		}
	}
	if res.StructuredContent != nil {
		if out.JSON, err = json.Marshal(res.StructuredContent); err != nil {
			c.t.Fatal(err)
		}
	}
	return out
}
