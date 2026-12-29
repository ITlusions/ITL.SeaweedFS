// Package adminoidc implements OIDC login (authorization code + PKCE) for the admin UI.
package adminoidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaweedfs/seaweedfs/weed/iam/oidc"
	"golang.org/x/oauth2"
)

const httpTimeout = 10 * time.Second

// ErrNoRole means the user has no mapped role.
var ErrNoRole = errors.New("adminoidc: no mapped role")

type Config struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
	Scopes                                      []string
	RoleClaim                                   string
	AdminRoles, ReadOnlyRoles                   []string
}

type Identity struct{ Username, Role, IDToken string }

type Authenticator struct {
	cfg    Config
	client *http.Client

	mu   sync.Mutex
	meta *metadata // nil until discovery succeeds
}

type metadata struct {
	Issuer     string `json:"issuer"`
	AuthURL    string `json:"authorization_endpoint"`
	TokenURL   string `json:"token_endpoint"`
	JWKSURI    string `json:"jwks_uri"`
	EndSession string `json:"end_session_endpoint"`

	verifier *oidc.OIDCProvider
}

// New validates cfg and applies defaults. It does no network I/O.
func New(cfg Config) (*Authenticator, error) {
	for _, f := range []struct{ name, value string }{
		{"issuer", cfg.Issuer},
		{"client ID", cfg.ClientID},
		{"client secret", cfg.ClientSecret},
		{"redirect URL", cfg.RedirectURL},
	} {
		if f.value == "" {
			return nil, fmt.Errorf("adminoidc: %s is required", f.name)
		}
	}
	if !secureURL(cfg.Issuer) {
		return nil, fmt.Errorf("adminoidc: issuer must be an https URL (http only for localhost)")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "seaweedfs_roles"
	}
	if len(cfg.AdminRoles) == 0 {
		cfg.AdminRoles = []string{"admin"}
	}
	if len(cfg.ReadOnlyRoles) == 0 {
		cfg.ReadOnlyRoles = []string{"readonly"}
	}
	client := &http.Client{
		Timeout: httpTimeout,
		// Never follow a redirect to an insecure URL.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || !secureURL(req.URL.String()) {
				return errors.New("adminoidc: redirect refused")
			}
			return nil
		},
	}
	return &Authenticator{cfg: cfg, client: client}, nil
}

func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

// discover caches only success, so failures are retried on the next call.
func (a *Authenticator) discover(ctx context.Context) (*metadata, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.meta != nil {
		return a.meta, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimSuffix(a.cfg.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, fmt.Errorf("adminoidc: discovery: %w", err)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("adminoidc: discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("adminoidc: discovery: status %d", resp.StatusCode)
	}
	m := &metadata{}
	if err := json.NewDecoder(resp.Body).Decode(m); err != nil {
		return nil, fmt.Errorf("adminoidc: discovery: %w", err)
	}
	if m.Issuer != a.cfg.Issuer {
		return nil, fmt.Errorf("adminoidc: discovery issuer %q does not match %q", m.Issuer, a.cfg.Issuer)
	}
	for _, u := range []string{m.AuthURL, m.TokenURL, m.JWKSURI} {
		if !secureURL(u) {
			return nil, fmt.Errorf("adminoidc: discovery: missing or insecure endpoint %q", u)
		}
	}
	if m.EndSession != "" && !secureURL(m.EndSession) {
		return nil, fmt.Errorf("adminoidc: discovery: insecure end_session_endpoint")
	}
	m.verifier = oidc.NewOIDCProvider("admin")
	if err := m.verifier.Initialize(&oidc.OIDCConfig{Issuer: a.cfg.Issuer, ClientID: a.cfg.ClientID, JWKSUri: m.JWKSURI}); err != nil {
		return nil, fmt.Errorf("adminoidc: %w", err)
	}
	a.meta = m
	return m, nil
}

func (a *Authenticator) oauthConfig(m *metadata) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.cfg.ClientSecret,
		RedirectURL:  a.cfg.RedirectURL,
		Scopes:       a.cfg.Scopes,
		Endpoint:     oauth2.Endpoint{AuthURL: m.AuthURL, TokenURL: m.TokenURL},
	}
}

// AuthCodeURL returns the authorization URL with state, nonce and PKCE S256.
func (a *Authenticator) AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	if state == "" || nonce == "" || verifier == "" {
		return "", errors.New("adminoidc: state, nonce and verifier are required")
	}
	m, err := a.discover(ctx)
	if err != nil {
		return "", err
	}
	return a.oauthConfig(m).AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Exchange redeems the code and validates the returned ID token.
func (a *Authenticator) Exchange(ctx context.Context, code, verifier, nonce string) (*Identity, error) {
	if code == "" || verifier == "" || nonce == "" {
		return nil, errors.New("adminoidc: code, verifier and nonce are required")
	}
	m, err := a.discover(ctx)
	if err != nil {
		return nil, err
	}
	token, err := a.oauthConfig(m).Exchange(context.WithValue(ctx, oauth2.HTTPClient, a.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("adminoidc: code exchange: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, errors.New("adminoidc: no id_token in response")
	}
	claims, err := m.verifier.ValidateToken(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("adminoidc: id_token: %w", err)
	}
	// The provider also accepts azp; an ID token must name us in aud.
	if !slices.Contains(stringValues(claims.Claims["aud"]), a.cfg.ClientID) {
		return nil, errors.New("adminoidc: id_token audience mismatch")
	}
	got, _ := claims.Claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, errors.New("adminoidc: id_token nonce mismatch")
	}

	id := &Identity{IDToken: raw}
	roles := stringValues(claims.Claims[a.cfg.RoleClaim])
	has := func(want []string) bool {
		return slices.ContainsFunc(roles, func(r string) bool { return r != "" && slices.Contains(want, r) })
	}
	switch {
	case has(a.cfg.AdminRoles):
		id.Role = "admin"
	case has(a.cfg.ReadOnlyRoles):
		id.Role = "readonly"
	default:
		return nil, ErrNoRole
	}
	for _, name := range []string{"preferred_username", "email", "sub"} {
		if v, _ := claims.Claims[name].(string); v != "" {
			id.Username = v
			break
		}
	}
	if id.Username == "" {
		return nil, errors.New("adminoidc: id_token has no usable username")
	}
	return id, nil
}

// stringValues accepts a claim given as a string or an array of strings.
func stringValues(v interface{}) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []interface{}:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// EndSessionURL returns the RP-initiated logout URL, or an error if the IdP has none.
func (a *Authenticator) EndSessionURL(ctx context.Context, idTokenHint, postLogoutRedirect string) (string, error) {
	m, err := a.discover(ctx)
	if err != nil {
		return "", err
	}
	if m.EndSession == "" {
		return "", errors.New("adminoidc: provider has no end_session_endpoint")
	}
	u, err := url.Parse(m.EndSession)
	if err != nil {
		return "", fmt.Errorf("adminoidc: %w", err)
	}
	q := u.Query()
	q.Set("client_id", a.cfg.ClientID)
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
