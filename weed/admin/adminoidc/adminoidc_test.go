package adminoidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestExchange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idToken, issuer string
	down := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body any
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			if down {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			body = map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "end_session_endpoint": issuer + "/logout"}
		case "/keys":
			body = map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}}
		case "/token":
			if r.FormValue("code_verifier") != "verifier" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body = map[string]string{"access_token": "a", "token_type": "Bearer", "id_token": idToken}
		}
		json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()
	issuer = srv.URL

	a, err := New(Config{Issuer: issuer, ClientID: "cid", ClientSecret: "s", RedirectURL: "http://localhost/cb"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := a.AuthCodeURL(ctx, "st", "n", "verifier"); err == nil {
		t.Fatal("expected discovery failure")
	}
	down = false
	u, err := a.AuthCodeURL(ctx, "st", "n", "verifier")
	if err != nil || !strings.Contains(u, "code_challenge_method=S256") || !strings.Contains(u, "nonce=n") {
		t.Fatalf("auth URL %q: %v", u, err)
	}
	if u, err := a.EndSessionURL(ctx, "hint", "http://localhost/"); err != nil || !strings.Contains(u, "id_token_hint=hint") {
		t.Fatalf("end session %q: %v", u, err)
	}

	cases := []struct {
		name   string
		set    jwt.MapClaims
		method jwt.SigningMethod
		role   string
		noRole bool
	}{
		{name: "admin array", role: "admin"},
		{name: "readonly string", set: jwt.MapClaims{"seaweedfs_roles": "readonly"}, role: "readonly"},
		{name: "admin string", set: jwt.MapClaims{"seaweedfs_roles": "admin"}, role: "admin"},
		{name: "aud array", set: jwt.MapClaims{"aud": []string{"x", "cid"}}, role: "admin"},
		{name: "wrong audience with azp", set: jwt.MapClaims{"aud": "other", "azp": "cid"}},
		{name: "expired", set: jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}},
		{name: "wrong issuer", set: jwt.MapClaims{"iss": "https://evil.example"}},
		{name: "bad nonce", set: jwt.MapClaims{"nonce": "other"}},
		{name: "missing nonce", set: jwt.MapClaims{"nonce": nil}},
		{name: "alg none", method: jwt.SigningMethodNone},
		{name: "HS256", method: jwt.SigningMethodHS256},
		{name: "missing role", set: jwt.MapClaims{"seaweedfs_roles": nil}, noRole: true},
		{name: "unmapped role", set: jwt.MapClaims{"seaweedfs_roles": []string{"dev"}}, noRole: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			claims := jwt.MapClaims{"iss": issuer, "aud": "cid", "sub": "u1", "preferred_username": "alice",
				"nonce": "n", "exp": time.Now().Add(time.Hour).Unix(), "seaweedfs_roles": []string{"admin"}}
			for k, v := range c.set {
				claims[k] = v
			}
			method, signKey := c.method, any(key)
			switch method {
			case nil:
				method = jwt.SigningMethodRS256
			case jwt.SigningMethodNone:
				signKey = jwt.UnsafeAllowNoneSignatureType
			case jwt.SigningMethodHS256:
				signKey = key.N.Bytes()
			}
			tok := jwt.NewWithClaims(method, claims)
			tok.Header["kid"] = "k1"
			if idToken, err = tok.SignedString(signKey); err != nil {
				t.Fatal(err)
			}
			id, err := a.Exchange(ctx, "code", "verifier", "n")
			if c.role == "" {
				if err == nil || errors.Is(err, ErrNoRole) != c.noRole {
					t.Fatalf("unexpected result %v, %v", id, err)
				}
				return
			}
			if err != nil || id.Role != c.role || id.Username != "alice" || id.IDToken != idToken {
				t.Fatalf("got %+v, %v", id, err)
			}
		})
	}
}

func TestNew(t *testing.T) {
	cfg := Config{ClientID: "c", ClientSecret: "s", RedirectURL: "https://x/cb"}
	for issuer, ok := range map[string]bool{
		"": false, "http://idp.example": false, "http://localhost.evil.example": false,
		"https://idp.example": true, "http://127.0.0.1:1": true,
	} {
		cfg.Issuer = issuer
		if _, err := New(cfg); (err == nil) != ok {
			t.Errorf("%q: %v", issuer, err)
		}
	}
}
