package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/seaweedfs/seaweedfs/weed/admin/adminoidc"
	"github.com/seaweedfs/seaweedfs/weed/admin/dash"
	"github.com/seaweedfs/seaweedfs/weed/glog"
)

const (
	oidcFlowSession  = "admin-oidc-flow"
	oidcTokenSession = "admin-oidc-token" // separate cookie to stay under 4KB
	oidcFlowTTL      = 10 * time.Minute
)

type oidcProvider interface {
	AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error)
	Exchange(ctx context.Context, code, verifier, nonce string) (*adminoidc.Identity, error)
	EndSessionURL(ctx context.Context, idTokenHint, postLogoutRedirect string) (string, error)
}

// SetOIDC enables SSO login; call before SetupRoutes.
func (h *AdminHandlers) SetOIDC(provider oidcProvider, redirectURL string) {
	h.authHandlers.oidc = provider
	h.authHandlers.postLogoutURL = strings.TrimSuffix(redirectURL, "/login/oidc/callback") + "/"
}

// randomToken returns 43 URL-safe characters, valid as a PKCE verifier.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// redirectToOIDC serves GET /login when SSO is the only login method.
func (a *AuthHandlers) redirectToOIDC(w http.ResponseWriter, r *http.Request) {
	if msg := r.URL.Query().Get("error"); msg != "" {
		a.ShowLogin(w, r) // show the error instead of looping
		return
	}
	http.Redirect(w, r, dash.P(r.Context(), "/login/oidc"), http.StatusFound)
}

// StartOIDC redirects to the identity provider.
func (a *AuthHandlers) StartOIDC(w http.ResponseWriter, r *http.Request) {
	var state, nonce, verifier string
	var err error
	for _, v := range []*string{&state, &nonce, &verifier} {
		if *v, err = randomToken(); err != nil {
			http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
			return
		}
	}
	target, err := a.oidc.AuthCodeURL(r.Context(), state, nonce, verifier)
	if err != nil {
		glog.Errorf("OIDC authorization URL: %v", err)
		http.Error(w, "Identity provider unavailable", http.StatusBadGateway)
		return
	}
	// a stale or undecodable cookie still yields a fresh session
	flow, _ := a.sessionStore.Get(r, oidcFlowSession)
	flow.Values["state"] = state
	flow.Values["nonce"] = nonce
	flow.Values["verifier"] = verifier
	flow.Values["expires"] = time.Now().Add(oidcFlowTTL).Unix()
	flow.Options.MaxAge = int(oidcFlowTTL.Seconds())
	if err := flow.Save(r, w); err != nil {
		glog.Errorf("OIDC flow session: %v", err)
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// OIDCCallback completes the authorization code flow.
func (a *AuthHandlers) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	flow, err := a.sessionStore.Get(r, oidcFlowSession)
	if err != nil {
		http.Error(w, "Sign-in expired, please try again", http.StatusBadRequest)
		return
	}
	state, _ := flow.Values["state"].(string)
	nonce, _ := flow.Values["nonce"].(string)
	verifier, _ := flow.Values["verifier"].(string)
	expires, _ := flow.Values["expires"].(int64)
	if state == "" || time.Now().Unix() > expires ||
		subtle.ConstantTimeCompare([]byte(state), []byte(r.URL.Query().Get("state"))) != 1 {
		http.Error(w, "Invalid or expired sign-in state", http.StatusBadRequest)
		return
	}
	// single use
	for key := range flow.Values {
		delete(flow.Values, key)
	}
	flow.Options.MaxAge = -1
	if err := flow.Save(r, w); err != nil {
		http.Error(w, "Unable to complete sign-in", http.StatusInternalServerError)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "Sign-in was not completed", http.StatusUnauthorized)
		return
	}
	identity, err := a.oidc.Exchange(r.Context(), code, verifier, nonce)
	if errors.Is(err, adminoidc.ErrNoRole) {
		http.Error(w, "Your account has no role that grants access to this admin UI", http.StatusForbidden)
		return
	}
	if err != nil {
		glog.Warningf("OIDC code exchange: %v", err)
		http.Error(w, "Sign-in failed", http.StatusUnauthorized)
		return
	}

	token, _ := a.sessionStore.Get(r, oidcTokenSession)
	token.Values["id_token"] = identity.IDToken
	if err := token.Save(r, w); err != nil {
		// only costs the id_token_hint at logout
		glog.Warningf("OIDC ID token not stored: %v", err)
	}
	session, _ := a.sessionStore.Get(r, dash.SessionName())
	if err := dash.StartSession(session, r, w, identity.Username, identity.Role); err != nil {
		glog.Errorf("Failed to save session for user %s: %v", identity.Username, err)
		http.Error(w, "Unable to create session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, dash.P(r.Context(), "/admin"), http.StatusSeeOther)
}

// logoutOIDC ends an SSO session here and at the provider; false if not one.
func (a *AuthHandlers) logoutOIDC(w http.ResponseWriter, r *http.Request) bool {
	session, err := a.sessionStore.Get(r, dash.SessionName())
	if err != nil {
		return false
	}
	if isOIDC, _ := session.Values["oidc"].(bool); !isOIDC {
		return false
	}
	var idToken string
	if token, err := a.sessionStore.Get(r, oidcTokenSession); err == nil {
		idToken, _ = token.Values["id_token"].(string)
		token.Options.MaxAge = -1
		if err := token.Save(r, w); err != nil {
			glog.Warningf("Failed to clear OIDC token cookie: %v", err)
		}
	}
	for key := range session.Values {
		delete(session.Values, key)
	}
	session.Options.MaxAge = -1
	if err := session.Save(r, w); err != nil {
		glog.Warningf("Failed to save session during logout: %v", err)
	}
	target, err := a.oidc.EndSessionURL(r.Context(), idToken, a.postLogoutURL)
	if err != nil || target == "" {
		// not /login, which could silently sign the user in again
		glog.Warningf("OIDC end session URL unavailable: %v", err)
		http.Error(w, "Signed out of the admin UI. The identity provider session may still be active.", http.StatusOK)
		return true
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
	return true
}
