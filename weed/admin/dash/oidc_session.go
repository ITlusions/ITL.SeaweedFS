package dash

import (
	"context"
	"net/http"
	"time"

	"github.com/gorilla/sessions"
)

const contextOIDCKey contextKey = "admin.oidc"

// WithOIDC marks that the login page should offer SSO.
func WithOIDC(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextOIDCKey, true)
}

// OIDCEnabled reports whether SSO login is configured.
func OIDCEnabled(ctx context.Context) bool {
	enabled, _ := ctx.Value(contextOIDCKey).(bool)
	return enabled
}

// StartSession replaces the session contents the same way HandleLogin does.
func StartSession(session *sessions.Session, r *http.Request, w http.ResponseWriter, username, role string) error {
	csrfToken, err := generateCSRFToken()
	if err != nil {
		return err
	}
	for key := range session.Values {
		delete(session.Values, key)
	}
	session.Values["authenticated"] = true
	session.Values["username"] = username
	session.Values["role"] = role
	session.Values["oidc"] = true
	// bounds how long a role removed at the provider stays usable
	session.Values["expires"] = time.Now().Add(time.Hour).Unix()
	session.Values[sessionCSRFTokenKey] = csrfToken
	return session.Save(r, w)
}
