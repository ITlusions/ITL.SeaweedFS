package dash

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
)

func TestOIDCSessionExpires(t *testing.T) {
	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	for _, tc := range []struct {
		expires time.Time
		ok      bool
	}{{time.Now().Add(time.Minute), true}, {time.Now().Add(-time.Minute), false}} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		session, _ := store.Get(req, sessionName)
		session.Values["authenticated"] = true
		session.Values["username"] = "alice"
		session.Values["oidc"] = true
		session.Values["expires"] = tc.expires.Unix()
		_, _, _, err := validateSession(store, httptest.NewRecorder(), req)
		if (err == nil) != tc.ok {
			t.Fatalf("expires %v: err %v", tc.expires, err)
		}
	}
}

func TestReadOnlyCannotForceSchemaRefresh(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/schema?force_refresh=true", nil)
	req = mux.SetURLVars(req, map[string]string{"jobType": "vacuum"})
	req = req.WithContext(WithAuthContext(req.Context(), "bob", RoleReadOnly, "t"))
	rec := httptest.NewRecorder()
	(&AdminServer{}).RequestPluginJobTypeSchemaAPI(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d", rec.Code)
	}
}
