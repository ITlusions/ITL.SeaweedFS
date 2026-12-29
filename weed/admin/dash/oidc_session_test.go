package dash

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/seaweedfs/seaweedfs/weed/admin/plugin"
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

func TestReadOnlySchemaRequestDoesNotAskAWorker(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/schema", nil)
	req = mux.SetURLVars(req, map[string]string{"jobType": "vacuum"})
	req = req.WithContext(WithAuthContext(req.Context(), "bob", RoleReadOnly, "t"))
	rec := httptest.NewRecorder()
	// Nothing is stored and no worker is connected: 404 shows that only the store was read.
	p, err := plugin.New(plugin.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Shutdown()
	(&AdminServer{plugin: p}).RequestPluginJobTypeSchemaAPI(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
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
