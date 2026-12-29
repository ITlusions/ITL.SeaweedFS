package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/seaweedfs/seaweedfs/weed/admin/adminoidc"
)

type fakeOIDC struct {
	err   error
	state string
}

func (f *fakeOIDC) AuthCodeURL(_ context.Context, state, _, _ string) (string, error) {
	f.state = state
	return "https://idp.example/auth", nil
}

func (f *fakeOIDC) Exchange(context.Context, string, string, string) (*adminoidc.Identity, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &adminoidc.Identity{Username: "alice", Role: "readonly", IDToken: "idt"}, nil
}

func (f *fakeOIDC) EndSessionURL(_ context.Context, hint, redirect string) (string, error) {
	return "https://idp.example/logout?" + url.Values{"id_token_hint": {hint}, "r": {redirect}}.Encode(), nil
}

func TestOIDCLoginFlow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		badState bool
		want     int
	}{
		{"success", nil, false, http.StatusSeeOther},
		{"bad state", nil, true, http.StatusBadRequest},
		{"no role", adminoidc.ErrNoRole, false, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeOIDC{err: tc.err}
			h := NewAdminHandlers(nil, sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef")))
			h.SetOIDC(fake, "https://admin.example/login/oidc/callback")
			r := mux.NewRouter()
			h.SetupRoutes(r, true, "admin", "", "", "", true)
			get := func(path string, cookies []*http.Cookie) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				return rec
			}

			if loc := get("/login", nil).Header().Get("Location"); loc != "/login/oidc" {
				t.Fatalf("/login redirected to %q", loc)
			}
			start := get("/login/oidc", nil)
			state := fake.state
			if tc.badState {
				state = "wrong"
			}
			done := get("/login/oidc/callback?code=c&state="+state, start.Result().Cookies())
			if done.Code != tc.want {
				t.Fatalf("callback status %d, want %d", done.Code, tc.want)
			}
			if tc.want != http.StatusSeeOther {
				return
			}
			var cookies []*http.Cookie
			for _, c := range done.Result().Cookies() {
				if c.MaxAge >= 0 {
					cookies = append(cookies, c)
				}
			}
			out := get("/logout", cookies)
			loc, _ := url.Parse(out.Header().Get("Location"))
			if loc.Query().Get("id_token_hint") != "idt" || loc.Query().Get("r") != "https://admin.example/" {
				t.Fatalf("logout redirected to %q", loc)
			}
		})
	}
}
