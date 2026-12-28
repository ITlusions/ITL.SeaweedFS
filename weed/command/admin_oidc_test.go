package command

import (
	"reflect"
	"testing"
)

func TestLoadAdminOIDCWithoutEnabledFails(t *testing.T) {
	t.Setenv("WEED_ADMIN_OIDC_ENABLED", "")
	t.Setenv("WEED_ADMIN_OIDC_ISSUER", "https://idp.example")
	if _, _, err := loadAdminOIDC(); err == nil {
		t.Fatal("expected an error")
	}
}

func TestLoadAdminOIDCFromEnv(t *testing.T) {
	t.Setenv("WEED_ADMIN_OIDC_ENABLED", "true")
	if _, _, err := loadAdminOIDC(); err == nil {
		t.Fatal("incomplete configuration must fail")
	}
	t.Setenv("WEED_ADMIN_OIDC_ISSUER", "https://idp.example/realms/x")
	t.Setenv("WEED_ADMIN_OIDC_CLIENT_ID", "id")
	t.Setenv("WEED_ADMIN_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("WEED_ADMIN_OIDC_REDIRECT_URL", "https://admin.example/login/oidc/callback")
	t.Setenv("WEED_ADMIN_OIDC_ADMIN_ROLES", "a, b,c")
	auth, cfg, err := loadAdminOIDC()
	if err != nil || auth == nil {
		t.Fatalf("load: %v", err)
	}
	if want := []string{"a", "b", "c"}; !reflect.DeepEqual(cfg.AdminRoles, want) {
		t.Fatalf("admin roles %q", cfg.AdminRoles)
	}
	t.Setenv("WEED_ADMIN_OIDC_ENABLED", "yes please")
	if _, _, err := loadAdminOIDC(); err == nil {
		t.Fatal("invalid boolean must fail")
	}
}
