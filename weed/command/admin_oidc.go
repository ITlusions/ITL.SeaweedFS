package command

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/seaweedfs/seaweedfs/weed/admin/adminoidc"
	"github.com/seaweedfs/seaweedfs/weed/util"
)

// loadAdminOIDC reads admin.oidc.* (security.toml or WEED_ADMIN_OIDC_*).
// It returns nil when OIDC is off, and an error rather than falling back to no auth.
func loadAdminOIDC() (*adminoidc.Authenticator, *adminoidc.Config, error) {
	v := util.GetViper()
	raw := strings.TrimSpace(v.GetString("admin.oidc.enabled"))
	if raw == "" {
		if v.GetString("admin.oidc.issuer") != "" || v.GetString("admin.oidc.client_id") != "" {
			return nil, nil, fmt.Errorf("admin.oidc is configured but admin.oidc.enabled is not set")
		}
		return nil, nil, nil
	}
	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("admin.oidc.enabled: invalid boolean %q", raw)
	}
	if !enabled {
		return nil, nil, nil
	}
	// viper splits env strings on whitespace only, so split on commas here
	list := func(key string) (out []string) {
		for _, item := range v.GetStringSlice(key) {
			for _, part := range strings.Split(item, ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
		}
		return out
	}
	cfg := adminoidc.Config{
		Issuer:        v.GetString("admin.oidc.issuer"),
		ClientID:      v.GetString("admin.oidc.client_id"),
		ClientSecret:  v.GetString("admin.oidc.client_secret"),
		RedirectURL:   v.GetString("admin.oidc.redirect_url"),
		Scopes:        list("admin.oidc.scopes"),
		RoleClaim:     v.GetString("admin.oidc.role_claim"),
		AdminRoles:    list("admin.oidc.admin_roles"),
		ReadOnlyRoles: list("admin.oidc.readonly_roles"),
	}
	auth, err := adminoidc.New(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("admin OIDC: %w", err)
	}
	return auth, &cfg, nil
}
