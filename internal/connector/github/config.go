package github

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// DefaultAPIURL is GitHub's REST API.
const DefaultAPIURL = "https://api.github.com"

// DefaultGitURL is github.com's git smart-HTTP base.
const DefaultGitURL = "https://github.com"

// Auth modes.
const (
	// AuthApp mints a per-job installation token narrowed to the job's
	// repositories and role (RFC decision 9). The default, and the
	// recommended mode.
	AuthApp = "app"
	// AuthPAT uses one fine-grained personal access token for every job.
	// It can't be narrowed or revoked per job (docs/github-app.md).
	AuthPAT = "pat"
	// AuthUser acts as one person via an org's App, linked with the
	// device flow: it needs the App's client ID, never its private key
	// (#61). Every role with permissions acts as Login.
	AuthUser = "user"
)

// Identities a role can act as.
const (
	IdentityInstallation = "installation"
	userIdentityPrefix   = "user:"
)

// Config is the github section of the connectors file.
type Config struct {
	// Auth is "app" (default) or "pat".
	Auth string `yaml:"auth"`
	// TokenSecret names the secret store entry holding a fine-grained
	// personal access token (auth: pat). Never the token itself.
	TokenSecret string `yaml:"token_secret"`
	// Owner is the account whose repositories jobs may name (auth: pat and
	// auth: user; with auth: app it is the installation's account).
	Owner string `yaml:"owner"`
	// Login is the person every role acts as (auth: user).
	Login string `yaml:"login"`
	// AppID is the GitHub App's ID (or client ID), the JWT issuer.
	AppID string `yaml:"app_id"`
	// InstallationID is the App's installation on the account whose repos
	// agents may touch.
	InstallationID int64 `yaml:"installation_id"`
	// PrivateKeySecret names the secret store entry holding the App's PEM
	// private key (valet secrets set NAME < key.pem). Never the key itself.
	PrivateKeySecret string `yaml:"private_key_secret"`
	// APIURL is the REST API base, for GitHub Enterprise Server or tests.
	APIURL string `yaml:"api_url"`
	// GitURL is where repositories are cloned from (git smart HTTP), for
	// GitHub Enterprise Server or tests. Default https://github.com.
	GitURL string `yaml:"git_url"`
	// ClientID is the App's client ID, for linking a person's account with
	// the OAuth device flow (valet account link github, #26).
	ClientID string `yaml:"client_id"`
	// ClientSecretSecret names the secret store entry holding the App's
	// client secret, which GitHub requires to refresh and revoke user
	// tokens. Never the secret itself.
	ClientSecretSecret string `yaml:"client_secret_secret"`
	// Identities chooses who a role acts as: "installation" (the App, a
	// bot; the default) or "user:<login>" (a linked account, via the App).
	Identities map[string]string `yaml:"identities"`
	// Permissions narrow each role's tokens; roles not listed get no token.
	// Omitted: the RFC's table (DefaultPermissions).
	Permissions map[string]map[string]string `yaml:"permissions"`
}

// DefaultPermissions is the RFC's table: what each role's token can do even
// if Valet's policy were bypassed (RFC GitHub connector, decision 4), plus
// checks: read, which github.checks.read needs.
func DefaultPermissions() map[string]map[string]string {
	return map[string]map[string]string{
		"reviewer":    {"contents": "read", "pull_requests": "write", "checks": "read", "metadata": "read"},
		"implementer": {"contents": "write", "pull_requests": "write", "checks": "read", "metadata": "read"},
		"triage":      {"issues": "write", "metadata": "read"},
	}
}

var (
	permissionName = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	ownerName      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)
)

func (c *Config) validate() error {
	var errs []string
	if c.Auth == "" {
		c.Auth = AuthApp
	}
	switch c.Auth {
	case AuthApp:
		if c.AppID == "" {
			errs = append(errs, "app_id is required")
		}
		if c.InstallationID <= 0 {
			errs = append(errs, "installation_id is required")
		}
		if c.PrivateKeySecret == "" {
			errs = append(errs, "private_key_secret is required (the secret store name of the App's key)")
		}
		if c.TokenSecret != "" || c.Owner != "" || c.Login != "" {
			errs = append(errs, "token_secret, owner and login aren't for auth: app")
		}
	case AuthPAT:
		if c.TokenSecret == "" {
			errs = append(errs, "token_secret is required with auth: pat (the secret store name of the token)")
		}
		if c.AppID != "" || c.InstallationID != 0 || c.PrivateKeySecret != "" {
			errs = append(errs, "app_id, installation_id and private_key_secret are for auth: app")
		}
		if c.Login != "" || c.ClientID != "" || c.ClientSecretSecret != "" || len(c.Identities) > 0 {
			errs = append(errs, "login, client_id, client_secret_secret and identities aren't for auth: pat")
		}
	case AuthUser:
		if c.ClientID == "" {
			errs = append(errs, "client_id is required with auth: user (the App's client ID)")
		}
		c.Login = strings.ToLower(c.Login)
		if !ownerName.MatchString(c.Login) {
			errs = append(errs, "login is required with auth: user (the GitHub login Valet acts as)")
		}
		if c.AppID != "" || c.InstallationID != 0 || c.PrivateKeySecret != "" || c.TokenSecret != "" {
			errs = append(errs, "app_id, installation_id, private_key_secret and token_secret aren't for auth: user (it needs no App key)")
		}
		if len(c.Identities) > 0 {
			errs = append(errs, "identities aren't for auth: user (every role acts as login)")
		}
	default:
		errs = append(errs, fmt.Sprintf("auth %q: must be app, pat or user", c.Auth))
	}
	if c.Auth == AuthPAT || c.Auth == AuthUser {
		c.Owner = strings.ToLower(c.Owner)
		if !ownerName.MatchString(c.Owner) {
			errs = append(errs, fmt.Sprintf("owner is required with auth: %s (the account whose repositories jobs may use)", c.Auth))
		}
	}
	if c.Auth == AuthApp {
		needsUser := false
		for role, id := range c.Identities {
			switch {
			case id == IdentityInstallation:
			case strings.HasPrefix(id, userIdentityPrefix) && ownerName.MatchString(strings.ToLower(strings.TrimPrefix(id, userIdentityPrefix))):
				c.Identities[role] = strings.ToLower(id)
				needsUser = true
			default:
				errs = append(errs, fmt.Sprintf("identities.%s: %q must be installation or user:<login>", role, id))
			}
		}
		if (needsUser || c.ClientID != "" || c.ClientSecretSecret != "") && (c.ClientID == "" || c.ClientSecretSecret == "") {
			errs = append(errs, "acting as a user with auth: app needs both client_id and client_secret_secret (or use auth: user, which needs no App key)")
		}
	}
	if c.APIURL == "" {
		c.APIURL = DefaultAPIURL
	}
	u, err := url.Parse(c.APIURL)
	plainLoopback := u != nil && u.Scheme == "http" && isLoopback(u.Hostname())
	if err != nil || u.Host == "" || (u.Scheme != "https" && !plainLoopback) {
		errs = append(errs, fmt.Sprintf("api_url %q: must be https (http only for loopback, in tests)", c.APIURL))
	}
	c.APIURL = strings.TrimRight(c.APIURL, "/")
	if c.GitURL == "" {
		c.GitURL = DefaultGitURL
	}
	g, err := url.Parse(c.GitURL)
	plainLoopback = g != nil && g.Scheme == "http" && isLoopback(g.Hostname())
	if err != nil || g.Host == "" || g.User != nil || g.RawQuery != "" || (g.Scheme != "https" && !plainLoopback) {
		errs = append(errs, fmt.Sprintf("git_url %q: must be https (http only for loopback, in tests)", c.GitURL))
	}
	c.GitURL = strings.TrimRight(c.GitURL, "/")
	if c.Permissions == nil {
		c.Permissions = DefaultPermissions()
	}
	for role, perms := range c.Permissions {
		if len(perms) == 0 {
			errs = append(errs, fmt.Sprintf("permissions.%s: empty", role))
		}
		for name, level := range perms {
			if !permissionName.MatchString(name) {
				errs = append(errs, fmt.Sprintf("permissions.%s: bad permission name %q", role, name))
			}
			// Agents never need admin; refusing it here keeps a config
			// mistake from minting one.
			if level != "read" && level != "write" {
				errs = append(errs, fmt.Sprintf("permissions.%s.%s: %q must be read or write", role, name, level))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("github connector: %s", strings.Join(errs, "; "))
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
