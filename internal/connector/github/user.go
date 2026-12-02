package github

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xcwds/valet/internal/connector"
	"github.com/xcwds/valet/internal/secrets"
)

// Acting as a person (#26, RFC decision 9): the operator links their GitHub
// account once with the App's OAuth device flow; Valet keeps the refresh
// token in Hekate and refreshes the short-lived user-to-server tokens
// itself. Actions taken with one show as the user "via" the App.

// SecretStore is what linking accounts needs from Hekate: it writes and
// deletes the stored refresh tokens.
type SecretStore interface {
	SecretGetter
	Put(ctx context.Context, name string, value []byte) error
	Delete(ctx context.Context, name string) error
	List(ctx context.Context) ([]secrets.Info, error)
}

// userSecretPrefix is where linked accounts' tokens are stored.
const userSecretPrefix = "github/user/" //nolint:gosec // A secret-store name prefix, not a credential.

// refreshBefore renews a user token this long before it expires.
const refreshBefore = 5 * time.Minute

var _ connector.AccountLinker = (*Connector)(nil)

// deviceFlow is a started link, kept in memory only.
type deviceFlow struct {
	deviceCode string
	expires    time.Time
	interval   time.Duration
	next       time.Time
}

// userToken is a linked account's current access token, in memory.
type userToken struct {
	access  string
	expires time.Time // zero: doesn't expire (the App opted out of expiry)
}

// linkedAccount is what Hekate stores for a linked account.
type linkedAccount struct {
	RefreshToken   string    `json:"refresh_token,omitempty"`
	RefreshExpires time.Time `json:"refresh_expires,omitzero"`
	// AccessToken is stored when Valet can't count on refreshing: the
	// App's user tokens don't expire (no refresh token), or no client
	// secret is configured (auth: user without one).
	AccessToken   string    `json:"access_token,omitempty"`
	AccessExpires time.Time `json:"access_expires,omitzero"`
}

// errNoClientSecret: revoking a grant needs the App's client secret.
var errNoClientSecret = errors.New("no client_secret_secret is configured, so Valet can't revoke it")

// userCred marks a credential that is a linked account's token: shared by
// that account's jobs, never revoked when one ends.
type userCred struct{ Login string }

// userIdentity returns the login a role acts as, or "". With auth: user,
// every role acts as the configured login.
func (c *Connector) userIdentity(role string) string {
	if c.cfg.Auth == AuthUser {
		return c.cfg.Login
	}
	login, ok := strings.CutPrefix(c.cfg.Identities[role], userIdentityPrefix)
	if !ok {
		return ""
	}
	return login
}

func (c *Connector) store() (SecretStore, error) {
	s, ok := c.secrets.(SecretStore)
	if !ok {
		return nil, errors.New("github: linking accounts needs a writable secret store")
	}
	return s, nil
}

// StartLink implements connector.AccountLinker.
func (c *Connector) StartLink(ctx context.Context) (connector.LinkPrompt, error) {
	if c.cfg.ClientID == "" {
		return connector.LinkPrompt{}, errors.New("github: set client_id (the App's client ID) to link accounts")
	}
	var resp struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
	}
	if err := c.oauthPost(ctx, "/login/device/code", url.Values{"client_id": {c.cfg.ClientID}}, &resp); err != nil {
		return connector.LinkPrompt{}, err
	}
	if resp.Error != "" || resp.DeviceCode == "" {
		return connector.LinkPrompt{}, fmt.Errorf("github: device flow refused: %s (is Device Flow enabled in the App's settings?)", orUnknown(resp.Error))
	}
	id, err := randomID()
	if err != nil {
		return connector.LinkPrompt{}, err
	}
	interval := max(resp.Interval, 5)
	now := c.now()
	f := &deviceFlow{
		deviceCode: resp.DeviceCode, expires: now.Add(time.Duration(resp.ExpiresIn) * time.Second),
		interval: time.Duration(interval) * time.Second,
	}
	c.mu.Lock()
	for k, old := range c.flows {
		if now.After(old.expires) {
			delete(c.flows, k)
		}
	}
	c.flows[id] = f
	c.mu.Unlock()
	return connector.LinkPrompt{ID: id, UserCode: resp.UserCode, VerificationURI: resp.VerificationURI, ExpiresAt: f.expires, Interval: interval}, nil
}

// PollLink implements connector.AccountLinker.
func (c *Connector) PollLink(ctx context.Context, id string) (connector.LinkStatus, error) {
	now := c.now()
	c.mu.Lock()
	f, ok := c.flows[id]
	if ok && now.After(f.expires) {
		delete(c.flows, id)
		ok = false
	}
	if ok && now.Before(f.next) {
		wait := f.next.Sub(now)
		c.mu.Unlock()
		return connector.LinkStatus{Wait: int(wait.Seconds()) + 1}, nil
	}
	if ok {
		f.next = now.Add(f.interval)
	}
	c.mu.Unlock()
	if !ok {
		return connector.LinkStatus{}, fmt.Errorf("github: %w (it expired; start again)", connector.ErrUnknownLink)
	}

	var resp tokenResponse
	err := c.oauthPost(ctx, "/login/oauth/access_token", url.Values{
		"client_id": {c.cfg.ClientID}, "device_code": {f.deviceCode},
		"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
	}, &resp)
	if err != nil {
		return connector.LinkStatus{}, err
	}
	switch resp.Error {
	case "":
	case "authorization_pending":
		return connector.LinkStatus{Wait: int(f.interval.Seconds())}, nil
	case "slow_down":
		c.mu.Lock()
		f.interval += 5 * time.Second
		f.next = c.now().Add(f.interval)
		c.mu.Unlock()
		return connector.LinkStatus{Wait: int(f.interval.Seconds())}, nil
	default: // expired_token, access_denied, and anything else: final
		c.mu.Lock()
		delete(c.flows, id)
		c.mu.Unlock()
		return connector.LinkStatus{}, fmt.Errorf("github: link refused: %s", resp.Error)
	}
	c.mu.Lock()
	delete(c.flows, id)
	c.mu.Unlock()

	login, err := c.whoAmI(ctx, resp.AccessToken)
	if err != nil {
		// Nothing is stored: don't leave the new grant live upstream.
		if rerr := c.revokeGrant(context.WithoutCancel(ctx), resp.AccessToken); rerr != nil {
			err = fmt.Errorf("%w; revoking the new grant also failed (%w): revoke the App under your GitHub settings", err, rerr)
		}
		return connector.LinkStatus{}, err
	}
	// auth: user acts as one person: linking anyone else would only leave
	// a grant Valet never uses.
	if c.cfg.Auth == AuthUser && login != c.cfg.Login {
		err := fmt.Errorf("github: %s approved, but this valetd acts as %s (login in the connector config); sign in to GitHub as %s and link again", login, c.cfg.Login, c.cfg.Login)
		if rerr := c.revokeGrant(context.WithoutCancel(ctx), resp.AccessToken); rerr != nil {
			err = fmt.Errorf("%w; revoke the App for %s under GitHub settings → Applications (%w)", err, login, rerr)
		}
		return connector.LinkStatus{}, err
	}
	c.userMu.Lock() // not mid-refresh or mid-unlink of the same account
	err = c.saveTokens(ctx, login, resp)
	c.userMu.Unlock()
	if err != nil {
		return connector.LinkStatus{}, err
	}
	return connector.LinkStatus{Done: true, Account: login}, nil
}

// LinkedAccounts implements connector.AccountLinker.
func (c *Connector) LinkedAccounts(ctx context.Context) ([]string, error) {
	st, err := c.store()
	if err != nil {
		return nil, err
	}
	infos, err := st.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range infos {
		if login, ok := strings.CutPrefix(i.Name, userSecretPrefix); ok {
			out = append(out, login)
		}
	}
	return out, nil
}

// Unlink implements connector.AccountLinker: Valet forgets the account,
// then revokes the App's authorization for it on GitHub, so no token from
// it works any more.
func (c *Connector) Unlink(ctx context.Context, login string) error {
	login = strings.ToLower(login)
	if !ownerName.MatchString(login) {
		return fmt.Errorf("github: %q is not a GitHub login", login)
	}
	st, err := c.store()
	if err != nil {
		return err
	}
	var access userToken
	tokErr := errNoClientSecret
	if c.cfg.ClientSecretSecret != "" {
		access, tokErr = c.userAccess(ctx, login) // to revoke, GitHub wants a live token
	}
	// Under userMu, so a refresh can't store the account again after this.
	c.userMu.Lock()
	err = st.Delete(ctx, userSecretPrefix+login)
	c.mu.Lock()
	delete(c.users, login)
	c.mu.Unlock()
	c.userMu.Unlock()
	if errors.Is(err, secrets.ErrNotFound) {
		return fmt.Errorf("github: %s: %w", login, connector.ErrNotLinked)
	} else if err != nil {
		return err
	}
	if tokErr != nil {
		return fmt.Errorf("github: %s: %w (%w); revoke the App under GitHub settings → Applications", login, connector.ErrRevokeFailed, tokErr)
	}
	if err := c.revokeGrant(ctx, access.access); err != nil {
		return fmt.Errorf("github: %s: %w (%w); revoke the App under GitHub settings → Applications", login, connector.ErrRevokeFailed, err)
	}
	return nil
}

// mintUser returns a linked account's token for a job: each job repository
// must be in the allowed account and reachable as the user (the token
// reaches what both the App and the user can).
func (c *Connector) mintUser(ctx context.Context, login string, repos []string) (connector.Credential, error) {
	owner, err := c.userOwner(ctx)
	if err != nil {
		return connector.Credential{}, err
	}
	for _, r := range repos {
		if o, _, _ := strings.Cut(r, "/"); !strings.EqualFold(o, owner) {
			return connector.Credential{}, fmt.Errorf("github: %s is not in the allowed account (%s)", r, owner)
		}
	}
	tok, err := c.userAccess(ctx, login)
	if err != nil {
		return connector.Credential{}, err
	}
	for _, r := range repos {
		if err := c.call(ctx, http.MethodGet, "/repos/"+r, "Bearer "+tok.access, nil, http.StatusOK, nil); err != nil {
			return connector.Credential{}, fmt.Errorf("github: %s can't reach %s through the App: %w", login, r, err)
		}
	}
	return connector.Credential{Secret: secrets.NewSecret([]byte(tok.access)), ExpiresAt: tok.expires, Data: userCred{Login: login}}, nil
}

// userOwner is the account a user-identity job's repositories must be in:
// the configured owner with auth: user (no App key needed), else the
// installation's account (which takes the App's JWT).
func (c *Connector) userOwner(ctx context.Context) (string, error) {
	if c.cfg.Auth == AuthUser {
		return c.cfg.Owner, nil
	}
	jwt, err := c.jwt(ctx)
	if err != nil {
		return "", err
	}
	return c.installationOwner(ctx, jwt)
}

// userAccess returns a live access token for a linked account, refreshing
// (and storing the rotated refresh token) when it is about to expire.
func (c *Connector) userAccess(ctx context.Context, login string) (userToken, error) {
	c.userMu.Lock() // one refresh at a time: GitHub rotates the refresh token
	defer c.userMu.Unlock()
	c.mu.Lock()
	t, ok := c.users[login]
	c.mu.Unlock()
	if ok && (t.expires.IsZero() || c.now().Add(refreshBefore).Before(t.expires)) {
		return t, nil
	}
	sec, err := c.secrets.Get(ctx, userSecretPrefix+login)
	if errors.Is(err, secrets.ErrNotFound) {
		return userToken{}, fmt.Errorf("github: %s isn't linked (valet account link github)", login)
	}
	if err != nil {
		return userToken{}, err
	}
	var stored linkedAccount
	if err := json.Unmarshal(sec.Reveal(), &stored); err != nil {
		return userToken{}, fmt.Errorf("github: stored token for %s: %w", login, err)
	}
	now := c.now()
	current := userToken{access: stored.AccessToken, expires: stored.AccessExpires}
	live := stored.AccessToken != "" && (stored.AccessExpires.IsZero() || now.Before(stored.AccessExpires))
	// A stored token with time to spare is used as is: without a client
	// secret Valet may not be able to refresh it.
	if live && (stored.AccessExpires.IsZero() || now.Add(refreshBefore).Before(stored.AccessExpires)) {
		c.cache(login, current)
		return current, nil
	}
	if stored.RefreshToken == "" || (!stored.RefreshExpires.IsZero() && now.After(stored.RefreshExpires)) {
		if live {
			c.cache(login, current)
			return current, nil
		}
		return userToken{}, fmt.Errorf("github: %s's link has expired; link it again (valet account link github)", login)
	}
	t, err = c.refresh(ctx, login, stored.RefreshToken)
	if err != nil {
		if live { // the refresh failed, but the current token still works for now
			c.cache(login, current)
			return current, nil
		}
		return userToken{}, err
	}
	return t, nil
}

// refresh exchanges a refresh token and stores the rotated pair. Without
// a configured client secret it tries without one; GitHub may refuse.
func (c *Connector) refresh(ctx context.Context, login, refreshToken string) (userToken, error) {
	form := url.Values{"client_id": {c.cfg.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if c.cfg.ClientSecretSecret != "" {
		client, err := c.clientSecret(ctx)
		if err != nil {
			return userToken{}, err
		}
		form.Set("client_secret", client)
	}
	var resp tokenResponse
	if err := c.oauthPost(ctx, "/login/oauth/access_token", form, &resp); err != nil {
		return userToken{}, err
	}
	if resp.Error != "" || resp.AccessToken == "" {
		return userToken{}, fmt.Errorf("github: refreshing %s's token failed: %s; link it again (valet account link github)", login, orUnknown(resp.Error))
	}
	if err := c.saveTokens(ctx, login, resp); err != nil {
		return userToken{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.users[login], nil
}

func (c *Connector) cache(login string, t userToken) {
	c.mu.Lock()
	c.users[login] = t
	c.mu.Unlock()
}

type tokenResponse struct {
	AccessToken           string `json:"access_token"`
	ExpiresIn             int    `json:"expires_in"`
	RefreshToken          string `json:"refresh_token"`
	RefreshTokenExpiresIn int    `json:"refresh_token_expires_in"`
	Error                 string `json:"error"`
}

// saveTokens stores a linked account's tokens in Hekate and caches the
// access token.
func (c *Connector) saveTokens(ctx context.Context, login string, r tokenResponse) error {
	st, err := c.store()
	if err != nil {
		return err
	}
	now := c.now()
	t := userToken{access: r.AccessToken}
	if r.ExpiresIn > 0 {
		t.expires = now.Add(time.Duration(r.ExpiresIn) * time.Second)
	}
	stored := linkedAccount{RefreshToken: r.RefreshToken}
	if r.RefreshToken == "" || c.cfg.ClientSecretSecret == "" {
		stored.AccessToken, stored.AccessExpires = t.access, t.expires
	}
	if r.RefreshTokenExpiresIn > 0 {
		stored.RefreshExpires = now.Add(time.Duration(r.RefreshTokenExpiresIn) * time.Second)
	}
	b, err := json.Marshal(stored) //nolint:gosec // Goes only into Hekate, encrypted.
	if err != nil {
		return err
	}
	if err := st.Put(ctx, userSecretPrefix+login, b); err != nil {
		return fmt.Errorf("github: storing %s's token: %w", login, err)
	}
	c.cache(login, t)
	return nil
}

func (c *Connector) whoAmI(ctx context.Context, access string) (string, error) {
	var u struct {
		Login string `json:"login"`
	}
	if err := c.call(ctx, http.MethodGet, "/user", "Bearer "+access, nil, http.StatusOK, &u); err != nil {
		return "", fmt.Errorf("github: reading the linked account: %w", err)
	}
	login := strings.ToLower(u.Login)
	if !ownerName.MatchString(login) {
		return "", fmt.Errorf("github: unexpected login %q", u.Login)
	}
	return login, nil
}

// revokeGrant removes the App's authorization for the token's user.
func (c *Connector) revokeGrant(ctx context.Context, access string) error {
	if c.cfg.ClientSecretSecret == "" {
		return errNoClientSecret
	}
	client, err := c.clientSecret(ctx)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"access_token": access})
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.cfg.APIURL+"/applications/"+url.PathEscape(c.cfg.ClientID)+"/grant", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cfg.ClientID, client)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	// Only 204 means revoked: a 404 could as well be a wrong client_id, and
	// claiming a revocation that didn't happen is worse than a warning.
	if resp.StatusCode != http.StatusNoContent {
		return apiError(resp.StatusCode, data)
	}
	return nil
}

func (c *Connector) clientSecret(ctx context.Context) (string, error) {
	sec, err := c.secrets.Get(ctx, c.cfg.ClientSecretSecret)
	if err != nil {
		return "", fmt.Errorf("github: client secret %q: %w", c.cfg.ClientSecretSecret, err)
	}
	return string(sec.Reveal()), nil
}

// oauthPost posts a form to GitHub's OAuth endpoints, on the web host
// (git_url), and decodes the JSON answer. OAuth reports most failures as
// 200 with an "error" field, which the caller checks.
func (c *Connector) oauthPost(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.GitURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("github: %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github: %s: HTTP %d", path, resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("github: %s: unexpected answer", path)
	}
	return nil
}

func randomID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "lnk-" + strings.ToLower(base32.StdEncoding.EncodeToString(b)), nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown error"
	}
	return s
}
