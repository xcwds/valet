package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xcwds/valet/internal/connector"
	"github.com/xcwds/valet/internal/secrets"
)

// memStore is a writable secret store.
type memStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memStore) Get(_ context.Context, name string) (secrets.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[name]
	if !ok {
		return secrets.Secret{}, secrets.ErrNotFound
	}
	return secrets.NewSecret(append([]byte(nil), b...)), nil
}

func (s *memStore) Put(_ context.Context, name string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name] = append([]byte(nil), v...)
	return nil
}

func (s *memStore) Delete(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[name]; !ok {
		return secrets.ErrNotFound
	}
	delete(s.m, name)
	return nil
}

func (s *memStore) List(context.Context) ([]secrets.Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []secrets.Info
	for k := range s.m {
		out = append(out, secrets.Info{Name: k})
	}
	slices.SortFunc(out, func(a, b secrets.Info) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// oauthFake is GitHub's OAuth device flow, user-to-server tokens, and the
// REST endpoints minting as a user touches. Tokens are built at run time.
type oauthFake struct {
	srv *httptest.Server
	mu  sync.Mutex

	approved   bool // the person entered the code
	denied     bool
	slowDown   bool
	expiresIn  int // user token lifetime; 0: no expiry (and no refresh token)
	n          int
	access     map[string]bool // live access tokens
	refresh    map[string]bool // live refresh tokens
	userRepos  []string
	revoked    []string
	refreshes  int
	clientUsed []string // client_secret values seen
	calls      []string
	whoAmIDown bool // GET /user fails
	// publicRefresh: GitHub accepts a refresh without the client secret.
	publicRefresh bool
	grantGone     bool // the grant endpoint answers 404
}

const testClientID = "Iv1.test"

func newOAuthFake(t *testing.T) *oauthFake {
	f := &oauthFake{expiresIn: 28800, access: map[string]bool{}, refresh: map[string]bool{}, userRepos: []string{"xcwds/site"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *oauthFake) issue(w http.ResponseWriter) {
	f.n++
	resp := map[string]any{"access_token": fmt.Sprintf("ghu_test%d", f.n)}
	f.access[resp["access_token"].(string)] = true
	if f.expiresIn > 0 {
		r := fmt.Sprintf("ghr_test%d", f.n)
		f.refresh[r] = true
		resp["expires_in"], resp["refresh_token"], resp["refresh_token_expires_in"] = f.expiresIn, r, 15897600
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *oauthFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	_ = r.ParseForm()
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.URL.Path == "/login/device/code":
		if r.Form.Get("client_id") != testClientID {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized_client"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dev-secret", "user_code": "ABCD-1234",
			"verification_uri": "https://github.com/login/device", "expires_in": 900, "interval": 5,
		})
	case r.URL.Path == "/login/oauth/access_token" && r.Form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:device_code":
		switch {
		case r.Form.Get("device_code") != "dev-secret":
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "incorrect_device_code"})
		case f.denied:
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
		case f.slowDown:
			f.slowDown = false
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "slow_down", "interval": 10})
		case !f.approved:
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
		default:
			f.issue(w)
		}
	case r.URL.Path == "/login/oauth/access_token" && r.Form.Get("grant_type") == "refresh_token":
		f.clientUsed = append(f.clientUsed, r.Form.Get("client_secret"))
		old := r.Form.Get("refresh_token")
		secretOK := r.Form.Get("client_secret") == "client-s3cret" || (f.publicRefresh && !r.Form.Has("client_secret"))
		if !f.refresh[old] || !secretOK {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_refresh_token"})
			return
		}
		delete(f.refresh, old) // GitHub rotates refresh tokens
		f.refreshes++
		f.issue(w)
	case r.URL.Path == "/user":
		if f.whoAmIDown {
			http.Error(w, `{"message":"Server Error"}`, http.StatusInternalServerError)
			return
		}
		if !f.access[bearer] {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"login": "Octocat"})
	case strings.HasPrefix(r.URL.Path, "/app/installations/42"):
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "account": map[string]string{"login": "xcwds"}})
	case strings.HasPrefix(r.URL.Path, "/repos/"):
		if !f.access[bearer] {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		if !slices.Contains(f.userRepos, strings.TrimPrefix(r.URL.Path, "/repos/")) {
			http.Error(w, `{"message":"Not Found"}`, 404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"full_name": strings.TrimPrefix(r.URL.Path, "/repos/")})
	case r.Method == "DELETE" && r.URL.Path == "/applications/"+testClientID+"/grant":
		if u, p, _ := r.BasicAuth(); u != testClientID || p != "client-s3cret" {
			http.Error(w, "", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "", http.StatusUnsupportedMediaType)
			return
		}
		if f.grantGone {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.revoked = append(f.revoked, body["access_token"])
		for k := range f.access {
			delete(f.access, k)
		}
		for k := range f.refresh {
			delete(f.refresh, k)
		}
		w.WriteHeader(204)
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, 404)
	}
}

func userConn(t *testing.T, f *oauthFake, st *memStore) *Connector {
	t.Helper()
	st.m["github/app-key"] = pkcs1()
	st.m["github/client-secret"] = []byte("client-s3cret")
	c, err := New(Config{
		AppID: "12345", InstallationID: 42, PrivateKeySecret: "github/app-key", APIURL: f.srv.URL, GitURL: f.srv.URL,
		ClientID: testClientID, ClientSecretSecret: "github/client-secret",
		Identities: map[string]string{"implementer": "user:Octocat", "reviewer": "installation"},
	}, st)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// link runs a device flow to the end, advancing the connector's clock past
// each poll interval.
func link(t *testing.T, c *Connector, f *oauthFake, now *time.Time) string {
	t.Helper()
	p, err := c.StartLink(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserCode != "ABCD-1234" || p.VerificationURI != "https://github.com/login/device" || strings.Contains(p.ID, "dev-secret") {
		t.Fatalf("prompt = %+v", p)
	}
	st, err := c.PollLink(ctx, p.ID)
	if err != nil || st.Done || st.Wait != 5 {
		t.Fatalf("pending poll = %+v %v", st, err)
	}
	// Polling again within the interval doesn't reach GitHub.
	before := len(f.calls)
	if st, _ := c.PollLink(ctx, p.ID); st.Done || st.Wait == 0 || len(f.calls) != before {
		t.Fatalf("early poll = %+v, %d calls", st, len(f.calls)-before)
	}
	f.mu.Lock()
	f.approved = true
	f.mu.Unlock()
	*now = now.Add(6 * time.Second)
	st, err = c.PollLink(ctx, p.ID)
	if err != nil || !st.Done {
		t.Fatalf("approved poll = %+v %v", st, err)
	}
	return st.Account
}

func TestLinkAnAccount(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }

	if acct := link(t, c, f, &now); acct != "octocat" {
		t.Fatalf("account = %q", acct)
	}
	stored := string(st.m["github/user/octocat"])
	if !strings.Contains(stored, "ghr_test1") || strings.Contains(stored, "ghu_") {
		t.Errorf("stored = %s, want only the refresh token", stored)
	}
	accts, _ := c.LinkedAccounts(ctx)
	if !slices.Equal(accts, []string{"octocat"}) {
		t.Errorf("linked = %v", accts)
	}
	var _ connector.AccountLinker = c
}

func TestLinkRefusals(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }

	// Denied by the person: final, and the flow is gone.
	p, _ := c.StartLink(ctx)
	f.denied = true
	if _, err := c.PollLink(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("denied: %v", err)
	}
	if _, err := c.PollLink(ctx, p.ID); err == nil {
		t.Error("a finished flow polled again")
	}
	f.denied = false

	// slow_down widens the interval.
	p, _ = c.StartLink(ctx)
	f.slowDown = true
	if s, err := c.PollLink(ctx, p.ID); err != nil || s.Wait != 10 {
		t.Errorf("slow_down: %+v %v", s, err)
	}

	// An expired flow.
	p, _ = c.StartLink(ctx)
	now = now.Add(16 * time.Minute)
	if _, err := c.PollLink(ctx, p.ID); err == nil {
		t.Error("an expired flow was polled")
	}
	if _, err := c.PollLink(ctx, "lnk-unknown"); err == nil {
		t.Error("an unknown flow was polled")
	}
	// No client ID configured.
	plain, _ := New(Config{AppID: "1", InstallationID: 42, PrivateKeySecret: "k", APIURL: f.srv.URL}, st)
	if _, err := plain.StartLink(ctx); err == nil || !strings.Contains(err.Error(), "client_id") {
		t.Errorf("no client_id: %v", err)
	}
	if len(st.m) != 2 {
		t.Errorf("a refused link stored something: %v", st.m)
	}
}

func TestMintAsAUser(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }
	link(t, c, f, &now)

	cred, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(cred.Secret.Reveal()); got != "ghu_test1" || cred.ExpiresAt.IsZero() {
		t.Errorf("credential %q expires %v", got, cred.ExpiresAt)
	}
	// The user token is never revoked when a job ends.
	before := len(f.calls)
	if err := c.Revoke(ctx, cred); err != nil || len(f.calls) != before {
		t.Errorf("Revoke: %v, calls %v", err, f.calls[before:])
	}

	// Near expiry, the next mint refreshes and stores the rotated token.
	now = now.Add(8 * time.Hour)
	cred, err = c.Mint(ctx, job("job-bbbbbbbb", "implementer", "xcwds/site"))
	if err != nil || string(cred.Secret.Reveal()) != "ghu_test2" || f.refreshes != 1 {
		t.Fatalf("after refresh: %v %v, %d refreshes", cred.Secret, err, f.refreshes)
	}
	if stored := string(st.m["github/user/octocat"]); !strings.Contains(stored, "ghr_test2") {
		t.Errorf("the rotated refresh token wasn't stored: %s", stored)
	}

	// Outside the installation's account, or where the user can't go.
	if _, err := c.Mint(ctx, job("job-cccccccc", "implementer", "someone/site")); err == nil || !strings.Contains(err.Error(), "allowed account") {
		t.Errorf("other owner: %v", err)
	}
	if _, err := c.Mint(ctx, job("job-dddddddd", "implementer", "xcwds/private")); err == nil || !strings.Contains(err.Error(), "can't reach") {
		t.Errorf("unreachable repo: %v", err)
	}
}

func TestRolesKeepTheirIdentity(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	if c.userIdentity("reviewer") != "" || c.userIdentity("triage") != "" || c.userIdentity("implementer") != "octocat" {
		t.Error("identities resolved wrongly")
	}
	// An unlinked user's role can't mint.
	if _, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site")); err == nil || !strings.Contains(err.Error(), "isn't linked") {
		t.Errorf("unlinked: %v", err)
	}
}

func TestUnlink(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }
	link(t, c, f, &now)

	if err := c.Unlink(ctx, "OctoCat"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.m["github/user/octocat"]; ok {
		t.Error("the stored token survived unlinking")
	}
	if len(f.revoked) != 1 || f.revoked[0] != "ghu_test1" {
		t.Errorf("revoked = %v", f.revoked)
	}
	if _, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site")); err == nil {
		t.Error("minted for an unlinked account")
	}
	if err := c.Unlink(ctx, "../x"); err == nil {
		t.Error("a bad login was accepted")
	}
}

func TestNonExpiringUserTokens(t *testing.T) {
	f := newOAuthFake(t)
	f.expiresIn = 0 // the App opted out of user token expiry
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }
	link(t, c, f, &now)
	now = now.Add(365 * 24 * time.Hour)
	cred, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site"))
	if err != nil || !cred.ExpiresAt.IsZero() || f.refreshes != 0 {
		t.Errorf("%v %v, %d refreshes", cred, err, f.refreshes)
	}
}

func TestUserIdentityConfig(t *testing.T) {
	base := func() Config {
		return Config{AppID: "1", InstallationID: 2, PrivateKeySecret: "k", ClientID: "c", ClientSecretSecret: "s"}
	}
	bad := map[string]func(*Config){
		"bad identity":        func(c *Config) { c.Identities = map[string]string{"implementer": "bot"} },
		"bad login":           func(c *Config) { c.Identities = map[string]string{"implementer": "user:a/b"} },
		"user without client": func(c *Config) { c.ClientID = ""; c.Identities = map[string]string{"implementer": "user:x"} },
		"no client secret":    func(c *Config) { c.ClientSecretSecret = "" },
		"user identity on a PAT": func(c *Config) {
			*c = Config{Auth: AuthPAT, TokenSecret: "t", Owner: "x", Identities: map[string]string{"implementer": "user:x"}}
		},
	}
	for name, mutate := range bad {
		cfg := base()
		mutate(&cfg)
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg := base()
	cfg.Identities = map[string]string{"implementer": "user:OctoCat", "reviewer": "installation"}
	c, err := New(cfg, nil)
	if err != nil || c.cfg.Identities["implementer"] != "user:octocat" {
		t.Fatalf("%+v %v", c, err)
	}
}

// A token GitHub issued but Valet couldn't identify is revoked, not left live.
func TestLinkRevokesAnUnidentifiedGrant(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	p, _ := c.StartLink(ctx)
	f.approved, f.whoAmIDown = true, true
	if _, err := c.PollLink(ctx, p.ID); err == nil {
		t.Fatal("linked without knowing who")
	}
	if len(f.revoked) != 1 || f.revoked[0] != "ghu_test1" {
		t.Errorf("revoked = %v", f.revoked)
	}
	if _, ok := st.m["github/user/octocat"]; ok {
		t.Error("stored an unidentified account")
	}
}

// A 404 from the grant endpoint isn't reported as revoked.
func TestUnlinkDoesNotClaimAMissedRevoke(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userConn(t, f, st)
	now := time.Now()
	c.now = func() time.Time { return now }
	link(t, c, f, &now)
	f.grantGone = true
	err := c.Unlink(ctx, "octocat")
	if !errors.Is(err, connector.ErrRevokeFailed) {
		t.Errorf("Unlink = %v, want ErrRevokeFailed", err)
	}
	if _, ok := st.m["github/user/octocat"]; ok {
		t.Error("the account wasn't forgotten")
	}
}

// userModeConn is auth: user: no App ID, installation or key; acting as
// login, with or without the App's client secret.
func userModeConn(t *testing.T, f *oauthFake, st *memStore, login string, withSecret bool) *Connector {
	t.Helper()
	cfg := Config{Auth: AuthUser, ClientID: testClientID, Owner: "XCWDS", Login: login, APIURL: f.srv.URL, GitURL: f.srv.URL}
	if withSecret {
		st.m["github/client-secret"] = []byte("client-s3cret")
		cfg.ClientSecretSecret = "github/client-secret"
	}
	c, err := New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func noAppCalls(t *testing.T, f *oauthFake) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, " /app/") {
			t.Errorf("auth: user called the App API: %s", c)
		}
	}
}

func TestUserModeNeedsNoAppKey(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userModeConn(t, f, st, "OctoCat", false)
	now := time.Now()
	c.now = func() time.Time { return now }

	if acct := link(t, c, f, &now); acct != "octocat" {
		t.Fatalf("linked %q", acct)
	}
	// Every role with permissions acts as the person.
	for _, role := range []string{"implementer", "reviewer"} {
		cred, err := c.Mint(ctx, job("job-"+role[:8], role, "xcwds/site"))
		if err != nil || string(cred.Secret.Reveal()) != "ghu_test1" {
			t.Fatalf("%s: %v %v", role, cred, err)
		}
	}
	if _, err := c.Mint(ctx, job("job-cccccccc", "implementer", "someone/site")); err == nil || !strings.Contains(err.Error(), "allowed account (xcwds)") {
		t.Errorf("other owner: %v", err)
	}
	if _, err := c.Mint(ctx, job("job-dddddddd", "implementer", "xcwds/private")); err == nil || !strings.Contains(err.Error(), "can't reach") {
		t.Errorf("unreachable repo: %v", err)
	}
	if _, err := c.Mint(ctx, job("job-eeeeeeee", "nobody", "xcwds/site")); err == nil {
		t.Error("a role without permissions got a token")
	}
	noAppCalls(t, f)
	if _, ok := st.m["github/app-key"]; ok {
		t.Error("an App key was stored")
	}
}

// Without the client secret, Valet keeps the access token, tries a refresh
// without the secret, and uses the current token while it lasts.
func TestUserModeWithoutAClientSecret(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userModeConn(t, f, st, "octocat", false)
	start := time.Now()
	now := start
	c.now = func() time.Time { return now }
	link(t, c, f, &now)
	if stored := string(st.m["github/user/octocat"]); !strings.Contains(stored, "ghu_test1") || !strings.Contains(stored, "ghr_test1") {
		t.Errorf("stored = %s, want the access token too", stored)
	}

	// A restart: the stored access token is used without a refresh.
	c2 := userModeConn(t, f, st, "octocat", false)
	c2.now = c.now
	if cred, err := c2.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site")); err != nil || string(cred.Secret.Reveal()) != "ghu_test1" {
		t.Fatalf("after a restart: %v %v", cred, err)
	}

	// Near expiry GitHub refuses the secret-less refresh; the token still works.
	now = start.Add(8*time.Hour - 2*time.Minute)
	if cred, err := c2.Mint(ctx, job("job-bbbbbbbb", "implementer", "xcwds/site")); err != nil || string(cred.Secret.Reveal()) != "ghu_test1" {
		t.Fatalf("near expiry: %v %v", cred, err)
	}
	if f.refreshes != 0 || len(f.clientUsed) == 0 || f.clientUsed[0] != "" {
		t.Errorf("refreshes %d, client secrets sent %q", f.refreshes, f.clientUsed)
	}
	// Past expiry, with no refresh: link again.
	now = start.Add(8*time.Hour + time.Minute)
	if _, err := c2.Mint(ctx, job("job-cccccccc", "implementer", "xcwds/site")); err == nil || !strings.Contains(err.Error(), "link it again") {
		t.Errorf("expired: %v", err)
	}
	// Where GitHub allows a public refresh, it just works.
	f.publicRefresh = true
	if cred, err := c2.Mint(ctx, job("job-dddddddd", "implementer", "xcwds/site")); err != nil || string(cred.Secret.Reveal()) != "ghu_test2" || f.refreshes != 1 {
		t.Fatalf("public refresh: %v %v", cred, err)
	}
	if stored := string(st.m["github/user/octocat"]); !strings.Contains(stored, "ghr_test2") || !strings.Contains(stored, "ghu_test2") {
		t.Errorf("rotated tokens not stored: %s", stored)
	}

	// Unlinking forgets it, but can't revoke it upstream, and says so.
	err := c2.Unlink(ctx, "octocat")
	if !errors.Is(err, connector.ErrRevokeFailed) || !strings.Contains(err.Error(), "client_secret_secret") {
		t.Errorf("Unlink = %v", err)
	}
	if _, ok := st.m["github/user/octocat"]; ok || len(f.revoked) != 0 {
		t.Errorf("stored %v, revoked %v", st.m, f.revoked)
	}
	noAppCalls(t, f)
}

func TestUserModeRefusesAnotherAccount(t *testing.T) {
	for _, withSecret := range []bool{true, false} {
		f := newOAuthFake(t)
		st := &memStore{m: map[string][]byte{}}
		c := userModeConn(t, f, st, "someone-else", withSecret)
		p, _ := c.StartLink(ctx)
		f.approved = true // octocat approves
		_, err := c.PollLink(ctx, p.ID)
		if err == nil || !strings.Contains(err.Error(), "acts as someone-else") {
			t.Fatalf("secret %v: %v", withSecret, err)
		}
		if _, ok := st.m["github/user/octocat"]; ok {
			t.Errorf("secret %v: stored the wrong account", withSecret)
		}
		// With the secret the stray grant is revoked; without, the error says to.
		if withSecret && len(f.revoked) != 1 {
			t.Errorf("revoked = %v", f.revoked)
		}
		if !withSecret && !strings.Contains(err.Error(), "GitHub settings") {
			t.Errorf("no advice: %v", err)
		}
	}
}

func TestUserModeWithAClientSecret(t *testing.T) {
	f := newOAuthFake(t)
	st := &memStore{m: map[string][]byte{}}
	c := userModeConn(t, f, st, "octocat", true)
	now := time.Now()
	c.now = func() time.Time { return now }
	link(t, c, f, &now)
	if stored := string(st.m["github/user/octocat"]); strings.Contains(stored, "ghu_") {
		t.Errorf("with a client secret only the refresh token is stored: %s", stored)
	}
	now = now.Add(8 * time.Hour)
	if cred, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site")); err != nil || string(cred.Secret.Reveal()) != "ghu_test2" {
		t.Fatalf("refresh: %v %v", cred, err)
	}
	if err := c.Unlink(ctx, "octocat"); err != nil || len(f.revoked) != 1 {
		t.Errorf("unlink: %v, revoked %v", err, f.revoked)
	}
	noAppCalls(t, f)
}

func TestUserModeConfig(t *testing.T) {
	base := func() Config { return Config{Auth: AuthUser, ClientID: "c", Owner: "xcwds", Login: "octocat"} }
	bad := map[string]func(*Config){
		"no client_id":  func(c *Config) { c.ClientID = "" },
		"no login":      func(c *Config) { c.Login = "" },
		"bad login":     func(c *Config) { c.Login = "a/b" },
		"no owner":      func(c *Config) { c.Owner = "" },
		"app key":       func(c *Config) { c.PrivateKeySecret = "k" },
		"app id":        func(c *Config) { c.AppID = "1" },
		"installation":  func(c *Config) { c.InstallationID = 2 },
		"a PAT":         func(c *Config) { c.TokenSecret = "t" },
		"identities":    func(c *Config) { c.Identities = map[string]string{"implementer": "installation"} },
		"login for app": func(c *Config) { *c = Config{AppID: "1", InstallationID: 2, PrivateKeySecret: "k", Login: "x"} },
	}
	for name, mutate := range bad {
		cfg := base()
		mutate(&cfg)
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := New(Config{Auth: AuthUser, ClientID: "c", Owner: "XCWDS", Login: "OctoCat"}, nil)
	if err != nil || c.cfg.Owner != "xcwds" || c.userIdentity("anything") != "octocat" {
		t.Fatalf("%+v %v", c, err)
	}
}
