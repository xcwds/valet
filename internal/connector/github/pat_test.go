package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/xcwds/valet/internal/connector"
)

// patFake is GitHub as a fine-grained PAT sees it: the token reaches only
// the repositories it was given.
type patFake struct {
	srv   *httptest.Server
	token string
	repos map[string]bool
	mu    sync.Mutex
	calls []string // "METHOD path auth"
}

func newPATFake(t *testing.T, token string, repos ...string) *patFake {
	f := &patFake{token: token, repos: map[string]bool{}}
	for _, r := range repos {
		f.repos[r] = true
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		repo, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/repos/"), "/issues")
		if !f.repos[repo] {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		switch {
		case r.Method == "GET" && rest == "":
			_ = json.NewEncoder(w).Encode(map[string]any{"full_name": repo})
		case r.Method == "GET" && rest == "/7":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "pull_request": map[string]any{}})
		case r.Method == "POST" && rest == "/7/comments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "html_url": "https://github.com/" + repo + "/pull/7#c1"})
		default:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *patFake) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// A token is built at run time: none sits in the repository.
func fineGrained() string { return "github_pat_" + strings.Repeat("Ab3_", 15) }

func patConn(t *testing.T, f *patFake, token string) *Connector {
	t.Helper()
	c, err := New(Config{Auth: AuthPAT, TokenSecret: "github/pat", Owner: "XCWDS", APIURL: f.srv.URL},
		secretMap{"github/pat": []byte(token)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPATConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no token secret":   {Auth: AuthPAT, Owner: "xcwds"},
		"no owner":          {Auth: AuthPAT, TokenSecret: "github/pat"},
		"bad owner":         {Auth: AuthPAT, TokenSecret: "github/pat", Owner: "x/y"},
		"app fields too":    {Auth: AuthPAT, TokenSecret: "github/pat", Owner: "xcwds", AppID: "1"},
		"pat fields on app": {AppID: "1", InstallationID: 2, PrivateKeySecret: "k", TokenSecret: "github/pat"},
		"unknown auth":      {Auth: "oauth", TokenSecret: "github/pat", Owner: "xcwds"},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := New(Config{Auth: AuthPAT, TokenSecret: "github/pat", Owner: "XCWDS"}, nil)
	if err != nil || c.cfg.Owner != "xcwds" || c.cfg.APIURL != DefaultAPIURL {
		t.Fatalf("%+v %v", c, err)
	}
	if a, _ := New(Config{AppID: "1", InstallationID: 2, PrivateKeySecret: "k"}, nil); a.cfg.Auth != AuthApp {
		t.Errorf("default auth = %q", a.cfg.Auth)
	}
}

func TestPATMint(t *testing.T) {
	tok := fineGrained()
	f := newPATFake(t, tok, "xcwds/site", "xcwds/valet")
	c := patConn(t, f, tok)

	cred, err := c.Mint(ctx, job("job-aaaaaaaa", "implementer", "xcwds/site", "xcwds/valet"))
	if err != nil {
		t.Fatal(err)
	}
	if string(cred.Secret.Reveal()) != tok || !cred.ExpiresAt.IsZero() {
		t.Errorf("credential = %v, expires %v", cred.Secret, cred.ExpiresAt)
	}
	got := strings.Join(f.log(), "\n")
	for _, want := range []string{"GET /repos/xcwds/site Bearer " + tok, "GET /repos/xcwds/valet Bearer " + tok} {
		if !strings.Contains(got, want) {
			t.Errorf("the token's reach to each job repo wasn't checked: %s", got)
		}
	}
	if strings.Contains(got, "/app/") || strings.Contains(got, "access_tokens") {
		t.Errorf("App endpoints called in PAT mode: %s", got)
	}

	// Revoking a job never touches the operator's token.
	before := len(f.log())
	if err := c.Revoke(ctx, cred); err != nil || len(f.log()) != before {
		t.Errorf("Revoke: %v, calls %v", err, f.log()[before:])
	}

	// The token acts for the job like an installation token would.
	res, err := c.Execute(ctx, cred, job("job-aaaaaaaa", "implementer", "xcwds/site"), connector.Action{
		Connector: Name, Name: "pr.comment", Params: json.RawMessage(`{"repo":"xcwds/site","number":7,"body":"hi"}`),
	})
	if err != nil || res.UpstreamStatus != 201 {
		t.Errorf("pr.comment with the PAT: %+v %v", res, err)
	}
	r, _ := http.NewRequest("GET", "https://github.com/xcwds/site.git/info/refs", nil)
	c.GitAuth(r, cred)
	if _, p, ok := r.BasicAuth(); !ok || p != tok {
		t.Error("git doesn't carry the PAT")
	}
}

func TestPATMintRefusals(t *testing.T) {
	tok := fineGrained()
	for name, c := range map[string]struct {
		token, role string
		repos       []string
		want        string
	}{
		"another owner's repo":       {tok, "implementer", []string{"someone-else/site"}, "not in the configured owner's account"},
		"a repo it can't reach":      {tok, "implementer", []string{"xcwds/secret"}, "can't reach xcwds/secret"},
		"a classic PAT":              {"ghp_" + strings.Repeat("Ab3", 12), "implementer", []string{"xcwds/site"}, "classic tokens are refused"},
		"an OAuth token":             {"gho_" + strings.Repeat("Ab3", 12), "implementer", []string{"xcwds/site"}, "not a fine-grained"},
		"a role with no permissions": {tok, "auditor", []string{"xcwds/site"}, "no GitHub permissions configured"},
		"no repos":                   {tok, "implementer", nil, "no repositories"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPATFake(t, tok, "xcwds/site")
			conn := patConn(t, f, c.token)
			_, err := conn.Mint(ctx, job("job-bbbbbbbb", c.role, c.repos...))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), c.token) {
				t.Error("the error quotes the token")
			}
		})
	}
	// A missing secret is an error, not an empty token.
	conn, _ := New(Config{Auth: AuthPAT, TokenSecret: "github/none", Owner: "xcwds"}, secretMap{})
	if _, err := conn.Mint(ctx, job("job-cccccccc", "implementer", "xcwds/site")); err == nil {
		t.Error("minted without a token")
	}
}
