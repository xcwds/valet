package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xcwds/valet/internal/tokens"
)

// fakeAccounts is valetd's accounts API: the link is approved on the third poll.
func fakeAccounts(t *testing.T) (env map[string]string, calls *[]string) {
	t.Helper()
	tok, _, err := tokens.New(tokens.Admin)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, `{"error":"unauthenticated"}`, http.StatusUnauthorized)
			return
		}
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /api/accounts/github/link":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"lnk-1","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_at":"2030-01-01T00:00:00Z","interval":5}`))
		case "POST /api/accounts/github/link/lnk-1":
			if polls++; polls < 3 {
				_, _ = w.Write([]byte(`{"done":false,"wait":5}`))
				return
			}
			_, _ = w.Write([]byte(`{"done":true,"account":"octocat"}`))
		case "GET /api/accounts":
			_, _ = w.Write([]byte(`{"accounts":[{"connector":"github","account":"octocat"}]}`))
		case "DELETE /api/accounts/github/octocat":
			w.WriteHeader(204)
		case "DELETE /api/accounts/github/stuck":
			_, _ = w.Write([]byte(`{"warning":"github: stuck: forgot the account, but revoking it upstream failed"}`))
		default:
			http.Error(w, `{"error":"account not linked"}`, 404)
		}
	}))
	t.Cleanup(srv.Close)
	return map[string]string{"VALET_ADMIN_URL": srv.URL, "VALET_ADMIN_TOKEN": tok}, &seen
}

func TestAccountLink(t *testing.T) {
	var waits []time.Duration
	old := sleep
	t.Cleanup(func() { sleep = old })
	sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }

	env, calls := fakeAccounts(t)
	code, out, errOut := run(t, context.Background(), env, "valet", "account", "link", "github")
	if code != ExitOK || !strings.Contains(out, "https://github.com/login/device") || !strings.Contains(out, "ABCD-1234") ||
		!strings.Contains(out, "linked github account octocat") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	if len(*calls) != 4 || len(waits) != 3 || waits[0] != 5*time.Second {
		t.Errorf("calls %v, waits %v", *calls, waits)
	}
}

func TestAccountLinkStopsOnInterrupt(t *testing.T) {
	env, _ := fakeAccounts(t)
	ctx, cancel := context.WithCancel(context.Background())
	old := sleep
	t.Cleanup(func() { sleep = old })
	sleep = func(ctx context.Context, d time.Duration) error { cancel(); return old(ctx, d) }
	if code, _, errOut := run(t, ctx, env, "valet", "account", "link", "github"); code != ExitError || !strings.Contains(errOut, "canceled") {
		t.Errorf("code %d: %s", code, errOut)
	}
}

func TestAccountListAndUnlink(t *testing.T) {
	env, _ := fakeAccounts(t)
	if code, out, _ := run(t, context.Background(), env, "valet", "account", "list"); code != ExitOK || !strings.Contains(out, "github     octocat") {
		t.Errorf("list: %d %q", code, out)
	}
	if code, out, _ := run(t, context.Background(), env, "valet", "account", "unlink", "github", "octocat"); code != ExitOK || !strings.Contains(out, "unlinked") {
		t.Errorf("unlink: %d %q", code, out)
	}
	if code, _, errOut := run(t, context.Background(), env, "valet", "account", "unlink", "github", "stuck"); code != ExitError || !strings.Contains(errOut, "revoking it upstream failed") {
		t.Errorf("partial unlink: %d %q", code, errOut)
	}
	if code, _, errOut := run(t, context.Background(), env, "valet", "account", "unlink", "github", "ghost"); code != ExitError || !strings.Contains(errOut, "not linked") {
		t.Errorf("unlinked: %d %q", code, errOut)
	}
	if code, _, _ := run(t, context.Background(), env, "valet", "account", "unlink", "github"); code != ExitUsage {
		t.Errorf("missing account: %d", code)
	}
	if code, _, _ := run(t, context.Background(), env, "valet", "account", "bogus"); code != ExitUsage {
		t.Errorf("bogus: %d", code)
	}
}
