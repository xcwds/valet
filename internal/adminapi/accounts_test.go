package adminapi

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xcwds/valet/internal/connector"
)

// fakeLinker links whoever approves; the "approved" flag stands in for the
// person typing the code upstream.
type fakeLinker struct {
	mu        sync.Mutex
	approved  bool
	refuse    error
	unlinkErr error
	linked    []string
}

func (l *fakeLinker) StartLink(context.Context) (connector.LinkPrompt, error) {
	if l.refuse != nil {
		return connector.LinkPrompt{}, l.refuse
	}
	return connector.LinkPrompt{ID: "lnk-1", UserCode: "ABCD-1234", VerificationURI: "https://example.test/device", ExpiresAt: time.Now().Add(time.Minute), Interval: 5}, nil
}

func (l *fakeLinker) PollLink(_ context.Context, id string) (connector.LinkStatus, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if id != "lnk-1" {
		return connector.LinkStatus{}, fmt.Errorf("fake: %w", connector.ErrUnknownLink)
	}
	if !l.approved {
		return connector.LinkStatus{Wait: 5}, nil
	}
	l.linked = append(l.linked, "octocat")
	return connector.LinkStatus{Done: true, Account: "octocat"}, nil
}

func (l *fakeLinker) LinkedAccounts(context.Context) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.linked...), nil
}

func (l *fakeLinker) Unlink(_ context.Context, a string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.linked) == 0 || a != "octocat" {
		return fmt.Errorf("fake: %w", connector.ErrNotLinked)
	}
	l.linked = nil
	return l.unlinkErr
}

func TestLinkAccounts(t *testing.T) {
	l := &fakeLinker{}
	f := newFixture(t, func(d *Deps) { d.Accounts = map[string]connector.AccountLinker{"github": l} })

	resp, body := f.do(t, "POST", "/api/accounts/github/link", "", "")
	if resp.StatusCode != 201 || !strings.Contains(body, `"user_code":"ABCD-1234"`) {
		t.Fatalf("start: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.do(t, "POST", "/api/accounts/github/link/lnk-1", "", ""); resp.StatusCode != 200 || !strings.Contains(body, `"done":false`) {
		t.Fatalf("pending: %d %s", resp.StatusCode, body)
	}
	l.approved = true
	if resp, body := f.do(t, "POST", "/api/accounts/github/link/lnk-1", "", ""); resp.StatusCode != 200 || !strings.Contains(body, `"account":"octocat"`) {
		t.Fatalf("done: %d %s", resp.StatusCode, body)
	}
	if _, body := f.do(t, "GET", "/api/accounts", "", ""); !strings.Contains(body, `{"connector":"github","account":"octocat"}`) {
		t.Errorf("list = %s", body)
	}
	if resp, _ := f.do(t, "DELETE", "/api/accounts/github/octocat", "", ""); resp.StatusCode != 204 {
		t.Errorf("unlink: %d", resp.StatusCode)
	}
	if resp, _ := f.do(t, "DELETE", "/api/accounts/github/octocat", "", ""); resp.StatusCode != 404 {
		t.Errorf("unlink again: %d", resp.StatusCode)
	}

	// Only finished links and unlinks are recorded, with who did them.
	_, audit := f.do(t, "GET", "/api/audit?limit=100", "", "")
	if strings.Count(audit, `"action":"account.link"`) != 1 || strings.Count(audit, `"action":"account.unlink"`) != 1 ||
		!strings.Contains(audit, `"operator":"admin:`) || strings.Contains(audit, "ABCD-1234") {
		t.Errorf("audit = %s", audit)
	}
}

func TestLinkRefusalsAreAudited(t *testing.T) {
	l := &fakeLinker{refuse: errors.New("device flow is disabled")}
	f := newFixture(t, func(d *Deps) { d.Accounts = map[string]connector.AccountLinker{"github": l} })

	if resp, body := f.do(t, "POST", "/api/accounts/nope/link", "", ""); resp.StatusCode != 404 {
		t.Errorf("unknown connector: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.do(t, "POST", "/api/accounts/github/link", "", ""); resp.StatusCode != 502 || !strings.Contains(body, "disabled") {
		t.Errorf("refused: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.do(t, "POST", "/api/accounts/github/link/lnk-unknown", "", ""); resp.StatusCode != 404 {
		t.Errorf("unknown link: %d", resp.StatusCode)
	}
	// Forgotten but not revoked upstream: done, with a warning, audited as
	// allowed with the error.
	l.linked, l.unlinkErr = []string{"octocat"}, fmt.Errorf("fake: %w", connector.ErrRevokeFailed)
	if resp, body := f.do(t, "DELETE", "/api/accounts/github/octocat", "", ""); resp.StatusCode != 200 || !strings.Contains(body, "warning") {
		t.Errorf("partial unlink: %d %s", resp.StatusCode, body)
	}
	_, audit := f.do(t, "GET", "/api/audit?limit=100", "", "")
	if !strings.Contains(audit, `"action":"account.link","params":{"account":"","connector":"github"`) ||
		!strings.Contains(audit, `"decision":"deny"`) || !strings.Contains(audit, `"action":"account.unlink"`) {
		t.Errorf("audit = %s", audit)
	}
}

func TestNoLinkersNoAccounts(t *testing.T) {
	f := newFixture(t)
	if _, body := f.do(t, "GET", "/api/accounts", "", ""); body != "{\"accounts\":[]}\n" {
		t.Errorf("list = %q", body)
	}
}
