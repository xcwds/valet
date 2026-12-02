package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xcwds/valet/internal/audit"
	"github.com/xcwds/valet/internal/operator"
)

// admin calls valetd's admin API as the operator.
func (v *Valet) admin(t *testing.T, method, path string) (int, map[string]any) {
	t.Helper()
	tok, err := os.ReadFile(filepath.Join(v.DataDir, operator.TokenFile))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, v.Admin+path, nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// LinkUser runs the device flow the way `valet account link github` does,
// with the person approving on GitHub before the first poll.
func (v *Valet) LinkUser(t *testing.T) string {
	t.Helper()
	code, p := v.admin(t, "POST", "/api/accounts/github/link")
	if code != 201 || p["user_code"] != "WXYZ-0000" {
		t.Fatalf("link: %d %v", code, p)
	}
	v.GitHub.ApproveUser()
	code, st := v.admin(t, "POST", "/api/accounts/github/link/"+p["id"].(string))
	if code != 200 || st["done"] != true {
		t.Fatalf("poll: %d %v", code, st)
	}
	return st["account"].(string)
}

func unlinkedInAudit(recs []audit.Record) bool {
	for _, r := range recs {
		if strings.Contains(r.Error, "octo-dev isn't linked") {
			return true
		}
	}
	return false
}

// With identities: {implementer: user:LOGIN}, the implementer acts as the
// linked person: every upstream call carries their user token, and Valet's
// policy still decides what the job may do. Other roles keep the App's
// installation token. Ending a job never revokes the person's token;
// unlinking does.
func TestImplementerActsAsALinkedUser(t *testing.T) {
	requireGit(t)
	gh := NewFakeGitHub(t)
	gh.EnableUser("octo-dev", map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}, "xcwds/site")
	v := StartAsUser(t, gh, "Octo-Dev")
	gh.HostRepo("xcwds/site")

	// Not linked yet: the implementer can't act at all.
	early := v.CreateJob(t, "implementer", "xcwds/site")
	if isErr, text := v.MCP(t, early).Call(t, "github_pr_create", map[string]any{
		"repo": "xcwds/site", "head": "agent/" + early.ID + "/x", "base": "main", "title": "Fix",
	}); !isErr || !unlinkedInAudit(v.Audit(t, early.ID)) {
		t.Fatalf("an unlinked user's role acted, or failed for another reason: %s", text)
	}

	if acct := v.LinkUser(t); acct != "octo-dev" {
		t.Fatalf("linked %q", acct)
	}
	if out := v.MustCLI(t, "", "account", "list"); !strings.Contains(out, "github     octo-dev") {
		t.Errorf("account list:\n%s", out)
	}

	job := v.CreateJob(t, "implementer", "xcwds/site")
	before := len(gh.Calls())
	work := filepath.Join(t.TempDir(), "site")
	if out, err := v.Git(t, job, filepath.Dir(work), "clone", "-q", "https://github.com/xcwds/site", work); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	_, _ = v.Git(t, job, work, "commit", "-q", "--allow-empty", "-m", "fix")
	branch := "agent/" + job.ID + "/fix"
	if out, err := v.Git(t, job, work, "push", "-q", "origin", "HEAD:refs/heads/"+branch); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if isErr, text := v.MCP(t, job).Call(t, "github_pr_create", map[string]any{
		"repo": "xcwds/site", "head": branch, "base": "main", "title": "Fix",
	}); isErr {
		t.Fatalf("pr.create: %s", text)
	}
	// The user's token could push to main; Valet's policy still says no.
	if out, err := v.Git(t, job, work, "push", "origin", "HEAD:refs/heads/main"); err == nil || !strings.Contains(out, "implementer/push-elsewhere") {
		t.Errorf("push to main as the user: %v\n%s", err, out)
	}
	userTok := gh.UserToken()
	for _, c := range gh.Calls()[before:] {
		if strings.HasPrefix(c.Path, "/app/") {
			continue // the owner check uses the App's JWT
		}
		if c.Token != userTok {
			t.Errorf("%s %s used %q, not the user's token", c.Method, c.Path, c.Token)
		}
	}
	for _, c := range gh.GitCalls() {
		if c.Token != userTok {
			t.Errorf("git %s %s used %q, not the user's token", c.Method, c.Path, c.Token)
		}
	}
	if len(gh.Grants()) != 0 {
		t.Errorf("an installation token was minted for the implementer: %v", gh.Grants())
	}

	// Another role keeps the App's identity.
	rev := v.CreateJob(t, "reviewer", "xcwds/site")
	if isErr, text := v.MCP(t, rev).Call(t, "github_pr_comment", map[string]any{"repo": "xcwds/site", "number": 7, "body": "LGTM"}); isErr {
		t.Fatalf("reviewer comment: %s", text)
	}
	if g := gh.Grants(); len(g) != 1 || !strings.HasPrefix(g[0].Token, "ghs_") {
		t.Errorf("reviewer grants = %v", g)
	}

	// Ending the job leaves the person's token alone.
	v.MustCLI(t, "", "job", "revoke", job.ID)
	if r := gh.UserRevoked(); len(r) != 0 {
		t.Errorf("a job's end revoked the user's grant: %v", r)
	}
	for _, c := range gh.Calls() {
		if c.Method == "DELETE" && c.Token == userTok {
			t.Errorf("a job's end tried to revoke the user's token: %s %s", c.Method, c.Path)
		}
	}
	next := v.CreateJob(t, "implementer", "xcwds/site")
	if isErr, text := v.MCP(t, next).Call(t, "github_pr_create", map[string]any{
		"repo": "xcwds/site", "head": "agent/" + next.ID + "/more", "base": "main", "title": "Next",
	}); isErr {
		t.Fatalf("the next job can't act as the user: %s", text)
	}
	// Unlinking forgets it and revokes the App's authorization upstream.
	if out := v.MustCLI(t, "", "account", "unlink", "github", "octo-dev"); !strings.Contains(out, "revoked it upstream") {
		t.Errorf("unlink: %s", out)
	}
	if r := gh.UserRevoked(); len(r) != 1 || r[0] != userTok {
		t.Errorf("revoked = %v", r)
	}
	late := v.CreateJob(t, "implementer", "xcwds/site")
	if isErr, text := v.MCP(t, late).Call(t, "github_pr_create", map[string]any{
		"repo": "xcwds/site", "head": "agent/" + late.ID + "/again", "base": "main", "title": "Again",
	}); !isErr {
		t.Errorf("acted as an unlinked user: %s", text)
	}
	if !unlinkedInAudit(v.Audit(t, late.ID)) {
		t.Errorf("the audit doesn't say why: %v", v.Audit(t, late.ID))
	}

	all := v.MustCLI(t, "", "audit", "tail", "-n", "1000")
	for _, want := range []string{`"action":"account.link"`, `"action":"account.unlink"`} {
		if !strings.Contains(all, want) {
			t.Errorf("audit is missing %s", want)
		}
	}
	if strings.Contains(v.Logs(), userTok) || strings.Contains(all, userTok) || strings.Contains(all, clientSecret) {
		t.Error("the user's token or the client secret leaked into logs or audit")
	}
	v.VerifyAudit(t)
}

// auth: user is for a member of an org whose App someone else administers:
// Valet holds only the App's client ID (and optionally its client secret),
// never its private key, and every GitHub-enabled role acts as the member.
func TestUserModeWithoutTheAppKey(t *testing.T) {
	requireGit(t)
	for _, withSecret := range []bool{false, true} {
		t.Run(fmt.Sprintf("client secret %v", withSecret), func(t *testing.T) {
			gh := NewFakeGitHub(t)
			gh.EnableUser("octo-dev", map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}, "xcwds/site")
			v := StartUserMode(t, gh, "octo-dev", withSecret)
			gh.HostRepo("xcwds/site")
			if acct := v.LinkUser(t); acct != "octo-dev" {
				t.Fatalf("linked %q", acct)
			}

			job := v.CreateJob(t, "implementer", "xcwds/site")
			work := filepath.Join(t.TempDir(), "site")
			if out, err := v.Git(t, job, filepath.Dir(work), "clone", "-q", "https://github.com/xcwds/site", work); err != nil {
				t.Fatalf("clone: %v\n%s", err, out)
			}
			_, _ = v.Git(t, job, work, "commit", "-q", "--allow-empty", "-m", "fix")
			branch := "agent/" + job.ID + "/fix"
			if out, err := v.Git(t, job, work, "push", "-q", "origin", "HEAD:refs/heads/"+branch); err != nil {
				t.Fatalf("push: %v\n%s", err, out)
			}
			if isErr, text := v.MCP(t, job).Call(t, "github_pr_create", map[string]any{
				"repo": "xcwds/site", "head": branch, "base": "main", "title": "Fix",
			}); isErr {
				t.Fatalf("pr.create: %s", text)
			}
			if out, err := v.Git(t, job, work, "push", "origin", "HEAD:refs/heads/main"); err == nil || !strings.Contains(out, "implementer/push-elsewhere") {
				t.Errorf("push to main: %v\n%s", err, out)
			}
			// The reviewer acts as the member too; policy still bounds it.
			rev := v.CreateJob(t, "reviewer", "xcwds/site")
			if isErr, text := v.MCP(t, rev).Call(t, "github_pr_comment", map[string]any{"repo": "xcwds/site", "number": 7, "body": "LGTM"}); isErr {
				t.Fatalf("reviewer comment: %s", text)
			}

			userTok := gh.UserToken()
			for _, c := range append(gh.Calls(), gh.GitCalls()...) {
				if strings.HasPrefix(c.Path, "/app/") || c.Path == "/installation/token" {
					t.Errorf("App endpoint used: %s %s", c.Method, c.Path)
				}
				if strings.HasPrefix(c.Path, "/login/") || c.Path == "/applications/"+clientID+"/grant" {
					continue
				}
				if c.Token != userTok {
					t.Errorf("%s %s used %q, not the member's token", c.Method, c.Path, c.Token)
				}
			}
			if out := v.MustCLI(t, "", "secrets", "list"); strings.Contains(out, "github/app-key") {
				t.Errorf("an App key was stored:\n%s", out)
			}

			// Unlink: revoked upstream with the secret; without it, forgotten
			// with a warning to revoke by hand.
			code, out, errOut := v.CLI(t, "", "account", "unlink", "github", "octo-dev")
			if withSecret {
				if code != 0 || len(gh.UserRevoked()) != 1 {
					t.Errorf("unlink: %d %s %s, revoked %v", code, out, errOut, gh.UserRevoked())
				}
			} else if code == 0 || !strings.Contains(errOut, "GitHub settings") || len(gh.UserRevoked()) != 0 {
				t.Errorf("unlink without a secret: %d %s %s", code, out, errOut)
			}
			if out := v.MustCLI(t, "", "account", "list"); strings.Contains(out, "octo-dev") {
				t.Errorf("still linked:\n%s", out)
			}
			all := v.MustCLI(t, "", "audit", "tail", "-n", "1000")
			if strings.Contains(v.Logs(), userTok) || strings.Contains(all, userTok) {
				t.Error("the member's token leaked into logs or audit")
			}
			v.VerifyAudit(t)
		})
	}
}
