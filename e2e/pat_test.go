package e2e

import (
	"path/filepath"
	"strings"
	"testing"
)

// With auth: pat, the implementer flow works the same, and the first wall
// (Valet's policy) still refuses what the job may not do: only the token
// differs. The operator's PAT is never revoked when a job ends.
func TestImplementerWithAPAT(t *testing.T) {
	requireGit(t)
	gh := NewFakeGitHub(t)
	pat := "github_pat_" + strings.Repeat("Ab3_", 15) // built at run time, never committed
	gh.AddPAT(pat, map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}, "xcwds/site")
	v := StartPAT(t, gh, pat)
	v.GitHub.HostRepo("xcwds/site")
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
		t.Errorf("push to main with a PAT: %v\n%s", err, out)
	}

	// Every upstream call carried the PAT; no App endpoint was used.
	for _, c := range gh.Calls() {
		if strings.HasPrefix(c.Path, "/app/") || c.Path == "/installation/token" {
			t.Errorf("App endpoint used in PAT mode: %s %s", c.Method, c.Path)
		} else if c.Token != pat {
			t.Errorf("%s %s used %q, not the PAT", c.Method, c.Path, c.Token)
		}
	}
	// Revoking the job doesn't revoke the operator's token.
	v.MustCLI(t, "", "job", "revoke", job.ID)
	for _, c := range gh.Calls() {
		if c.Method == "DELETE" {
			t.Errorf("Valet tried to revoke the PAT: %s %s", c.Method, c.Path)
		}
	}
	if strings.Contains(v.Logs(), pat) || strings.Contains(v.MustCLI(t, "", "audit", "tail", "-n", "1000"), pat) {
		t.Error("the PAT leaked into logs or audit")
	}
	v.VerifyAudit(t)
}
