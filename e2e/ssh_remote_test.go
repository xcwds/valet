package e2e

import (
	"path/filepath"
	"strings"
	"testing"
)

// A checkout mounted from a host that uses SSH keeps an SSH-form origin.
// The agent's git config (docs/git.md) rewrites those to Valet as well, so
// clone and push go through Ariadne and its policy, with only the session
// token, and Valet never speaks SSH.
func TestSSHRemotesGoThroughValet(t *testing.T) {
	requireGit(t)
	v := Start(t)
	v.GitHub.HostRepo("xcwds/site")
	job := v.CreateJob(t, "implementer", "xcwds/site")

	for _, remote := range []string{"git@github.com:xcwds/site.git", "ssh://git@github.com/xcwds/site.git"} {
		work := filepath.Join(t.TempDir(), "site")
		if out, err := v.Git(t, job, filepath.Dir(work), "clone", "-q", remote, work); err != nil {
			t.Fatalf("clone %s: %v\n%s", remote, err, out)
		}
		if out, _ := v.Git(t, job, work, "config", "remote.origin.url"); strings.TrimSpace(out) != remote {
			t.Errorf("origin = %q, want it left as %q", out, remote)
		}
		_, _ = v.Git(t, job, work, "commit", "-q", "--allow-empty", "-m", "fix")
		branch := "agent/" + job.ID + "/" + map[bool]string{true: "scp", false: "ssh"}[strings.HasPrefix(remote, "git@")]
		if out, err := v.Git(t, job, work, "push", "-q", "origin", "HEAD:refs/heads/"+branch); err != nil {
			t.Fatalf("push via %s: %v\n%s", remote, err, out)
		}
		if v.GitHub.Ref("xcwds/site", "refs/heads/"+branch) == "" {
			t.Errorf("%s didn't reach GitHub", branch)
		}
		// Policy still applies: the implementer can't push to main.
		if out, err := v.Git(t, job, work, "push", "origin", "HEAD:refs/heads/main"); err == nil || !strings.Contains(out, "implementer/push-elsewhere") {
			t.Errorf("push to main via %s: %v\n%s", remote, err, out)
		}
	}
	if FindAudit(v.Audit(t, job.ID), "git.push") == nil {
		t.Error("no git.push in the audit log")
	}
	v.VerifyAudit(t)
}
