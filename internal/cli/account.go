package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"text/tabwriter"
	"time"
)

// accountCmd links upstream user accounts so roles can act as a person
// (#26): the operator runs `valet account link github`, opens the URL, types
// the code, and Valet keeps the tokens.
func accountCmd(ctx context.Context, args []string, sys IO) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(sys.Stderr, accountUsage)
		return ExitUsage
	}
	switch args[0] {
	case "link":
		return accountLinkCmd(ctx, args[1:], sys)
	case "list":
		return accountListCmd(ctx, args[1:], sys)
	case "unlink":
		return accountUnlinkCmd(ctx, args[1:], sys)
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprint(sys.Stdout, accountUsage)
		return ExitOK
	default:
		_, _ = fmt.Fprintf(sys.Stderr, "valet account: unknown subcommand %q\n\n%s", args[0], accountUsage)
		return ExitUsage
	}
}

const accountUsage = `Usage: valet account <subcommand>

Link a person's own upstream account, so roles configured to act as that
user (identities: {role: "user:LOGIN"}) can. The tokens stay in valetd.

Subcommands:
  link CONNECTOR             Start a device flow: open the URL shown, enter the
                             code, and approve; this waits until you have.
  list                       List linked accounts
  unlink CONNECTOR ACCOUNT   Forget an account and revoke it upstream

Run 'valet account <subcommand> -h' for flags.
`

// sleep waits between polls; tests shorten it.
var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func accountLinkCmd(ctx context.Context, args []string, sys IO) int {
	fs := newFlagSet("valet account link", sys.Stderr)
	conn := addAdminFlags(fs, sys.Getenv)
	pos, code, ok := parseArgs(fs, args, 1)
	if !ok {
		return code
	}
	c, err := conn.client(sys.Getenv)
	if err != nil {
		return fail(sys, "valet account link", err)
	}
	base := "api/accounts/" + url.PathEscape(pos[0]) + "/link"
	var p struct {
		ID              string    `json:"id"`
		UserCode        string    `json:"user_code"`
		VerificationURI string    `json:"verification_uri"`
		ExpiresAt       time.Time `json:"expires_at"`
		Interval        int       `json:"interval"`
	}
	if err := c.do(ctx, http.MethodPost, base, nil, "", &p); err != nil {
		return fail(sys, "valet account link", err)
	}
	_, _ = fmt.Fprintf(sys.Stdout, "Open %s and enter the code %s\n(as the account to link; the code expires at %s).\nWaiting for approval...\n",
		p.VerificationURI, p.UserCode, p.ExpiresAt.Local().Format(time.Kitchen))
	wait := time.Duration(max(p.Interval, 1)) * time.Second
	for {
		if err := sleep(ctx, wait); err != nil {
			return fail(sys, "valet account link", err)
		}
		var st struct {
			Done    bool   `json:"done"`
			Account string `json:"account"`
			Wait    int    `json:"wait"`
		}
		if err := c.do(ctx, http.MethodPost, base+"/"+url.PathEscape(p.ID), nil, "", &st); err != nil {
			return fail(sys, "valet account link", err)
		}
		if st.Done {
			_, _ = fmt.Fprintf(sys.Stdout, "linked %s account %s\n", pos[0], st.Account)
			return ExitOK
		}
		wait = time.Duration(max(st.Wait, 1)) * time.Second
	}
}

func accountListCmd(ctx context.Context, args []string, sys IO) int {
	fs := newFlagSet("valet account list", sys.Stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	conn := addAdminFlags(fs, sys.Getenv)
	if _, code, ok := parseArgs(fs, args, 0); !ok {
		return code
	}
	c, err := conn.client(sys.Getenv)
	if err != nil {
		return fail(sys, "valet account list", err)
	}
	var resp struct {
		Accounts []struct {
			Connector string `json:"connector"`
			Account   string `json:"account"`
		} `json:"accounts"`
	}
	if err := c.do(ctx, http.MethodGet, "api/accounts", nil, "", &resp); err != nil {
		return fail(sys, "valet account list", err)
	}
	if *asJSON {
		_ = json.NewEncoder(sys.Stdout).Encode(resp.Accounts)
		return ExitOK
	}
	tw := tabwriter.NewWriter(sys.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "CONNECTOR\tACCOUNT")
	for _, a := range resp.Accounts {
		_, _ = fmt.Fprintf(tw, "%s\t%s\n", a.Connector, a.Account)
	}
	_ = tw.Flush()
	return ExitOK
}

func accountUnlinkCmd(ctx context.Context, args []string, sys IO) int {
	fs := newFlagSet("valet account unlink", sys.Stderr)
	conn := addAdminFlags(fs, sys.Getenv)
	pos, code, ok := parseArgs(fs, args, 2)
	if !ok {
		return code
	}
	c, err := conn.client(sys.Getenv)
	if err != nil {
		return fail(sys, "valet account unlink", err)
	}
	var resp struct {
		Warning string `json:"warning"`
	}
	path := "api/accounts/" + url.PathEscape(pos[0]) + "/" + url.PathEscape(pos[1])
	if err := c.do(ctx, http.MethodDelete, path, nil, "", &resp); err != nil {
		return fail(sys, "valet account unlink", err)
	}
	if resp.Warning != "" {
		return fail(sys, "valet account unlink", errors.New(resp.Warning))
	}
	_, _ = fmt.Fprintf(sys.Stdout, "unlinked %s account %s and revoked it upstream\n", pos[0], pos[1])
	return ExitOK
}
