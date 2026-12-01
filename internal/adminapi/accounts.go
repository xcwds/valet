package adminapi

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/xcwds/valet/internal/audit"
	"github.com/xcwds/valet/internal/connector"
)

// Accounts: an operator links an upstream user account to a connector (the
// device flow: Valet shows a code, the person approves it upstream), so roles
// can act as that user. The tokens stay in Hekate; only the account name and
// the code the person types ever come back.

func (d Deps) linker(w http.ResponseWriter, r *http.Request) (connector.AccountLinker, bool) {
	l, ok := d.Accounts[r.PathValue("connector")]
	if !ok {
		writeError(w, http.StatusNotFound, "no connector that links accounts by that name")
	}
	return l, ok
}

// record audits an account change; an audit failure fails the request.
func (d Deps) record(ctx context.Context, r *http.Request, action, account string, err error) error {
	ev := audit.Event{
		Interface: audit.InterfaceAdmin, Action: action, Decision: audit.Allow,
		Params: map[string]any{"connector": r.PathValue("connector"), "account": account, "operator": operatorName(r)},
	}
	if err != nil {
		ev.Error = err.Error()
		// An unlink that forgot the account but couldn't revoke it upstream
		// did happen; the error says what's left to do.
		if !errors.Is(err, connector.ErrRevokeFailed) {
			ev.Decision = audit.Deny
		}
	}
	_, aerr := d.Audit.Append(context.WithoutCancel(ctx), ev)
	return aerr
}

func (d Deps) startLink(w http.ResponseWriter, r *http.Request) {
	l, ok := d.linker(w, r)
	if !ok {
		return
	}
	p, err := l.StartLink(r.Context())
	if err != nil {
		if aerr := d.record(r.Context(), r, "account.link", "", err); aerr != nil {
			d.internal(w, aerr)
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (d Deps) pollLink(w http.ResponseWriter, r *http.Request) {
	l, ok := d.linker(w, r)
	if !ok {
		return
	}
	st, err := l.PollLink(r.Context(), r.PathValue("id"))
	if errors.Is(err, connector.ErrUnknownLink) {
		writeError(w, http.StatusNotFound, "no such link in progress (it finished, failed or expired)")
		return
	}
	if err == nil && !st.Done {
		writeJSON(w, http.StatusOK, st)
		return
	}
	// Finished, one way or the other: record it before answering.
	if aerr := d.record(r.Context(), r, "account.link", st.Account, err); aerr != nil {
		d.internal(w, aerr)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (d Deps) listAccounts(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Connector string `json:"connector"`
		Account   string `json:"account"`
	}
	out := []item{}
	names := make([]string, 0, len(d.Accounts))
	for n := range d.Accounts {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		accts, err := d.Accounts[n].LinkedAccounts(r.Context())
		if err != nil {
			d.internal(w, err)
			return
		}
		for _, a := range accts {
			out = append(out, item{n, a})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": out})
}

func (d Deps) unlinkAccount(w http.ResponseWriter, r *http.Request) {
	l, ok := d.linker(w, r)
	if !ok {
		return
	}
	account := r.PathValue("account")
	err := l.Unlink(r.Context(), account)
	if errors.Is(err, connector.ErrNotLinked) {
		writeError(w, http.StatusNotFound, "account not linked")
		return
	}
	if aerr := d.record(r.Context(), r, "account.unlink", account, err); aerr != nil {
		d.internal(w, aerr)
		return
	}
	if errors.Is(err, connector.ErrRevokeFailed) {
		writeJSON(w, http.StatusOK, map[string]string{"warning": err.Error()})
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
