// Package connector is Hephaestus, the seam between Valet's core and the
// upstreams it brokers (RFC Connector model, decision 7).
//
// A connector owns one upstream: its credentials, its catalog of actions, how
// to execute them and, optionally, how to classify raw proxied requests as
// actions. Core code routes actions to connectors through this package and
// never imports a specific connector; internal/connector/builtin is the one
// place in-tree connectors are listed.
package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/xcwds/valet/internal/jobs"
	"github.com/xcwds/valet/internal/secrets"
)

// Risk is an action's risk level.
type Risk string

// Risk levels.
const (
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

// ActionSpec describes one action in a connector's catalog.
type ActionSpec struct {
	// Name within the connector's namespace, e.g. "pr.comment" (the full
	// name is "github.pr.comment").
	Name        string
	Description string
	// Params is the JSON Schema params must satisfy. It is published as the
	// MCP tool's input schema (#14), so it is the contract with agents.
	Params *jsonschema.Schema
	Risk   Risk
	// Sensitive lists top-level params keys the audit log must redact.
	Sensitive []string
	// Interfaces lists the only interfaces (audit.InterfaceMCP, …) that may
	// request this action; empty means any. git.push, for instance, comes
	// only from the git proxy, so MCP neither offers nor runs it.
	Interfaces []string
}

// Available reports whether iface may request the action.
func (s ActionSpec) Available(iface string) bool {
	return len(s.Interfaces) == 0 || slices.Contains(s.Interfaces, iface)
}

// Action is a request to perform an action.
type Action struct {
	Connector string
	Name      string          // within the connector, as in ActionSpec.Name
	Params    json.RawMessage // validated against the spec before use
}

// FullName is the action's namespaced name, as policy and audit see it.
func (a Action) FullName() string { return a.Connector + "." + a.Name }

// Credential is an upstream credential minted for one job.
type Credential struct {
	Secret    secrets.Secret
	ExpiresAt time.Time // zero means it doesn't expire on its own
	// Data is connector-private (e.g. which installation a token is for).
	Data any
}

// Result is what an executed action returns to the agent.
type Result struct {
	// UpstreamStatus is the upstream's HTTP status, recorded in the audit
	// log; 0 when there was no HTTP call.
	UpstreamStatus int
	// Body is returned to the agent as JSON. It must never contain a
	// credential (decision 1).
	Body any
}

// Connector is one upstream.
type Connector interface {
	// Name is the action namespace, e.g. "github".
	Name() string
	// Actions returns the catalog.
	Actions() []ActionSpec
	// Mint returns the narrowest credential for the job's grants.
	Mint(ctx context.Context, job jobs.Job) (Credential, error)
	// Execute performs an allowed action with a credential Mint returned.
	Execute(ctx context.Context, cred Credential, job jobs.Job, a Action) (Result, error)
}

// Classifier is implemented by connectors that can map a raw proxied request
// to an action, so proxy traffic is judged in the same terms as MCP calls.
type Classifier interface {
	Classify(r *http.Request, body []byte) (*Action, error)
}

// GitRemote is implemented by connectors that host git repositories, so the
// git proxy (Ariadne, #17) can reach them over smart HTTP. The provider in
// /git/{provider}/{owner}/{repo}.git is the connector's Name(); the git
// actions themselves (git.fetch, git.push) are generic and live in core.
type GitRemote interface {
	// GitRepo canonicalizes an owner/name from a URL path, or refuses it.
	// Policy sees the canonical form.
	GitRepo(raw string) (string, error)
	// GitURL is the upstream smart-HTTP base for a canonical repo, e.g.
	// https://github.com/owner/name.git.
	GitURL(repo string) (*url.URL, error)
	// GitAuth sets the upstream credential on an outgoing request.
	GitAuth(r *http.Request, cred Credential)
}

// Errors an AccountLinker returns that core code acts on.
var (
	// ErrUnknownLink: no link in progress by that ID (finished, failed or expired).
	ErrUnknownLink = errors.New("no such link in progress")
	// ErrNotLinked: Unlink of an account that isn't linked.
	ErrNotLinked = errors.New("account not linked")
	// ErrRevokeFailed: Unlink forgot the account but couldn't revoke it upstream.
	ErrRevokeFailed = errors.New("forgot the account, but revoking it upstream failed")
)

// AccountLinker is implemented by connectors that can act as a person's
// own account on the upstream, linked once by the operator with an OAuth
// device flow (#26). Core code drives it without knowing the upstream.
type AccountLinker interface {
	// StartLink begins a device flow: the person opens VerificationURI
	// and enters UserCode.
	StartLink(ctx context.Context) (LinkPrompt, error)
	// PollLink checks a started flow once. Done with Account set means
	// linked; an error means it failed for good (denied, expired).
	PollLink(ctx context.Context, id string) (LinkStatus, error)
	// LinkedAccounts lists the linked accounts.
	LinkedAccounts(ctx context.Context) ([]string, error)
	// Unlink forgets an account and revokes its authorization upstream.
	Unlink(ctx context.Context, account string) error
}

// LinkPrompt is what to show the person linking their account.
type LinkPrompt struct {
	ID              string    `json:"id"` // Valet's handle for the flow, never the upstream's device code
	UserCode        string    `json:"user_code"`
	VerificationURI string    `json:"verification_uri"`
	ExpiresAt       time.Time `json:"expires_at"`
	Interval        int       `json:"interval"` // seconds between polls
}

// LinkStatus is a poll's answer.
type LinkStatus struct {
	Done    bool   `json:"done"`
	Account string `json:"account,omitempty"`
	// Wait is how long to wait before the next poll (seconds).
	Wait int `json:"wait,omitempty"`
}

// Revoker is implemented by connectors whose credentials can be revoked
// upstream before they expire. The cache calls it when it drops a credential
// (job revoked or ended).
type Revoker interface {
	Revoke(ctx context.Context, cred Credential) error
}

var (
	namespaceRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
	actionRe    = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,4}$`)
)

func validateSpec(ns string, s ActionSpec) error {
	if !actionRe.MatchString(s.Name) {
		return fmt.Errorf("%s: action name %q: want dot-separated lowercase words", ns, s.Name)
	}
	switch s.Risk {
	case RiskLow, RiskMedium, RiskHigh:
	default:
		return fmt.Errorf("%s.%s: risk %q: want low, medium or high", ns, s.Name, s.Risk)
	}
	if s.Description == "" {
		return fmt.Errorf("%s.%s: needs a description (agents see it)", ns, s.Name)
	}
	if s.Params == nil || s.Params.Type != "object" {
		return fmt.Errorf("%s.%s: params schema must be an object schema", ns, s.Name)
	}
	// Unknown params are refused, so nothing policy didn't see can ride
	// along to the upstream.
	if !isFalse(s.Params.AdditionalProperties) {
		return fmt.Errorf("%s.%s: params schema must set additionalProperties: false (use connector.Object)", ns, s.Name)
	}
	return nil
}

func isFalse(s *jsonschema.Schema) bool {
	return s != nil && s.Not != nil && reflect.ValueOf(*s.Not).IsZero()
}

// Object builds a closed params schema: the given properties, the required
// ones, and nothing else.
func Object(props map[string]*jsonschema.Schema, required ...string) *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:                 "object",
		Properties:           props,
		Required:             required,
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}},
	}
}
