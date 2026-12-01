# Setting up the GitHub App

Valet acts on GitHub as one GitHub App (RFC decision 9). For each job it mints an installation
token narrowed to exactly the job's repositories and to its role's permissions, so even a token
that escaped Valet couldn't approve, merge or touch other repositories beyond what the role allows.

## 1. Create the App

In your account or organization: **Settings → Developer settings → GitHub Apps → New GitHub App**.

- **Webhook:** off. Valet doesn't receive events.
- **Repository permissions:** the union of what the roles need. With the default roles:

  | Permission    | Level        | Used by                       |
  | ------------- | ------------ | ----------------------------- |
  | Contents      | Read & write | implementer (read: reviewer)  |
  | Pull requests | Read & write | reviewer, implementer         |
  | Issues        | Read & write | triage                        |
  | Metadata      | Read         | everyone (GitHub requires it) |
  | Checks        | Read         | reviewer, implementer         |

  Grant nothing else. Never grant Administration: Valet refuses to request it, and the App doesn't
  need it.
- **Where can this App be installed:** only on this account.

Note the **App ID**, then **Generate a private key** and download the `.pem` file.

## 2. Install it

**Install App** → choose **Only select repositories** and pick the repositories agents may work
in. Note the **installation ID** from the URL of the installation's settings page
(`…/settings/installations/<id>`).

Every repository in a job must belong to the account the App is installed on; Valet refuses others,
so a job for `someone-else/site` can never become a token for your `site`.

## 3. Give Valet the key

The key goes into Valet's encrypted secret store, never into a config file:

```sh
valet secrets set github/app-key < my-app.private-key.pem
shred -u my-app.private-key.pem   # or keep it somewhere safe offline
```

## 4. Configure the connector

In the connectors file (`connectors:` in `valet.yaml`):

```yaml
github:
  app_id: "123456"
  installation_id: 7890123
  private_key_secret: github/app-key
  # api_url: https://github.example.com/api/v3   # GitHub Enterprise Server
  # git_url: https://github.example.com          # and where it serves git (default https://github.com)
  # permissions:        # per role; omitted means the defaults below
  #   reviewer:    { contents: read,  pull_requests: write, checks: read, metadata: read }
  #   implementer: { contents: write, pull_requests: write, checks: read, metadata: read }
  #   triage:      { issues: write, metadata: read }
```

A role not listed under `permissions` gets no GitHub token at all. Levels are `read` or `write`.

## 5. Protect your branches

Valet's policy is the first wall; GitHub's rulesets are the second (RFC decision 4). Apply and
check them with [github-rulesets.md](github-rulesets.md), and keep the App off every bypass list.

## How tokens behave

- Minted on a job's first GitHub action, cached for the job, refreshed five minutes before GitHub's
  one-hour expiry, never used past the job's end.
- Revoked on GitHub (`DELETE /installation/token`) as soon as the job is revoked.
- If GitHub ever returns more permissions or repositories than asked for, the token is revoked and
  refused.
- Failed mints back off per job (1 s doubling to 5 min), and a rate-limit answer from GitHub pauses
  every mint until GitHub says to retry, so an agent can't burn the App's quota through Valet.

## Without an App: a fine-grained personal access token

If you can't create a GitHub App, Valet can use a **fine-grained personal access token** instead.
Everything Valet does on its side is unchanged: the token never leaves Valet, every action is
checked against policy and audited, and agents still hold only their session token. What you give
up is GitHub's half of the defense (RFC decision 4):

| With the App                                                     | With a PAT                                                                                                       |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| A token per job, for that job's repositories and role only        | **One token for every job**: each job can reach every repository and permission the PAT has, if policy allows    |
| Revoked on GitHub when the job ends; expires within the hour      | **Not revoked by Valet** (it can't be); it lives until you revoke it or it expires                               |
| Acts as the App, a bot: its approval never satisfies a code owner review | **Acts as the account that owns it**: if that's you, a review it submits *is* your review (see below)     |
| Never on a bypass list                                             | Bypasses whatever rulesets the account can bypass                                                                 |

So with a PAT, **Valet's policy is the only wall** between an agent and anything the token can do.
To keep that acceptable:

- **Use a separate machine account** for the token, not your own. Give it write access to the
  agents' repositories only, keep it **out of `CODEOWNERS`** and off every ruleset bypass list,
  and never make it an admin. Then GitHub still refuses what a policy bug would let through: its
  approvals aren't a code owner's, and it can't push to protected branches.
- **Fine-grained only.** Create it under **Settings → Developer settings → Personal access tokens
  → Fine-grained tokens**, limited to **only the repositories agents work in**, with
  **Contents: read & write**, **Pull requests: read & write**, **Issues: read & write** (for triage
  jobs) and **Metadata: read**. Nothing else; never Administration. Valet refuses classic tokens
  (`ghp_…`), which reach every repository the account can, often as admin.
- **Set an expiry** and rotate it: `valet secrets set github/pat` with the new one. Jobs that
  already have the old one keep it until they end.

Store it and configure the connector:

```sh
valet secrets set github/pat < token.txt   # or paste it, then Ctrl-D
```

```yaml
github:
  auth: pat
  token_secret: github/pat
  owner: your-account          # jobs may only name repositories under this account
  # permissions:               # still decides which roles get GitHub at all
```

When a job first needs GitHub, Valet checks every repository the job names is under `owner` and
reachable with the token, and refuses the job's GitHub actions otherwise. `deploy/github/check.sh`
still checks the rulesets; run it knowing the PAT's account is what must not be on a bypass list.
