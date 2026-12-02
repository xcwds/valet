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

## Acting as a person: user identities

By default every job acts as the App, so GitHub shows its pull requests and comments as made by
`your-app[bot]`. A role can instead act as **a person, via the App**: GitHub then shows the
activity as that user's, with the App's badge, so it's attributed to both. Valet does this with the
App's **user-to-server tokens**, which the person grants once with GitHub's device flow.

### Set it up

1. In the App's settings, tick **Enable Device Flow**, and note the **Client ID**. Under
   **Client secrets**, generate one. Keep **Expire user authorization tokens** on (the default):
   Valet refreshes the eight-hour tokens itself.
2. Store the client secret, which Valet needs to refresh and revoke user tokens:

   ```sh
   valet secrets set github/client-secret < client-secret.txt
   ```

3. Choose an identity per role in the connector:

   ```yaml
   github:
     app_id: "123456"
     installation_id: 7890123
     private_key_secret: github/app-key
     client_id: Iv23liExample
     client_secret_secret: github/client-secret
     identities:
       implementer: user:your-login   # acts as you, via the App
       # every other role: installation (the App itself)
   ```

4. Link the account. Run this and follow the prompt, signed in to GitHub as that user:

   ```sh
   valet account link github
   # Open https://github.com/login/device and enter the code ABCD-1234 ...
   # linked github account your-login
   ```

`valet account list` shows linked accounts. `valet account unlink github your-login` makes Valet
forget the account and revokes the App's authorization for it on GitHub, so no token from it works
any more. Linking and unlinking are audited (`account.link`, `account.unlink`). Valet stores only
the refresh token, encrypted in its secret store, and never shows any token.

A role whose user isn't linked can't act on GitHub: its actions fail, and the audit log says why.

### What you trade

A user token can't be narrowed the way an installation token is. It carries what **both** the App
and the person may do, on every repository they share, and it's the same token for every job of
that identity. So for those jobs **Valet's policy is the only per-job narrowing**, and:

- **It acts as the person.** If they're a code owner, an approval it submits *is* their approval,
  and it can push wherever they can, including past rulesets they may bypass. Keep **reviewer**
  roles on `installation` (the default), and give user identities to roles that open pull requests
  for someone else to review, like `implementer`.
- **It outlives jobs.** Ending a job doesn't revoke it (other jobs share it); only unlinking does.
  It never leaves Valet, as with every upstream credential.
- **Rulesets still apply** to what the person can't bypass. Keep the person off bypass lists if you
  can, and keep the App off them always.

Valet still checks that every repository a job names belongs to the App's installation account and
is reachable by the person through the App, and refuses the job's GitHub actions otherwise.

## A member of an org's App: `auth: user`, no private key

The modes above need the App's **private key**, because Valet mints installation tokens with it. That
suits one Valet acting as a service account. But when an org has one GitHub App and each member runs
their own agents through their own Valet, members shouldn't hold the App's key. With `auth: user`,
Valet needs only the App's **client ID**. It acts as the member, via the App, with the user token
the member grants through the device flow.

**The org admin, once:**
1. Creates the App as in steps 1 and 2: the permissions agents need, installed on the org's
   repositories for agents.
2. Ticks **Enable Device Flow**.
3. Shares the **Client ID**, which isn't a secret.
4. Optionally shares a **client secret** (see below). The private key stays with the admin.

**Each member:**

```yaml
github:
  auth: user
  client_id: Iv23liExample
  owner: your-org          # jobs may only name repositories under this account
  login: your-login        # who this Valet acts as; linking anyone else is refused
  # client_secret_secret: github/client-secret   # optional, see below
```

```sh
valet account link github   # open the URL, enter the code, approve as your-login
```

Every role with `permissions` acts as the member, and Valet's policy still decides each action. A
user token reaches only repositories where the App is installed **and** the member has access, so
Valet checks that each job repository is under `owner` and reachable with the member's token.

**With or without the client secret:**

| | With `client_secret_secret` | Without |
| --- | --- | --- |
| Stored in Hekate | the refresh token | the access token and the refresh token |
| After 8 hours | Valet refreshes the token itself | Valet tries a refresh without the secret. If GitHub refuses, it uses the current token until it expires, then asks you to link again |
| `valet account unlink` | also revokes the grant on GitHub | forgets the account and warns you to revoke the App under **GitHub settings → Applications → Authorized GitHub Apps** |

A client secret can't mint a token by itself; it only refreshes or revokes tokens members have
already granted. Still, it's one secret shared across the org. An admin who'd rather not share it
can untick **Expire user authorization tokens** in the App. Then the member's token lasts until it
is revoked, and no refresh is needed.

Everything in [What you trade](#what-you-trade) applies here, to every role. Valet's policy is the
only per-job narrowing, and the token can do anything the member can, including approving as them.
Keep the member out of `CODEOWNERS` for the repositories where their agents work, or keep
`pr.review.submit` out of your roles' policy.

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
