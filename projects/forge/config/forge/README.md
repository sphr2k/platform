# Forge configuration contract

Forge serves the OCI reverse proxy, STS and health endpoints from one Go
HTTP listener. Release policies and broker credentials belong outside the source repository.

Set `POLICY_FILE` to an immutable forge/v1 document. Run
`forge validate <policy-file>` for offline schema, reference, binding,
permission and CEL checks. Runtime startup also performs OIDC discovery,
initializes configured issuers and requires `PUBLIC_URL` and `GHCR_PAT`.
`GHCR_USERNAME` defaults to oauth2. GitHub STS requires `GITHUB_APP_ID`
and a private key in `GITHUB_APP_PRIVATE_KEY_B64` or `GITHUB_APP_PRIVATE_KEY`.
Existing [OCI and STS policies](policy.example.yaml) require no Cloudflare
credentials. An identity issuer for people declares `usages` as a list, for
example `[sts, cloudflare-r2, cloudflare-api, doppler]`, and may hold grants of
those types. `oci` and `github-actions` stand alone in their own issuer. See
[Cloudflare grants](cloudflare.md).

People's ID tokens are short-lived. A client may send the access token of the
same login in the `Forge-Access-Token` header next to the bearer ID token. Forge
then accepts the ID token past its expiry if both come from the same issuer and
subject, the access token's `client_id` is the ID token's audience, and both were
issued within one minute. Claims come from the ID token; the identity expires
with the access token. Group changes therefore take effect at the next login.
GitHub Actions and static `jwksUri` issuers do not accept pairs.

## GitHub Actions

[Example policy](actions.example.yaml) uses synthetic IDs and shows the
default Cloudflare limits. Replace all example identities and resources
under independent review. Enable only the audiences the workflow needs.

| Audience | Method and path | Result |
| --- | --- | --- |
| forge-github | POST /v1/sts/github/token | GitHub installation token |
| forge-doppler | POST /v1/sts/doppler/token | token, expires_at |
| forge-oci | Registry operations under /v2/ | Authorized GHCR proxy |
| forge-cloudflare-api | POST /v1/sts/cloudflare/token | token, expires_at |
| forge-cloudflare-r2 | POST /v1/sts/cloudflare/r2 | access_key_id, secret_access_key, session_token, expires_at |

Use job-level `id-token: write` only in approved jobs. Request a fresh
GitHub OIDC token for the exact audience just before use. Send it as a
Bearer credential to STS with application/json. Keep secrets in process
memory, disable tracing, mask values before invoking tools and never put
credentials in logs, job outputs, artifacts or persistent registry config.
Use the returned expiry to plan a new exchange for long jobs.

The Actions issuer uses discovery and a single audience per JWT. All
principals require the configured owner and repository IDs, repository,
exact branch, event, workflow filename and CEL condition. Set environment to require a named environment.
For reusable workflows add `reusable` with the full
`owner/repo/.github/workflows/file.yml@<40-character-commit-sha>` and
call that exact revision. Both caller and job workflow must match.
By default, the branch must be protected. A missing protection claim
fails closed in this mode. Validate claims on the actual consumer before
activation.

For a private repository without branch protection, an independently reviewed
policy may set `actions.commit` to a full lowercase Git commit SHA. Only
`workflow_dispatch` is eligible. Both `sha` and `workflow_sha` must match
that pin, in addition to the repository, workflow and branch checks.
Every commit change requires another policy review. Use this mode separately from private-main.

An alternative for private main is the following fragment inside an
existing Actions binding with exact owner, repository and caller fields.

```yaml
mode: private-main
ref: refs/heads/main
event: schedule
runnerEnvironments: [github-hosted]
reusable: example/ci/.github/workflows/shared.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

This mode accepts an unprotected ref only with signed private visibility
and the exact reusable workflow path and SHA. It trusts caller content.
The pin cannot establish review of checked-out code or supplied inputs.

For plans on pull requests in a private repository, use `private-pr`:

```yaml
mode: private-pr
ref: refs/heads/main
event: pull_request
runnerEnvironments: [self-hosted]
reusable: example/ci/.github/workflows/shared.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

Here `ref` names the base branch. The job must carry `ref`
`refs/pull/<n>/merge`, the matching `base_ref`, the caller
`workflow_ref` at that merge ref, signed private visibility and the
exact reusable workflow. The job runs unreviewed pull request code, so
every grant of a `private-pr` principal must be read-only. That means
Cloudflare API permissions ending in ` Read`, R2 `GetObject`,
`HeadObject` and `ListObjectsV2`, OCI `pull`, GitHub `read` and Doppler.
A read grant still exposes what it can read to that code.

Choose one event per principal. A schedule is opt-in and takes the same
grants as push and dispatch. Use a separate principal for push or workflow_dispatch.
Both schedule and private-main require an explicit runner list. Only
`[github-hosted]` is supported here. The signed
[runner_environment claim](https://docs.github.com/en/actions/reference/security/oidc)
cannot distinguish individual self-hosted runner pools. Existing bindings
without the list retain their CEL conditions.

## Doppler exchange

See the [isolated policy example](doppler.example.yaml). The request
contains only the exact project identifier and config name.

```json
{"project":"sample","config":"dev"}
```

The broker requests [read-only service tokens](https://docs.doppler.com/reference/service_tokens-create)
with Unix expiry. Policy sets a whole-second TTL of 1–300 seconds.
Requests cannot change access or lifetime. The response includes the
fresh token and its UTC expiry. A service token may expose workplace
metadata, project config and environment names, and config logs.
Keep unrelated trust domains in separate projects.

Only a configured Doppler broker needs `DOPPLER_ISSUER_TOKEN` and
`DOPPLER_STATE_FILE`. Confine the issuer to the broker. Its permissions
can exceed all delegated grants. Use a private, persistent writable
directory with file locking and atomic rename. All issuers for a workplace
must use the same ledger and its adjacent `.lock` file. Persist both together. Independent disks
do not coordinate.
The ledger stores reservation names, deadlines and cooldowns without
credentials. Reserve before issuing and keep ambiguous reservations
through expiry plus 30 seconds. A reported missing expiry holds a slot
until manual reconciliation. After storage loss, stop issuance
and reconcile outstanding tokens before initializing a replacement.

Set `tokenBudget` (1–49) below the [workplace limit](https://docs.doppler.com/docs/platform-limits)
after allowing for other clients and operational headroom. A full budget,
quota rejection or upstream throttle returns 429. Respect Retry-After.
Do not retry ambiguous issuance automatically. Audit outcomes identify
the authorized scope without logging denied input, upstream bodies or tokens.

To rotate, suspend issuance, replace the issuer through the independent
secret authority, preserve the ledger and revoke the old issuer. Remove
grants to stop new exchanges. Revoke outstanding service tokens separately
or wait for expiry. Reconcile any unexpectedly non-expiring token manually.
Before activation, separately authorize a disposable project test for
exact response fields, own-config reads, sibling and foreign config denial,
write denial, expiry and revocation. Never use production secrets as fixtures.

## Cloudflare exchanges

A single account is configured. Each request must name it. Optional
`ttl_seconds` is a positive integer. Policy durations use Go syntax.
REST defaults to 15 minutes with a one-hour maximum and a 24-hour
configuration ceiling. Ordinary R2 sessions default to five minutes and may be requested
for up to 24 hours; `cloudflare.r2DefaultTTL` and `cloudflare.r2MaxTTL` change that, up to
seven days (see [Cloudflare grants](cloudflare.md)).
See [Cloudflare scope and state grants](cloudflare.md) for the opt-in
state exception. Times in responses are UTC RFC3339.

REST example for the fixture:

```json
{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","api":[{"permissions":["Account Settings Read"]}],"ttl_seconds":600}
```

Each entry selects account permissions or names one exact zone ID with
`zone`. Forge resolves allowlisted selectable groups by native name and
scope. All requested resource and permission pairs require grants. No
wildcards or token management. Configure one account-owned `CLOUDFLARE_API_TOKEN`
with Account API Tokens Read and Edit and Workers R2 Storage Edit.
When the cloudflare section is present, startup requires successful account
token verification. Verification establishes identity and active status.
It does not prove that the configured permissions are sufficient.
REST grants also require permission discovery and an initial inventory pass.
Use one issuing process. Rotation changes the ownership signature, so
reconcile before replacing this root. Review failed revocations manually.

R2 example for the fixture:

```json
{"account":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","r2":{"bucket":"example-state","prefix":"production/network/","actions":["GetObject"]}}
```

Forge uses the verified token ID as the R2 access key ID and the lowercase
SHA-256 hex digest of the token value as the parent secret in memory.
Rotating the root affects REST cleanup and all derived R2 sessions.
Keep consumer grants limited to required resources. Local signing targets the
global account S3 endpoint. Without a prefix, a grant or request covers the whole bucket.
Otherwise prefixes are directories ending in
a slash. Each path segment uses ASCII letters, digits, dot, underscore
or hyphen and cannot be a relative navigation segment. Pass all three
credential fields to the S3 client.

Each successful exchange issues fresh credentials. A JWT can be reused
until expiry. Cloudflare exchanges share a per-principal fixed one-minute
window and concurrency cap. Account token creation serializes inventory
checks and reserves capacity for uncertain outcomes. A 429 includes
Retry-After. A failed create may still have consumed quota. Do not retry
ambiguous writes automatically. Periodic cleanup deletes only expired
tokens with verified ownership. Watch structured audit outcomes, inventory
and cleanup failures. Removing a grant does not revoke a delivered token.
