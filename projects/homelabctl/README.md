# homelabctl

`homelabctl` is the single supported operator CLI for cluster bootstrap and
node lifecycle on the OKE-hosted homelab. Provider operations use
native Go SDKs; Kubernetes operations use the Go client.
No OpenTofu state or provider CLI is involved.

The production node set currently contains:

- `homelab-node-2`: HCloud cattle worker, created and replaced through this tool
- `homelab-node-3`: native OKE Ampere worker, managed through `plan/apply oke`
- `homelab-node-1`: ESXi PET; existing-host upgrades and explicit enrollment are
  allowed, while VM creation/replacement remain refused

HCloud, ESXi, and OCI are managed through their native Go APIs. OCI uses the
official OCI Go SDK directly; infrastructure state is discovered from OCI and
reconciled against `platform.yaml`. No OpenTofu/Pulumi state or provider CLI is
involved. OCI mutations are serialized by the Kubernetes Lease
`homelab-system/homelabctl-oci-worker`; the Lease contains only a temporary
holder and expiry, not OCI resource IDs or join credentials.

## Command surface

The canonical grammar is verb-first:

```text
homelabctl get cluster|nodes|gitops
homelabctl describe cluster|gitops
homelabctl describe node [NAME]
homelabctl plan cluster|gitops|app-dependencies|platform-components
homelabctl plan node [NAME] [--enroll]
homelabctl apply cluster|gitops|app-dependencies|platform-components
homelabctl apply node [NAME] [--enroll] [--yes]
homelabctl doctor
homelabctl auth kubernetes
```

`plan` may read APIs, run resolvers, render, validate, and use disposable
workspaces, but it never persists desired-state changes. `apply` follows the
same planning path before mutation. `apply node --dry-run`, noun-first
`gitops ...`, and `update ...` remain hidden/deprecated compatibility spellings.
`secrets smb` and `codex` remain unchanged utility namespaces and are postponed
for a separate design.

To retire a managed cattle/disposable node, keep its declaration and set
`state: absent` (omitted or `present` keeps the existing behavior). Inspect with
`plan node NAME`, then confirm `apply node NAME` or pass `--yes`. Apply drains a
ready worker, deletes the provider instance and Kubernetes Node, and never
recreates it. A repeated apply is a no-op once both are absent. Remove the YAML
entry only afterwards. Pet nodes and host-only enrollment refuse removal.
After provider deletion completes, absent also removes declared HCloud Primary
IPs and the node-named firewall, plus associated Fabrik AddressClaims,
NodeReports, Members and Enrollments. Plans include residual resources even
when the server and Kubernetes Node are already gone; retries finish cleanup.
IPs assigned elsewhere, shared/foreign firewalls, conflicting Fabrik installation
references and CR finalizers block cleanup. Fabrik records use UID and resource
version delete preconditions. Persistent volumes and shared infrastructure remain
untouched. Replacement retains stable IPs/firewalls through the instance-only
Delete path.

## Command semantics

The verb-first resource grammar is the canonical model for persistent desired
state, but it is not the only valid shape for every operator workflow.

Use resource lifecycle verbs when the operation is about durable state:

```text
get       concise read-only state
describe  detailed read-only state
plan      mutation-free preview of persistent convergence
apply     converge persistent desired state
```

Use explicit domain action verbs when the operation is primarily a runtime or
diagnostic activity, for example `observe`, `trace`, `logs`, `exec`,
`suspend`, `resume` or `doctor`. An action may perform bounded live
mutation without becoming `apply` when that mutation is intrinsic to the
operation, its side effects and expiry/recovery semantics are explicit, and the
normal source of truth remains authoritative.

The design rule is:

> Persistent desired state uses resource lifecycle verbs. Runtime and diagnostic
> activities use explicit action verbs.

Consistency means that the same verb keeps the same meaning; it does not require
every domain to expose a symmetric `get/describe/plan/apply` surface.

For example, bounded L7 debugging uses an action-oriented shape:

```text
homelabctl observe l7 media/sonarr --port 8989 --duration 15m
```

even though the implementation temporarily changes the live Cilium dataplane.
That operation is diagnostic runtime state, not durable desired-state
convergence. New command proposals should classify operations as persistent
desired-state lifecycle or runtime/action before choosing a verb.

Every command accepts `--platform-file` and `--repo-root`; `--kubeconfig` is
optional and defaults to the ambient kubeconfig/current context. Examples:

```bash
mise run homelabctl get nodes
mise run homelabctl plan node homelab-node-2
mise run homelabctl apply node homelab-node-2 --yes
mise run homelabctl plan gitops
mise run homelabctl plan gitops --allow-mass-deletions
mise run homelabctl apply gitops --yes
mise run homelabctl apply gitops --allow-mass-deletions
```

Locally, both `plan gitops` and `apply gitops` first synchronize the existing
`GITOPS_REPO` checkout (default: `<repo-root>/../homelab-gitops`) with the
latest `origin/main` using **fetch + fast-forward only**. The CLI prints the
checkout, previous revision, freshly fetched remote revision, active revision,
and whether it advanced. A dirty checkout, wrong branch, divergent local
commit, missing checkout, or fetch error fails before rendering; no automatic
rebase, merge commit, reset, or checkout creation occurs. In CI (including
Buildkite), this step is skipped because the checkout is supplied fresh.

When running interactively, `plan gitops` offers to open the prepared staged
render in VS Code. `apply gitops` now offers the same review **before** the
final publication confirmation, using the very same temporary workspace.
With `--yes` or noninteractive execution, the VS Code prompt is skipped.

Apply publishes the reviewed render from its isolated worktree. If the remote
branch advances after review, apply stops and asks for a fresh plan. It
fast-forwards the reusable local checkout only after a successful push.

GitOps renders that delete more than 20 paths are blocked by default. The
`--allow-mass-deletions` flag explicitly overrides that limit for one
`plan gitops` or `apply gitops` invocation and marks the plan with a warning.
The flag is never persisted.

Result data goes to stdout. Progress, interactive UI, and diagnostics use
stderr so structured stdout remains machine-readable. Usage errors exit 2,
runtime failures exit 1, and secret material never appears in output.

## Platform component updates

`homelabctl plan platform-components` discovers every `imgpkgBundle` consumer
of `ghcr.io/sphr2k/homelab-platform-components-bundle` in the repository's
`vendir.yml`, including CRDs and additional component paths. It uses vendir to
resolve the latest published stable deployment bundle, independently of CLI
release versions and existing exact pins, then prepares every consumer at the
same tag and immutable digest in a disposable workspace.

The plan lists every consumer's current and target bundle reference and all
source, lock and vendor file changes. `apply platform-components` displays the
same plan and materializes the reviewed prepared result after confirmation;
it rejects relevant source edits made after preparation. Ordinary vendir sync
continues to use exact source pins and digest locks. Adding a consumer requires
only a vendir declaration, not a CLI code change. This command updates repository
files; GitOps publication remains a separate operation.

The real vendir/GHCR integration check is opt-in:

```sh
HOMELABCTL_VENDIR_INTEGRATION=1 go test ./internal/update -run TestPlatformVendirIntegration -count=1
```

## Node declarations

Node facts live below `nodes.cloud` or `nodes.local` in `platform.yaml`. The
CLI does not contain names, addresses, interfaces, machine sizes, or
credentials. A cattle HCloud declaration needs:

```yaml
nodes:
  cloud:
    - name: homelab-node-2
      provider: hcloud
      lifecycle: cattle
      auth:
        username: ubuntu
        sshPublicKey: ssh-ed25519 REPLACE_ME
      providerCredentials:
        dopplerSecret: HETZNER_API_TOKEN
      placement:
        location: fsn1
        serverType: cx23
        firewall: homelab-node-2
        primaryIPv4: 178.104.183.96
        inboundRules:
          - {protocol: tcp, port: "22", sourceCIDRs: ["0.0.0.0/0", "::/0"], description: SSH}
      image:
        name: ubuntu-24.04
      labels:
        homelab.sphr2k.io/location: cloud
        homelab.sphr2k.io/ingress: cloud
        homelab.sphr2k.io/provider: hcloud
```

When `placement.primaryIPv4` is set, create attaches that existing Primary IP
instead of allocating a new one. Ingress addressing in `targets.*.ingress.publicIPv4`
must match. `apply node` updates labels and Spot bids in place and replaces
when type, image, location, or primary IPv4 drifted. When Rackspace assigns a
fresh server to an existing Spot pool, apply preserves the pool and public
address, cleans up stale Kubernetes state, and bootstraps the assigned server
in place.

A disposable ESXi declaration additionally owns static `network`, `resources`,
`storage`, `placement.esxiHost`, `placement.portgroup`, and `image.url` facts.
The production local node is declared with `lifecycle: pet`. In-place worker upgrades are permitted; explicit enrollment requires `--enroll`. Creation and replacement remain refused.

An OCI declaration is currently constrained to the reviewed Always Free
envelope: `VM.Standard.A1.Flex` in `eu-frankfurt-1` AD 1, 2 OCPUs, 12 GiB RAM,
Ubuntu 24.04 ARM64, and a 200 GiB boot volume. The VCN, public subnet, Internet
Gateway, route table, and security list are discovered by their declared
names, compartment, VCN relationship, and `homelabctl` freeform ownership tags.
An existing resource is adopted only when its identity and immutable network
facts match; conflicting owners or ambiguous same-name resources stop planning.
The worker instance can be replaced independently while retaining the network.
Deleting the worker terminates only the instance and its boot volume.

OCI signing credentials are read from the node's configured Doppler secret
(default `OCI_CREDENTIALS`) as JSON with `tenancy_ocid`, `compartment_ocid`,
`user_ocid`, `fingerprint`, `private_key`, `private_key_password` (optional),
and `region`. The root compartment is used when `compartment_ocid` is omitted.
Keep the PEM inside the JSON string with escaped newlines; never put this JSON
in command output or a checked-in file.

`plan node homelab-node-3` is read-only and shows network adoption/update and
instance creation or replacement. Review the complete plan before
`apply node`; the OCI backend refuses declarations outside the Always Free
envelope. Do not run the first real create until the operator has explicitly
authorized that rollout.


## Parallel Cloudflare Kubernetes access

`homelabctl auth kubernetes` is the client-side credential helper for the
parallel Cloudflare Access Managed OAuth Kubernetes path. It is an
ExecCredential command, not an interactive operator command to run directly.

The kubeconfig entry must pass cluster information so the helper can bind the
OAuth credential to the exact Kubernetes server URL:

```yaml
users:
  - name: cloudflare-access
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: homelabctl
        args: [auth, kubernetes]
        interactiveMode: IfAvailable
        provideClusterInfo: true
```

The helper discovers RFC 9728/RFC 8414 metadata, dynamically registers a public
OAuth client, uses Authorization Code + PKCE, and stores registration metadata
in the user's private cache directory. Only the refresh token is stored in the
OS keyring under service `homelabctl`; its account key is derived from issuer,
resource and client ID. Every kubectl invocation obtains a fresh access token,
which remains in process memory and the v1 ExecCredential response only. A
missing keyring token starts browser login when interaction is available. A
keyring error fails closed without a file fallback, and `invalid_grant` deletes
the revoked token before requiring a new login. Browser/progress diagnostics
use stderr. Pinniped and the canonical Kubernetes API hostname remain
unchanged; this path does not perform a cutover or retire Pinniped.

## Credentials

Run `doppler setup` or otherwise configure the Doppler CLI before using these
commands. Each node declares its non-secret `providerCredentials.dopplerSecret`
reference. HCloud secrets contain a plain API token. Spot secrets contain a
Rackspace Spot refresh token. ESXi secrets contain JSON with `hostname`,
`username`, and `password` fields. The fallback names are `HETZNER_API_TOKEN`,
`RACKSPACE_SPOT_API_TOKEN`, and `ESXI_CREDENTIALS`.

`HCLOUD_TOKEN` overrides the HCloud secret. `SPOT_REFRESH_TOKEN` or
`RACKSPACE_SPOT_API_TOKEN` override the Spot secret. `GOVC_URL`, `GOVC_USERNAME`, and
`GOVC_PASSWORD` override individual ESXi fields; `GOVC_INSECURE` controls TLS
verification and defaults to `true`. These variables configure the native Go
clients directly; neither `hcloud` nor `govc` is called. Provider credentials
remain in process memory and are never included in status output or
cloud-init. `DOPPLER_PROJECT` and `DOPPLER_CONFIG` may override the default
`homelab/prd` lookup without changing the node declaration.

Rendered cloud-init user-data is exposed to the provider only through a
mode-0700 temporary directory and a mode-0600 file, removed on every return
path. Read-only commands never read enrollment material.

## External Ubuntu worker lifecycle

All host bootstrap/upgrade logic belongs to homelabctl Go code. The same released Linux binary exposes private typed execution over SSH, with no separate daemon, shell/Python lifecycle scripts or custom mise tasks. mise provides only declarative installation.

Host state lives in Homelab's `node-config/mise.toml` and `mise.lock`, isolated on workers at `/etc/homelab-node`. `plan node` inspects versions/files and cluster identity over SSH without mutation. `apply node` stages and installs locked tools systemwide, then activates only changes. New provider-created hosts and `--enroll` existing hosts share the Fabrik/CSR phases; native OKE workers remain on Oracle bootstrap.

The Fabrik CLI is a pinned bootstrap tool used to establish a missing claim.
For an already joined worker, its version alone does not trigger convergence.
When enrollment needs it, the plan labels it `Fabrik bootstrap CLI (not
dataplane)` and inspects `/usr/local/bin/fabrik`. Activating the bootstrap CLI
updates the operator-managed link; it does not upgrade or restart
`fabrik-dataplane.service`. After registration, the Fabrik Kubernetes controller
owns dataplane staging, activation and upgrades.

Kubelet-only upgrades restart kubelet without drain, container/runtime restart, certificate replacement or Fabrik/CNI reset. Version skew and implicit runtime downgrades are rejected. Activation failure restores prior binaries and kubelet config/drop-in from `/var/lib/homelab-node/previous`, reporting the recovery result. A converged apply is a no-op.

Enrollment transfers public API/CA plus a ten-minute Fabrik token over SSH stdin. Host-generated keys stay on the worker. Client/serving CSR identities and SANs are checked before approval; operator credentials are never copied to the host.

### Explicit host-service recovery

Controllers own first post-join installation and normal upgrades through
node-local installer Jobs. ImageGuard first installation does not gate kubelet.
Ordinary reconciliation never falls back to an operator transport.

Use `homelabctl plan host-service NAME --product=imageguard --action=recover
--node-uid=UID --host-address=ADDRESS` to inspect explicit independent recovery,
then use `apply host-service` with the same inputs. Products are `imageguard`,
`fabrik` and `mediastorage`; deliberate `remove` is supported for ImageGuard.
The existing Rig transport executes the canonical product installer; homelabctl
is not installed on the host. Host architecture and boot are measured and
rechecked, and the transferred executable is hashed before execution.

`targets.<target>.hostServices.<product>` declares immutable `image` and
OCI-CLI `artifact` references, exact keyless `trust.issuer`/`trust.identity`, and
`executableSHA256` by `linux/amd64` or `linux/arm64`. The two references have
different purposes: the CLI delivers the exact executable from the normal
installer image, whose identity remains in the receipt. Cosign verification
includes Fulcio, certificate transparency and Rekor inclusion. Verified local
cache material is revalidated on every use and permits offline recovery without
registry/TUF access; corrupt cache material fails rather than fetching a replacement.
ORAS resolution is embedded; Cosign must be declared in the operator's mise tools.

ImageGuard additionally uses source `policySeed` YAML and `policySHA256` from
its target declaration. The canonical installer preserves newer accepted policy,
trust and durable identity. Recovery requires no Kubernetes API, CRI-O, CNI or
cluster DNS and does not exempt installer images or disable enforcement.
Explicit removal disables mandatory enforcement and proves the runtime transition
before stopping the agent. MediaStorage recovery preserves storage state and
uses the existing exact controller socket credentials for read-only observation.

Fabrik requires an existing committing journal, matching staged executable and
global grant. The operator obtains a ten-minute token for the existing lifecycle
ServiceAccount only after confirmation. Temporary protected API credentials are
removed after execution. The canonical executor rechecks current authority before
activation and refuses recovery when coordination cannot establish safety; it
never takes a grant or bypasses fencing. No permanent host kubeconfig is installed.

The former `--imageguard-only` option and GitHub archive inputs are rejected;
there is no compatibility installer.

## Kairos hosts

The shared CLI is now packaged as `platformctl`. Its existing GitOps commands
remain available. Run from the private environment checkout. The Go module
and command directory keep their existing paths during migration.

- `platformctl host validate NAME` validates inventory and OEM file selection offline.
- `platformctl host seed NAME` writes public Kairos cloud-config to stdout.
- `platformctl host oem diff NAME` compares managed file hashes over Rig.
- `platformctl host bootstrap NAME` resolves typed Doppler references after host
  preflight, installs credentials via stdin and starts the declared k3s service.
- `platformctl host oem apply NAME` activates changed boot stages and saves
  each successful file independently. No deletion, credential rotation or
  automatic restart of running services. Review the diff before applying.

For static IPv4 add a per-node `network` mapping with `mac` (wired NIC),
`prefix` (integer), `gateway` and `dns`. The seed uses the node's existing
`address` for both early Kairos network stages. Without this mapping the
image keeps its default network settings. Check the physical NIC before
flashing. A different adapter needs a new seed. OEM apply does not replace
the first-boot seed or reconfigure a running network.

Use an SSH agent and independently verified known_hosts file. The seed
identifies the intended machine. Never apply unreviewed OEM files: the boot
stage executes as root. The CLI requires a trusted local configuration.
Provider definitions live in secrets.providers. Each secret input accepts
only a secretRef with provider and key. Missing references fail validation.
Bootstrap and kubeconfig read Doppler. An installed value that differs requires a
separate rotation procedure. Host readiness and restore still need live proof.

### Inspect a legacy Kairos source

Run `platformctl host migration-audit WORKER --source-address OLD_IPV4 --source-user OLD_USER`
with the destination inventory and SSH port, and a verified known_hosts entry
for the source. For an in-place migration, explicitly pass the current source
address even if the worker will retain it. The audit connection is read-only
and never reused by bootstrap. This reads the active slot, block devices, persistent mounts,
OEM filenames, timer state and aggregate Incus workload counts. Keep output
private. An unreachable API or unknown cluster state fails the audit.
A successful inventory never authorizes a migration. Check storage capacity,
cluster membership, service continuity, external restore and OEM recovery
separately. Normal bootstrap continues to reject Incus hosts.

### Kairos deployment approval

Only dispatch **Approve Kairos OS update** from protected main when the
selected digest is authorized for deployment. Supply the original build
commit, run ID and attempt. Select generic for the generic image or rpi4 for
the board image. A fresh dispatch creates a new approval sequence. Never
dispatch to test connectivity. Check the registry readback step succeeded.
An approval is separate from installation media creation and host maintenance.

Use `platformctl host verify-update IMAGE@sha256:DIGEST` with trusted gh
and oras executables on PATH. The command anonymously downloads GHCR
evidence and checks both signatures and the linked build identity. It prints
the highest matching sequence. It does not check local maintenance state,
advance the journal, install software or reboot.

### Local OIDC access

Run `platformctl kubeconfig` from the trusted inventory checkout. The command
reads the public server CA from `infrastructure/server-ca.crt` and resolves only
the two OIDC references. It writes a private, standalone file under
`~/.kube/projects/<context>.yaml` and prints its path. No SSH, host bootstrap,
admin credentials or changes to the default context are involved. A different
existing file is preserved. Use `--output` to stage a replacement.
Use kubectl with the returned path and the kubelogin plugin. Authentication
requests groups and offline_access with PKCE and stores tokens in the OS keyring.
Background clients never open a browser. For initial sign-in or reauthentication,
use the inventory repository’s explicit mise kubeconfig task.

### First k3s dataplane and Argo seed

`platformctl host seed-cluster SERVER --gitops-repo PATH --commit SHA` verifies
the published k3s branch tip, reads only the initial component files from that
commit and checks the host over Rig. Review that exact commit first. Configure
`targets.k3s.gitops.credentials.secretRef` with the Doppler provider and key for
the repository Secret JSON. The default check reads no credentials from Doppler.

Use `--apply` only during initial installation after server bootstrap. It
installs Cilium before Argo CD, preserves existing Redis and repository
Secrets, and creates the root Application last. The root follows the branch.
An existing root blocks writes. After handoff use normal GitOps. If the
initial rollout exceeds its timeout, inspect the failed phase before retrying.
This command never renders or deploys with Kluctl.

### Discover signed Kairos approvals

`platformctl host discover-update rpi4` (or `generic`) uses the last 30
successful main builds of the model's workflow. As in the previous Kairos
updater, candidate tags locate immutable digests. Only verified build and
deployment attestations qualify. The highest signed sequence wins. Conflicting
digests with the same sequence, cancellation and absence of a verified
approval fail closed. Discovery does not change the active slot.

### Local Pi update lifecycle

The local root command `platformctl host server-update` runs only on a
persistent rpi4 active slot with no Incus installation. It needs the pinned
verifiers on PATH and an exclusive lock in
`/usr/local/var/lib/platform-update` (root, 0700).

* `initialize INSTALLED_IMAGE` is a one-time operator action. Independently
  verify which digest booted before invoking it. The CLI checks the signed
  approval and records the active slot hash. An unsigned initial installation
  needs a separate baseline approval. Never initialize against a future image.
* `apply` discovers candidates and requires a newer signed deployment sequence.
  A trusted operator records the result of an external restore drill in
  `restore.json` in the state directory. Set `Installed` and `Target` to the
  full digest references, `ArchiveSHA256` to the lowercase archive checksum,
  and `Snapshot` and `Verified` to the respective UTC RFC3339 timestamps.
  The record is operator evidence. The host cannot independently read or
  revalidate the external backup. The snapshot may be at most 24 hours old.
  Staging and reboot require the 03:00 Europe/Berlin maintenance hour, a
  healthy API and a Ready node on this boot. Use a timeout long enough to
  stage the full image. A pending attempt blocks another installation.
* `confirm` runs after reboot. It confirms the new boot ID and slot hash,
  k3s service, local node readiness and API health. Investigate interrupted
  transitions or fallback boots before any further writes.

These commands do not enable timers. Workers need an independent drain
procedure and cannot run the server command.

### First update on a Pi image without bundled tools

Use this once on a running, healthy server. Match its provisioning record to
the approved image in the inventory and independently measure the active
slot. The slot hash identifies the local disk image, not the OCI manifest.
Supply the extracted Linux arm64 binaries named gh, oras and platformctl
from the pinned releases. The command checks their hashes locally and over
the host-key-verified Rig connection.

```sh
platformctl host bootstrap-updater SERVER --tools-dir "$TOOLS" --slot-sha256 "$SLOT" --timeout 10m
```

The host verifies build and deployment evidence before initializing the
persistent journal. Existing journals and bundled updaters block this
command. The temporary tools in /run/platform-updater disappear on reboot.
Initialization does not schedule an upgrade, install an image or reboot.
After an interrupted connection, check the running process, journal and
temporary directory before considering a retry.

Only after an isolated restore succeeds, prepare the operator evidence
described above and run the following against the installed inventory.

```sh
platformctl host record-restore SERVER --receipt "$RECEIPT"
```

This arms the next maintenance window. On the original image the command
creates a volatile systemd timer using the bootstrap tools. On updated
images it requires the bundled timer to be active. It checks the idle
journal under lock and atomically installs the checksum-verified receipt.
An intervening reboot of the original image loses the transient timer
and tools. Inspect the persistent journal before recovery. Never delete
the journal to repeat initialization.
