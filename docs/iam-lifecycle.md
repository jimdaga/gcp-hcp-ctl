# IAM lifecycle for GCP Hosted Control Plane clusters

This guide walks through the full lifecycle of the IAM resources a GCP HCP
cluster needs, from creation to teardown, using the `osd iam` commands.

## The model in one paragraph

IAM is **catalog-driven and additive**. Each release publishes a
WIFConfigTemplate IAM contract; `iam create` renders that contract into
concrete resources (custom roles, component service accounts, a workload
identity pool and provider, and the grants wiring them together), named for
your installation's infra ID. Upgrades never remove anything: permissions and
grants accumulate across the contracts the cluster has applied (retention),
and the Cluster resource itself pins the exact contract applications
(`spec.platform.gcp.iam.templateApplications`) as the durable record of what
should exist.

## Discovering what exists

The catalog is browsable before you commit to anything:

```bash
# Which releases exist
osd versions list

# Which IAM contract a release uses — this is the mapping
# 'iam create --version' resolves through
osd versions get <version>

# Every IAM contract in the catalog, with its digest and verification state
osd wifconfigtemplate list

# Exactly what a contract installs: roles, permissions, accounts, grants
osd wifconfigtemplate get <contract-name>
```

`wifconfigtemplate get` is a free preview of the plan: text mode summarizes
each custom role with its permission count; pass `-o yaml` or `-o json` for
the full permission list, component service accounts and grants the contract
will create in your project, before anything is written. A release whose
`versions get` output reports no IAM contract cannot be used with
`iam create`. These commands talk to the platform API, so they use the same
`--api-endpoint` (or environment/region discovery) as the other
platform-facing commands.

## The lifecycle

```text
iam create ──▶ cluster create ──▶ iam verify ──▶ iam update ──▶ cluster delete ──▶ iam destroy
   (project)      (platform)        (anytime)      (upgrade)       (platform)        (project)
```

### 1. `iam create` — install the contract

```bash
# Pass an infra ID explicitly
osd iam create <infra-id> --version <version> \
  --oidc-issuer-url https://oidc.example.com/<infra-id> \
  --output-file receipt.json

# Or derive a compliant infra ID from the cluster name
osd iam create --cluster-name <cluster-name> --version <version> \
  --oidc-issuer-url https://oidc.example.com \
  --output-file receipt.json
```

For `iam create`, production requires a major.minor line such as `5.0`.
Other environments also accept exact patch and prerelease versions. A line
selects the newest published release in the selected channel, using the same
catalog-matching rules as `cluster create`. Its
availability and verified IAM contract are checked before planning. The exact
release stays fixed for that IAM run and is recorded in the receipt.

The release's contract is resolved from the catalog, rendered with your
project, infra ID and OIDC issuer, and preflighted before anything is
written: collisions with foreign resources, soft-deleted tombstones,
permissions that cannot be granted in custom roles, a missing default Compute
worker service account and exceeded custom-role quota all stop the run first.

The run converges: existing resources with exactly the planned content are
adopted, absent ones are created, and re-running after a partial failure
completes the remainder. The receipt is written on every exit path once the
contract is resolved and the plan is rendered — stdout by default,
`--output-file` to keep it — with a `status` of `complete`, `partial` or
`blocked`. Failures before that point (authentication, discovery, catalog
resolution) exit without a receipt: the run has not yet decided anything
about the project. **Keep the receipt**: `cluster create` consumes it.

#### The project's default Compute Engine service account

NodePool VMs do not name a service account, so Compute Engine attaches the
project's default (`gcloud compute project-info describe
--format='value(defaultServiceAccount)'`). In most projects that is the
standard `PROJECT_NUMBER-compute@developer.gserviceaccount.com` worker account
the contract grants actAs on. Older projects, and projects whose default was
changed, report a different account — for example a legacy
`PROJECT_NUMBER-<hash>@developer.gserviceaccount.com`. Without actAs on that
account, CAPG fails every VM create with `SERVICE_ACCOUNT_ACCESS_DENIED`.

`iam create`, `iam update`, `iam verify` and `iam destroy` all read the
project default, which needs `compute.projects.get` (for example
`roles/compute.viewer`). When it differs from the standard worker account,
`iam create` applies the worker actAs grants to **both** accounts, the
preview warns and names the project default, and the receipt records both
grants. The Cluster still records the standard worker account, which is what
the platform contract requires. A project default that does not exist blocks
the run, and so does a default owned by another project: worker grants
address accounts in the customer project, so cross-project defaults are not
supported — set the project default to an account in the project.

A project that reports no default service account at all (for example, the
default Compute Engine account was deleted) also blocks `iam create`:
NodePool VMs that name no account cannot boot there, so set a project
default first.

`iam verify` expects the grants on the project default too; it reports a
cross-project default, a missing one, or one it cannot read as `DIVERGED`
and still verifies everything else. `iam update` converges the grants when it applies
a new contract, and `iam destroy` strips this installation's members from
the project default.

If the project default changes after `iam create`, the grants stay on the
former default and the new default has none, so new NodePool VMs fail to
boot until the new default is granted (see the repair below). Finding grants
on a former default does not depend on the current default: `iam destroy`
also scans the project's other service accounts — including other
installations' component accounts, since any in-project account can have
been the default — for this installation's unconditional actAs members (one
IAM policy read per account) and strips them wherever they are.
Teardown as a whole still reads the current default — see
[`iam destroy`](#6-iam-destroy--tear-the-installations-iam-down) for how an
unreadable default is handled.

##### Repairing an existing cluster

Clusters created before the CLI granted the project default, or whose project
default changed afterwards, show the grants as `MISSING` on the project
default in `iam verify`. `iam update` with the contract the cluster already
pins returns "already applied" without writing anything, so it does not
repair this. Grant the missing members by hand — exactly the members `iam
verify` lists, normally the cluster's `nodepool-mgmt` and `gcp-pd-csi`
accounts:

```bash
DEFAULT_SA=$(gcloud compute project-info describe --project "$PROJECT_ID" \
  --format='value(defaultServiceAccount)')
for component in nodepool-mgmt gcp-pd-csi; do
  gcloud iam service-accounts add-iam-policy-binding "$DEFAULT_SA" \
    --project "$PROJECT_ID" \
    --member "serviceAccount:${INFRA_ID}-${component}@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role roles/iam.serviceAccountUser
done
osd iam verify <cluster-name>   # the project default grants now MATCH
```

CAPG retries failed instance creates, so stuck NodePool machines come up once
the grant propagates. Applying a newer contract with `iam update` also
converges these grants, and so does re-running `iam create` for the same
infra ID with the cluster's exact pinned release where exact versions are
accepted (outside production, `--version` takes the exact release; in
production it takes a `major.minor` line and may select a newer contract,
whose roles would collide with the installed ones).

#### Choosing an infra ID

The infra ID names the installation and everything derived from it: the
custom roles, component service accounts, workload identity pool and
provider, the worker firewall rule, and the OIDC issuer path (the issuer is
`<oidc-endpoint>/<infra-id>`, so GCP reads your installation's OIDC discovery
document from a URL containing it). It is effectively **immutable** once IAM
exists — changing it means recreating everything.

With `--cluster-name`, the CLI generates a compliant ID for you (sanitized
name prefix plus a random suffix, respecting the contract's length bound) and
prints it. The random suffix means re-running generates a *different* ID, so:

- note the generated ID (it is printed and recorded in the receipt),
- re-run a partial create with the **same** ID passed explicitly — a fresh
  `--cluster-name` run would start a second installation namespace,
- use the same ID for `network create` and, later, `iam destroy`.

Whether generated or chosen, the ID must match `^[a-z][a-z0-9-]*$` and fit the
contract's length bound; the CLI rejects anything else before writing.

### 2. `cluster create` — hand the receipt over

```bash
osd cluster create <cluster-name> --iam-config-file receipt.json ...
```

The complete receipt is the only accepted input — a partial or blocked one is
refused, because the cluster would come up against missing IAM. The cluster
records the infra ID, the worker service account and the applied contract in
its spec; from this point on, **the Cluster is the authority** for what the
installation's IAM should look like.

### 3. `iam verify` — check installation health

```bash
osd iam verify <cluster-name>
```

Read-only. The pinned contracts are re-fetched from the catalog and
re-verified, the expectation is re-rendered as the union across all pinned
applications (matching additive retention), and actual cloud state is diffed
against it: custom-role permissions, component service accounts, the WIF pool
and provider, project bindings, workload-identity bindings, worker actAs
grants and the cluster's own wiring.

Exit codes: `0` in sync, `1` drift found, `2` error. Run it any time — after
create, after an update, or when you suspect manual changes in the project.

### 4. `iam update` — apply one more contract

```bash
osd iam update <cluster-name> --version <new-version>
```

The update is **gated on drift**: the verify diff runs first, and the update
refuses to run over diverged, tombstoned or mis-wired state — it fills gaps
and adds, it never papers over problems. Missing resources are converged
(created); extra grants are ignored (removal is never automated).

The convergence target is the **union** of every pinned application plus the
new one. In practice that means: new resources are created, and an earlier
application's custom-role permissions are *grown* to the union set — never
shrunk.

Ordering matters and is guaranteed: the cloud converges fully **before** the
new application is appended to the Cluster's pin list, so the CR never
describes a half-applied state. The append is guarded against concurrent
changes to the pin list.

Applying a contract the cluster already pins is a verified no-op. A different
catalog revision of an already-pinned name is refused (the cluster never pins
two revisions of one contract).

Exit codes: `0` applied or already applied, `1` drift refused the update (the
verification report is printed), `2` error.

### 5. `cluster delete` — remove the cluster first

```bash
osd cluster delete <cluster-name> --confirm
```

Delete the cluster *before* the IAM. The control plane needs this IAM to tear
down its own resources (firewall rules, forwarding rules, DNS); destroying IAM
first breaks the cluster deletion. This ordering is why `iam destroy` works
without the Cluster: by the time teardown runs, the CR is always gone.

### 6. `iam destroy` — tear the installation's IAM down

```bash
osd iam destroy <infra-id>
```

CR-less by design (see step 5). The installation is discovered from the infra
ID alone: every custom role, component service account, workload identity
pool and provider, project binding and worker-account member attributable to
that infra ID in the project.

Ownership is proven, not guessed from names. Names alone are ambiguous —
one infra ID can be a hyphen-prefix of another (`abc` vs `abc-def`), and
`abc-def-cloud-controller` is a valid name for either installation — so
`iam create` stamps an ownership marker recording the installation into
every service account and pool it creates, and destroy selects resources by
that stamp. (Custom roles are the exception: their IDs embed a hex encoding
of the infra ID that cannot collide across installations.) A resource whose
name resembles the installation's namespace but carries no matching stamp —
a sibling installation's resource, or something hand-created — is listed as
**unconfirmed**: it is shown for manual inspection and never removed, not
even with `--yes`. When nothing is confirmed but unconfirmed matches exist,
the command prints them and exits `0` having deleted nothing.

The found set is printed in full and **must be confirmed** before anything is
removed (`--yes` skips the prompt for automation). Removal is convergent —
re-running after a partial failure completes the remainder — and ordered:

1. project bindings on the installation's roles,
2. this installation's unconditional actAs members on the shared worker
   service account, on the project's current Compute Engine default, and on
   any other project service account a best-effort scan finds them on (a
   former default),
3. the component service accounts,
4. the workload identity providers, then the pools,
5. the custom roles, last, once nothing references them.

A rerun recognizes this installation's actAs grants only through its
existing component accounts, so teardown keeps those accounts rather than
delete them while a grant on a **known grant target** — the standard worker
account or the project's current Compute Engine default — may still be
outstanding:

- if reading the standard worker account's IAM policy fails (other than
  not-found), discovery stops before anything is removed — fix access and
  re-run;
- if the project's current default cannot be read, every component account
  is kept, because any of them may be the default; the cleanup that does not
  depend on the default (project bindings, known grants, pools, roles) still
  runs. Grant `compute.projects.get` (or enable the Compute Engine API if it
  is disabled) and re-run to remove the accounts;
- if the project default's IAM policy cannot be read, every component
  account is kept, because grants there are unknown. Restore read access and
  re-run;
- if stripping an actAs grant fails, the accounts holding that grant are
  kept.

Both known-target reads are retried briefly on transient errors first. A
project that reports *no* default at all is not an error here: no component
account can be the default, so teardown proceeds.

A component account that is the project's current Compute Engine default is
also kept — other VMs may boot with it — after this installation's grants
are stripped from it; change the project default and re-run to remove it.

These retention rules are known before anything is removed, so the
confirmation lists the accounts that will be kept with their reasons and
counts only the accounts that will be deleted. Kept accounts are also
reported in the result (`kept`, including in `-o json`/`-o yaml`), and the
run exits as failed so the rerun is not missed.

The former-default scan of other project accounts is best-effort. Transient
read errors are retried briefly; an account whose policy still cannot be read
is listed as unconfirmed and does not keep the component accounts. A grant
left there names a component account this run deletes, and IAM never applies
a deleted account's bindings to a new account of the same name — it grants
nothing unless that deleted account is undeleted (possible for about 30
days). Remove it manually if the account was a former default. When no
component accounts are left (for example, a rerun that only has custom roles
to delete), grant discovery — including the default lookup — is skipped
entirely.

Two safety properties are guaranteed:

- **The shared default Compute worker service account is never deleted.**
  Only this installation's members are stripped from its policy; sibling
  installations in the same project keep their grants. The same holds for
  every other shared account the installation's members are stripped from,
  including the project's current or former Compute Engine default, and
  unrelated bindings — conditional ones included — are written back
  unchanged. Only unconditional bindings are stripped: `iam create` never
  writes conditional grants, so a conditional binding naming a component
  account is someone else's and is left alone. An unreadable project-default
  policy, or an unreadable account in the former-default scan, is listed as
  unconfirmed for manual inspection; whether the component accounts are kept
  follows the rules above.
- **Soft-deleted (tombstoned) roles and pools are listed for visibility but
  not touched** — they are already gone, and their names stay reserved by
  Google regardless.

Exit codes: `0` destroyed (or nothing to destroy), `1` aborted at the
confirmation, `2` error.

## The receipt handover

The receipt is the bridge between the project-side commands and the
platform-side ones:

```text
iam create ──receipt.json──▶ cluster create
```

A receipt is only usable by `cluster create` when its status is `complete`.
If a create run ends `partial` (a write failed mid-run) or `blocked`
(preflight refused), re-run `iam create`: convergence completes the remainder
and re-emits a fresh receipt. Keep the receipt of the version you created the
cluster with — it documents exactly what was installed, though the Cluster
remains the authority afterwards.

## Drift classes and remediation

`iam verify` reports every finding with one of these statuses:

| Status | Meaning | Remediation |
|---|---|---|
| `MISSING` | A pinned resource or grant is absent | `iam update` with a new contract converges it; or `iam create` with the cluster's exact pinned release (outside production). Re-applying the already-pinned contract with `iam update` is a no-op — for worker grants missing on the project default, see [Repairing an existing cluster](#repairing-an-existing-cluster) |
| `DIVERGED` | A resource exists with different content than rendered | Manual: reconcile the content in the console, then re-verify. `iam update` refuses to run over divergence |
| `TOMBSTONE` | A soft-deleted resource holds the pinned name | Manual: deleted names stay reserved by Google; the resource cannot be resurrected. Choose a different infra ID for a new installation |
| `EXTRA` | A grant exists beyond the pinned expectation | Informational: retention never removes grants. Drop it manually in the console if it is unwanted |
| `MATCHES` | The resource matches the rendered expectation | — |

Wiring findings (the cluster's own workload-identity references) are
immutable on the Cluster; a mismatch there is a support case, not something
`iam update` can fix.

## Exit codes at a glance

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `iam create` | complete (or converged) | any error (blocked, partial, failure) | — |
| `iam verify` | in sync | drift found | error |
| `iam update` | applied / already applied | drift refused | error |
| `iam destroy` | destroyed / nothing to destroy | aborted at confirmation | error |

## Frequently asked questions

**Why does a role hold more permissions than the new contract asks for?**
It does not — it holds the *union* of every contract the cluster has applied.
Retention is additive; permissions leave only via full destroy.

**Can I shrink a role back to a single contract?**
Not with the CLI, deliberately. Shrinking is never automated. Remove the
diverged permissions manually in the console if you truly need it, then
re-run `iam verify`.

**What if I deleted the cluster before updating IAM?**
The cluster's pins are gone with it. `iam update` needs the Cluster (it is
the authority), so an update after cluster deletion is not possible — run
`iam destroy` for the installation and start a fresh `iam create` with the
new version if you are recreating.

**What if the update converged the cloud but the pin append failed?**
The error says so explicitly. Re-run `iam update`: convergence is a no-op on
the already-converged resources and the append is retried. The drift gate
verifies against the pins plus the release being applied, so the
partially-converged state the interrupted update left behind passes the gate
— the re-run completes instead of demanding manual remediation of the
permissions the update itself wrote.

**Two installations share the project. Is destroy safe?**
Yes. Discovery matches only resources attributable to your infra ID, the
shared worker service account is never deleted, and sibling members on it are
untouched.
