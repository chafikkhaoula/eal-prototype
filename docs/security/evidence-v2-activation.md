# Coordinated evidence v2 activation

This source change has not activated the user's Fabric network. The intended next definition is 1.11 / sequence 11 **only after confirming** that the running definition is still 1.10 / sequence 10. No reset, ledger replacement, volume removal or endorsement-policy change is part of this upgrade.

## 1. Inspect the current deployment

Fetch the branch into an isolated review worktree so the existing deployment checkout and its environment remain available:

```bash
cd "$HOME/projects/eal-prototype"
git fetch origin eal-evidence-binding-v2
git worktree add --detach "$HOME/projects/eal-v2-review" d2bdbccf1a9bf10adf3eb79358b3d49182d3e725
cd "$HOME/projects/eal-v2-review"
python3 scripts/security/preflight_v2.py
```

If that review path already exists, inspect it before reusing it. The preflight records public source facts, selected container states/image digests, the current primary-peer committed definition and gateway public certificate hash. It exports no container environment, password or private key and submits no ledger transaction. Stopped peers or unavailable queries produce `REVIEW_REQUIRED`; Docker process liveness alone is not ledger readiness.

Check the recorded gateway MSP and certificate against the retained contract pin. Preserve the current channel, collections, endorsement/validation plugins and validation parameter. A changed definition or identity requires reconciling the upgrade plan rather than assuming the historical values.

## 2. Provision synthetic enrollment outside the gateway

Create a local Python environment outside the repository and install the API's pinned requirements. For a synthetic demonstration:

```bash
python3 -m venv "$HOME/eal-v2-tools"
"$HOME/eal-v2-tools/bin/pip" install -r services/api/requirements.txt
EAL_PRIVATE="$HOME/eal-v2-client-keys-$(date -u '+%Y%m%dT%H%M%SZ')"
"$HOME/eal-v2-tools/bin/python" scripts/security/provision_identity.py \
  --demo --private-dir "$EAL_PRIVATE"
```

Provisioning creates a fresh synthetic patient scope, org-A actors and a separate org-B requester. It writes public enrollment into the chaincode source and API identity directory; private packages, delivery credentials and `api.env` remain under the private directory. Existing enrollment destinations are not overwritten. Review custom roster authority before using `--roster`; the tool cannot establish real-world authority.

Record the public registry SHA-256 and source diff. Run Go/API checks after provisioning. Keep the exact public roster with the chaincode package and future evidence; do not publish client packages, credentials or the session secret. Deliver each actor only their own encrypted package and credentials.

## 3. Prepare matching artifacts, then use a maintenance window

For the reviewed application checkpoint `d2bdbcc` (including the outbox WAL
initialization fix), the separate current
`scripts/security/prepare_activation_v2.py` helper prepares the exact inputs
without stopping or replacing running services. Fetch the helper separately from
the branch; do not reset or switch the provisioned worktree and lose its compiled
public roster. Invoke it with `--repo`, the existing `--private-dir` and the
previously recorded `--registry-sha256`.

It requires the retained gateway pin and the same 1.10 / sequence 10 definition
and application endorsement policy on all seven peers. It accepts only the
reviewed source plus the exact generated public-registry constant, freezes Git
tracked inputs, runs Go tests, packages through the existing Fabric peer CLI,
builds distinct API/UI image tags, and runs API tests in the actual new image
without network access. Passwords, identity files, untracked environment files
and client key packages are excluded from these build/test contexts. It does
not install or approve chaincode, commit a definition, start the new services,
flush a queue or run a benchmark.

Keep the application checkout at that exact checkpoint and use the current
operator helpers from the branch in a separate directory. Their `SOURCE_COMMIT`
guard intentionally rejects an arbitrary branch head.

The public `EAL_V2_ACTIVATION_PREPARATION_V1` report contains source/package/image
digests, public enrollment and seven-peer configuration facts. Raw Docker
inspection and build/test logs are retained in a protected preparation directory
under `--private-dir`; do not upload or publish that private directory. Only a
`PREPARED` report can serve as input to the subsequent coordinated activation.
Preparation boundary tests use a simulated Docker/CLI runner; real builds,
packaging and deployment remain operator-side checks.

The earlier `4910572` preparation is superseded for activation: CI subsequently
observed `SQLITE_BUSY` during concurrent first-time outbox initialization. The
fix avoids switching an existing WAL database, closes failed initialization
connections, and retries only idempotent initialization on SQLite BUSY/LOCKED
codes. Ledger submissions are outside that retry path. Regression coverage adds
an injected BUSY case, a non-contention failure and simultaneous initialization
from three processes. Original failed CI/evidence remains part of the record.

For an existing inspected 4910572 preparation, `refresh_activate_v2.py` accepts
`--previous-report` and its reviewed `--previous-sha256`. It verifies enrollment,
carries the local public registry through a normal non-forced Git switch to the
fixed checkpoint, and builds new artifacts with the fixed API (at least 62 API
tests). It compares enrollment, peer definitions, original running image/container
identities, mounts, ports, networks and aliases against the inspected baseline;
allocated IP addresses and the enumeration order of otherwise identical effective
mounts are ignored. Every mount field and duplicate count remains significant;
changing a volume name, source, destination or read-only flag still stops the
refresh. The comparison does not modify either saved report. A changed baseline stops before
activation for review. The previous preparation and images are retained.

After a matching refresh, the helper invokes coordinated activation using the
new report's digest. Its private refresh journal reuses that exact preparation
after an interruption, so it does not silently rebuild against a partially
activated deployment. This is an operator-side refresh/activation path, not a
claim that the user's network has already been upgraded.

If preparation already produced a fixed `PREPARED` report but the older helper
stopped because Docker enumerated identical mounts in a different order, reuse
that exact report with the current helper's `--prepared-report` and
`--prepared-sha256` options alongside the original `--previous-report` and its
digest. These two reuse options must be supplied together. The helper verifies
the reviewed bytes, the entire deployment comparison and protected preparation
artifacts before recording the existing report in its refresh journal. It does
not rebuild the images or package. A later resume reuses the same report and
lifecycle journal; selecting a different report while a refresh journal exists
is rejected. Do not edit old reports or delete a journal to bypass a mismatch.

This recovery changes only the separately extracted operator helper. The
application worktree remains at `d2bdbcc` with its enrolled public registry, and
the already tested package/images retain their original digests. Reuse is an
operator recovery path, not additional performance or scientific evidence.

### Activating an inspected PREPARED report

`scripts/security/activate_prepared_v2.py` accepts `--report`, its reviewed
`--report-sha256`, and a fresh public `--output` path. Extract this helper together
with `prepare_activation_v2.py` and `lifecycle_v2_worker.py` into a separate
operator directory. Keep the enrolled worktree and prepared source intact.

The helper verifies the saved report, frozen source hashes, package digest and
compiled public registry, image IDs/labels, current enrollment and original
application/infrastructure identities. It requires the current local Docker Unix
socket and Engine API 1.45. It copies only frozen scripts/profile and the server
enrollment files into named runtime volumes; actor private packages and delivery
credentials never enter a gateway image or mount. It preserves the original
effective data/crypto/tool mounts through Docker `VolumesFrom`, including Docker
Desktop's opaque WSL bind paths, and reads back mounts, ports, networks and DNS
aliases before maintenance.

Docker Desktop can report an inherited WSL bind under its internal daemon path
instead of the original `/home/...` path. For `/fabric/config` and
`/fabric/organizations` only, the activation helper handles that spelling change
when the candidate inherits from the exact original container and both mounts
remain read-only binds with unchanged metadata. Two isolated helpers inherit the
old and candidate mounts read-only, without network access or published ports,
and compare root device/inode identity plus bounded, deterministic tree digests
including file content and permissions. Symlinks are recorded without following
them; special files and changing trees are rejected. File bytes and private keys
are never exported. Both helpers are stopped after checking, and the check is
repeated on resume without starting either application. A path pattern alone,
identical copied files on another inode, or a writable mount cannot pass this
exception. Other source or named-volume changes still stop activation.

The version-2 fingerprint helpers replace only their inherited `/app/data`
parent with a private 1 MiB tmpfs. This lets the runtime create the nested
`/app/data/identity` mountpoint without writing to the original data volume or
making inherited persistent mounts writable. The root filesystem and inherited
bind/identity mounts stay read-only. Versioned helper names/journal slots retain
the earlier stopped or failed helpers and preserve resume state. Their signal
handler exits cleanly on stop. CI exercises the actual helper against a real
Docker daemon with an unstarted candidate, read-only nested identity volume,
unchanged original data volume and repeated journal resume. These synthetic
Docker regressions are separate from live EAL activation evidence.

It installs the exact package on seven peers, obtains and checks all four
organizations' approvals, quiesces only the two application containers, saves a
private API-data backup and commits the preserved application endorsement policy
as 1.11 / sequence 11. It verifies propagation to seven peers before promoting
the matching API/UI containers. Old application containers remain stopped as
mount donors and recovery references; infrastructure containers and their volumes
are not recreated. An interruption is resumed through the same preparation and
private journal. Approval/commit intent is fsynced before transmission. A lost
reply is reconciled by state queries; an unresolved submission stops for review
and is never automatically sent again under another transaction ID.

Acceptance at this stage checks server enrollment/logins, actual ledger reads,
the unsigned contract/API rejection boundary, and HTTP UI/proxy health. It does
not claim a rendered browser clinical workflow, new business transactions, a
performance campaign, or an independently reviewed evidence window. Run the
bounded signed workflow acceptance next. Lifecycle approvals and definition
commit are real administrative ledger transactions even though the reported
new-business-transaction count is zero.

The activation regression tests simulate Docker/Fabric boundaries, including
configuration preservation, collision handling and interrupted submissions; they
do not replace operator-side activation evidence. Raw logs, administrator
configuration, backup and journal remain protected under the preparation's
private directory. Share only the public activation report.

### Manual preparation alternative

When not using the report-driven helpers above, build the API/UI images from the reviewed source, using the original deployment's environment plus the private operator configuration. The following prepares images; it does not upgrade Fabric:

```bash
EAL_ORIGINAL_REPO="$HOME/projects/eal-prototype"
docker compose --project-name fabric \
  --env-file "$EAL_ORIGINAL_REPO/.env" \
  --env-file "$EAL_PRIVATE/api.env" \
  -f infra/docker/docker-compose.yml build api ui
```

Before selecting `fabric`, verify it against the existing containers' Compose project labels. Preserve the actual existing network names and bind paths. The supplied public identity directory is mounted read-only; its registry bytes must match the compiled constant.

Package the provisioned chaincode through the existing reviewed Fabric lifecycle procedure. Install the identical package on all seven endorsing peers, obtain the four organizations' approvals for the next definition, inspect commit readiness, and preserve the current application endorsement policy. Do not substitute a new threshold while testing actor binding.

Quiesce experiment helpers and the old API before committing the new definition, then verify the committed version/sequence across all seven peers. Activate matching API/UI images only after that verification, using the same Compose project, original environment and private `api.env`, with `up -d --no-deps api ui`. Reconfirm identity mounts, application health and an actual ledger query. Rebuilding the UI alone cannot enable contract changes.

The exact lifecycle commit command depends on the recorded current definition, approvals, package IDs and peer TLS paths. The read-only preflight is required input to that concrete network activation step. These instructions do not claim that a live upgrade or Docker image build has already succeeded.

## 4. Bounded acceptance before measurement

After a reviewed `ACTIVATED` report, use the separately delivered
[`accept_signed_workflows_v2.py`](../../scripts/security/accept_signed_workflows_v2.py)
with that report's SHA-256. The [signed API acceptance protocol](../experiments/signed-api-acceptance-v2.md)
declares 20 business POST attempts, ten distinct receipts, nine rejection controls
and one duplicate control. It journals outcomes before advancing and never
rebroadcasts an unresolved write. This helper runs against the activated
containers and does not repeat activation or a historic benchmark.

Use the fresh synthetic patient: publish once, create a signed policy, evaluate an org-A request, evaluate org-B and wrong-purpose denials, update/revoke the policy, and evaluate a fresh post-revocation denial. Check actor, publication ID, target CID, exact policy hash/version and committed transaction status in every positive receipt. An expected DENIED policy result is successful execution; an actor-proof rejection is an API/proposal error with no committed receipt.

Check old records remain readable and old unsigned write endpoints reject. Run the rendered smoke controls, then the bounded evaluation protocol. Preserve unexpected outcomes as evidence. A failure is not grounds for silently replacing the original run with a passing retry.

## 5. Capture and independently verify

After quiescing the controlled run, capture a contiguous window including initial publication and policy creation for every selected patient. Exclude the lifecycle/configuration block itself. The host capture helper reads seven peers through the activated API container's CLI environment:

```bash
python3 scripts/security/capture_evidence_window.py \
  --first FIRST_BLOCK --last LAST_BLOCK --patient SYNTHETIC_PATIENT \
  --output "$HOME/eal-experiment-runs/v2-window.json"
```

Replace the uppercase placeholders with reviewed values. Keep the capture and public registry digests through an independently trusted channel/custodian. Run the verifier on a machine that has neither gateway nor actor private keys:

```bash
go -C services/fabric/chaincode/receipts-go run -mod=vendor ./cmd/evidence-verifier \
  --capture /absolute/path/v2-window.json --capture-sha256 TRUSTED_CAPTURE_SHA256 \
  --registry /absolute/path/actors.json --registry-sha256 TRUSTED_REGISTRY_SHA256 \
  --output /absolute/path/new-audit-report.json
```

Local hashing identifies bytes; it is not independent authentication. Missing predecessor history must be recaptured, not accepted by skipping the failing check. Keep old public registries and evidence for previous versions. If activation fails, preserve the last confirmed definition and artifacts; do not assume that restarting the old API after a committed sequence change restores protocol compatibility.

Reference: [Fabric lifecycle](https://hyperledger-fabric.readthedocs.io/en/release-2.5/chaincode_lifecycle.html) and [peer lifecycle CLI](https://hyperledger-fabric.readthedocs.io/en/release-2.5/commands/peerlifecycle.html).
