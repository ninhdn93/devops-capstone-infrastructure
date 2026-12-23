# DEV preflight

CI recovery after build #7: the frontend checkout is pinned with GitSCM to
ce3ad5e68f678772016505c57b346a708b88672a (codex/frontend-jsdom-security), not master.
That isolated fix changes jsdom to31.3.0 and resolves parse5 to8.1.1, addressing
GHSA-wp8c-jm64-5g84 without overrides or audit suppression. Node22.23.5 satisfies
the new dev tool engine; npm ci/audit low,18 frontend tests and Next/TypeScript
build passed locally in the same CI toolchain. Production dependency versions
and integrities are unchanged. Full Jenkins/Docker/Trivy retry is still required.
This temporary immutable recovery pin does not implement Git event/branch routing.

## PROD release review (2026-12-22)

adapters/prod-kind.js now provides a restricted real read-only Docker/Kind
observer and a non-executing application-manifest planner. The observer was run
successfully from the existing Jenkins agent against the actual Kind cluster:
correct pinned cluster/namespace UIDs, healthy PROD DB, matching Service and
EndpointSlice, zero app Deployments. It emits only selected metadata, never raw
inspect/Pod environments, Kubernetes credentials or logs. Its command set cannot
apply, patch, scale or delete. Existing trusted Docker-operator lab limits apply.

The planner renders seven application resources, excludes the already secured
Namespace, requires digest references and rejects cross-namespace resources,
public Services, host volumes and elevated Pod settings. It returns manifest
bytes/hash for independent approval, never authorization or an apply capability.
It does not implement image transport, protected PROD approval/lock, backup,
staging, live apply/rollback or post-deployment validation. No live app rollout is
implied by planner tests. Run `node jenkins/scripts/prod-kind.test.js` for 16
synthetic tests; the Jenkinsfile includes this suite too. Cluster/namespace UID
changes fail closed and require a reviewed policy update.

prod-release.js adds a separate, pure PROD metadata/scan-binding review. It reuses
the existing application validator and verifyBinding; DEV infrastructure pins,
DEV authorization rules and retained locks are unchanged. PROD pins are the
separately scanned nginx 90fafd82... and PostgreSQL 52b00bfc... local candidates.
The result is ALWAYS deploymentAuthorized=false / BLOCKED. Valid byte bindings
do not prove scanner authenticity, registry origin, staging acceptance, trusted
approval, lock ownership or a safe live apply/backup adapter.

Run `node jenkins/scripts/prod-release.test.js` for 16 synthetic tests. The
Jenkinsfile now includes this test in Preflight Contract Tests. This is source
integration; a new authenticated Jenkins run is still required. Expected source,
build context and artifact hashes must be independently reviewed, never copied
from the untrusted artifact under test. Release freshness remains 15 minutes;
changing the review time does not refresh an old release.

Live Kind/database readiness is separately observed by
../../../prod-preparation/20261222/Get-ProdRolloutReadiness.ps1 relative to this file.
That snapshot and server dry-run do not authorize application rollout. A PROD
approval/lock/live-apply integration and fresh authenticated CI/publication are
still pending. No workspace checksum or success boolean may replace them.

## Release job identity
Containerd may report the OCI index as Trivy Metadata.ImageID. The pipeline
exports that exact local blob and verifies its SHA256 before any push.
The unique linux/amd64 descriptor must match the remote release manifest
digest, whose config digest is checked separately. Index bytes and scan ID
are retained in scan-binding.json for reconstruction by verifyBinding.
Legacy config-ID reports remain supported only by direct config equality.
An ambiguous platform or missing/mismatched index is rejected.
Reviewed job names are capstone-ci and capstone-ci-release, defined in job-policy.js.
capstone-ci-d33 cannot publish. The pipeline validates job/build URL before
credential binding or registry mutation. The expected identity still must come
from trusted job configuration and independently reviewed approval metadata.
Run node jenkins/scripts/job-policy.test.js for the release identity checks.
The dedicated release job has not been provisioned by these source changes.

Run from the infrastructure repository root using Node.js 22. No npm install is
needed. These tests use synthetic inputs, an in-memory gate, and fake Docker and
HTTP transports. They never invoke a build or deployment.

```sh
node jenkins/scripts/validate-release.js --self-test
node jenkins/scripts/deployment-gate.js --self-test
node jenkins/scripts/deploy-dev.js --self-test
node jenkins/scripts/preflight.test.js
```

The Jenkinsfile runs those commands on the infrastructure checkout before the
application builds. Keep deployment disabled. The only orchestration exposed by
deploy-dev.js is synthetic. Successful observations cannot apply, roll back or
authorize a release.

## Evidence flow

The scan command runs the pinned Trivy image against the local Git tag before
push. It requires a successful HIGH,CRITICAL vulnerability gate and a nonempty
JSON report with the requested image name. Only the report hash and image
identity enter the summary. The raw findings stay in memory.

For a publish build, the release command checks the exact bytes returned by
Buildx for the two GHCR manifests. Their config digests must equal the image IDs
reported by Trivy. A mismatch stops artifact creation. This check runs after
push and cannot undo a registry push. Archive release-images.json and
scan-binding.json together. The summary binds the exact release bytes, including
the final LF. Its checksum alone does not prove who ran the scan. This workflow
does not perform a second remote scan by digest.

## Read-only interfaces

Use createRuntimeObserver() from adapters/preflight.js on the reviewed Linux
agent. Only tests should inject a command runner, HTTP transport or approval
reader. Runtime input contains context, currentImages, targetImages and
expectedRuntime. Build expectedRuntime from a reviewed baseline for the four
services, with each value formatted as
`containerId|imageId|startedAt|restartCount|running`. Preserve nanoseconds.
Never treat the current observation as approval for lifecycle drift.

- observe(input) checks local metadata and retains all seven pending requirements.
- observeProtected(input, database) verifies the four members of the DEV
  network, published ports, nonprivileged containers and exclusive PostgreSQL
  volume. It checks database identity twice using a read-only transaction and
  ROLLBACK. The historical count and MD5 fingerprint is a compatibility check
  for logical drift, not a proof of physical integrity.
- observeWithEvidence(input, evidence) accepts two local manifest buffers in
  evidence.manifests. It does not grant registry verification.
- await observeWithRegistry(input, evidence, credentials, database) reads
  both manifests from GHCR by digest. Omit manifests from evidence. Supply
  username and pat in memory via a trusted credential binding. Never put them
  in arguments, files, test fixtures or logs. Database is optional on this path.
- await observeLocked(input, evidence, credentials, owner) requires the
  in-memory owner from a trusted caller that already holds the persistent
  deployment gate. It does not acquire, consume or remove locks. Approval and
  ownership are checked before and after the registry request and after
  runtime inspection. This method is not wired to a live deployment job.

Evidence contains releaseBytes and bindingBytes as Buffers, bindingSha256
as lowercase hex, envText from the reviewed DEV image pins, and build with
jobName, buildNumber, buildUrl, buildStartedAt (epoch milliseconds), backendSha
and frontendSha. Get these pins and build metadata independently of the release.
The build number is a string. Release age must remain within 15 minutes.
Database input contains name, clusterId (decimal string) and databaseFingerprint
(count, pipe, lowercase MD5 of ordered row JSON).

## Protected inputs for the locked path

Provisioning is a separate operator action. Never create approvals from
workspace contents. The observer fails closed if prerequisites are unavailable.

- Mount /run/capstone/approvals read-only from an independent control plane.
  The directory and each approval file must be root-owned and not group- or
  world-writable. The file name is the validated authorization ID plus .json.
  Each JSON record contains authorization (deployment-gate.js schema),
  build, bindingSha256, database and scanReview. Only an independent reviewer
  who verified the CI scan and exact binding may issue VERIFIED for scanReview.
  This is explicit review of the binding, not a digital signature on Trivy output.
- Mount /var/lib/capstone/deployment-state on protected, durable storage.
  Use the gate's dev.lock/owner.json and consumed/<authorizationId>.json,
  private to UID 1000. The observer checks ownership and mount flags.
  Storage durability still depends on how the host provisions the mount.
  Keep lock tokens out of logs. Never give untrusted PR jobs access to these
  mounts or the deployment Docker socket.

No pending requirements means that the reviewed checks matched during that
observation. The returned eligibility is still BLOCKED. Backup, restore,
mutation, post-deployment verification and manual recovery require a separate
approved execution path.

## PROD delivery modules (2026-12-23)

`prod-control.js` provides a PROD-specific, protected-mount lease. It does not
issue approvals. The fixed approval mount `/run/capstone/prod-approvals` must
be root-owned and read-only; `/var/lib/capstone/prod-deployment-state` must be
private to UID1000 on persistent Linux storage. Keep DEV mounts and retained
locks separate. Approval binds source, release, scan binding, manifest, target
UIDs, database identity/fingerprint, backup and staging evidence. Maximum
validity is 15 minutes. A root reviewer attests to the five review results;
the record is not a cryptographic signature or independent scan verification.

`adapters/prod-apply.js` accepts only a branded lease returned by that module.
It revalidates approval/release freshness and target identity, requires exact
cached images on all three nodes, performs server dry-run and bounded apply,
then checks rollout, actual Pod image descriptor/config identity, read-only
HTTP and DB fingerprint. Planner workloads use imagePullPolicy Never.
Image transport, credential distribution, approval issuance, backup/restore
and automatic rollback are outside this adapter. Failed executions retain
the lock. Successful completion archives owner/result receipts without deletion.

Pure suites `prod-control.test.js` and `prod-apply.test.js` run in CI preflight.
`prod-control.fs.test.js` and `prod-apply.fs.test.js` require isolated protected
fixture mounts and must never run against live state. Apply filesystem tests
use mocked infrastructure transports; they do not establish rollout acceptance.
Real PROD control-plane provisioning and actual application deployment remain
pending. The existing DEV-only contracts have not been replaced.

## Separate STAGING delivery and exact image transport (2026-12-23)

`staging-profile.js` validates fresh release/binding bytes using the shared
metadata validator, then creates seven application resources exclusively in
capstone-staging. It pins the observed namespace UID, uses the staging DB
Secret, one replica per tier and imagePullPolicy Never. It does not accept
a PROD approval and cannot authorize apply. Backend database env must contain
all five expected Secret references; inline DB values and bulk envFrom fail.

`staging-control.js` and `adapters/staging-apply.js` have separate STAGING IDs,
mounts and lock state. Protected mounts are /run/capstone/staging-approvals
(root-owned, read-only) and /var/lib/capstone/staging-deployment-state
(private persistent UID1000). There is no dependency on or change to DEV's
retained lock. Staging approval binds backup/restore, registry and scan review;
unlike PROD it does not require already-completed staging acceptance. This
removes a circular dependency without granting a PROD capability.

`adapters/staging-kind.js` observes only the independently bootstrapped staging
target. Apply verifies images on three nodes, server dry-run, rollout, actual
Pod image/config identity, ready/API reads and DB fingerprint. Successful
receipt is rollout/read verification, not full CRUD/recovery course acceptance.
PROD deployment still requires its own approval including staging evidence.

`adapters/kind-image-cache.js` registers only digest-verified manifest/config
and existing layer content. A branded plan cannot be forged by a workspace
object. All-node cache checks precede metadata changes; existing references
with conflicting config are not overwritten.

`adapters/kind-image-transport.js` exports an exact reviewed Docker source
index to a new private Linux directory, checks its unique linux/amd64 child
against the expected canonical digest/config, and imports OCI blobs unchanged
on fixed Kind nodes. Only extracted naming metadata is rewritten; original
export and all transport archives remain retained. No image pull, registry
credentials, workload apply, cleanup or deletion. Calling this module requires
a trusted Docker operator; source expectations must originate from reviewed
release/scan identity, not from an untrusted candidate's self-description.
Caching an image is not publication, staging acceptance or deploy authority.

Pure staging/cache/transport suites run in Jenkins. Filesystem apply fixtures
remain separate and use mocked infrastructure. Live bootstrap and cache proof
are documented in the workspace staging-preparation and prod-preparation
directories; do not interpret fixtures as actual app deployments.

## Manual source rollback

Scan evidence update: the scan CLI now retains the exact validated Trivy
stdout bytes in private-mode per-build `ci-evidence/<build>/*.trivy.json`.
The digest is the same one in the scan summary/binding; JSON is not rewritten.
Unknown build contexts, symlink directories, ownership/mode mismatch and
overwrite attempts fail closed. Jenkins archives the two reports before
publication. Publishing additionally retains the exact authenticated remote
backend/frontend manifest bytes after release/binding validation. Docker auth
files and expanded runtime configuration are never archived. Artifact review
does not grant deployment authorization; the protected reviewer/executor path
must still verify registry, raw scan, infrastructure, backup and target evidence.

Before merge, leave the feature branch intact. Switch back only from a clean
checkout. The commands below do not change running services or remote refs.

```powershell
if (git status --porcelain) { throw 'Working tree is not clean' }
if ($LASTEXITCODE -ne 0) { throw 'Git status failed' }
git switch main
```

If a future deployment fails, retain the lock and stop. Follow the reviewed
incident recovery procedure. Do not clear the lock, overwrite the database,
or infer permission to roll back from a failed preflight.
