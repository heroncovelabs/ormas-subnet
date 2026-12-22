# Private-repo Graded outside-miner engineering reference

> **Deferred outside-miner reference.** Private-repo Graded (wire
> `service_level: "protected"`) runs in invite-only Early Access on
> operator-managed AWS Nitro Enclaves infrastructure. Miner supply is
> operator-only during Early Access. External private-repo miner onboarding
> requires explicit cohort admission and AWS Nitro PCR qualification. Outside
> miners should wait for cohort admission and its release guide before renting
> AWS Nitro hardware.

## Current availability

Public-repo Graded (wire `service_level: "standard"`) is open to qualified
external miners with SDK `v0.0.7+`. Follow
[Install and connect](INSTALL.md) for registration, doctor, exact Graded
catalog/profile qualification and tenant admission. The
[public catalog](https://api.ormas.ai/v1/public/catalog.json) and
[public pricing](https://api.ormas.ai/v1/public/pricing.json) describe current
product availability.

Private-repo Graded (wire `service_level: "protected"`) client invitations and
miner-supply admission are separate. Private-repo Graded runs on
operator-managed AWS Nitro infrastructure during Early Access. External
private-repo miner onboarding requires explicit cohort admission and AWS Nitro
PCR qualification. A runner key, `miner_slot`, registration, polling activity
or doctor output does not grant access without that explicit cohort admission
and Nitro PCR qualification. Outside miners should wait for cohort admission
and its release guide before renting AWS Nitro hardware.

**AWS Nitro Enclaves is the sole private-repo miner runtime.** Private-repo
miners run on AWS Nitro Enclaves only. Miners do not need Phala hardware or
accounts; Phala is used solely for operator-managed private-repo validators.

## Scope of this reference

This document preserves the engineering model for a future outside-miner
opening. It is an architecture and qualification reference for that later
phase. The current Early Access deployment uses the operator's managed runbook
and infrastructure.

The source tree retains the design inputs for review:

- `protected/miner/` contains measured runtime recipes and manifest tooling.
- `protected/worker/CONTRACT.md` defines the split-worker boundary.
- `protected/worker/conformance/` contains the local conformance harness.
- [Protocol](protocol.md#protected-settlement-guard-live-in-invite-only-early-access)
  defines credential-release evidence and settlement enforcement.

Source support, a local conformance pass and a published recipe are engineering
artifacts. Live outside-miner availability begins only with cohort admission,
explicit miner-supply approval and current Nitro PCR qualification.

## AWS Nitro Enclave architecture

Private-repo Graded workers run inside AWS Nitro Enclaves. The architecture has
three load-bearing properties.

### Reproducible EIF build and PCR measurement verification

Enclave Image Files (EIFs) are built reproducibly from pinned release inputs
and a commit-derived timestamp (`SOURCE_DATE_EPOCH`). Independent builds from
the same release inputs produce identical image digests and measurements.

The AWS Nitro Security Module (NSM) produces hardware-signed attestation
documents. They carry Platform Configuration Registers:

- `PCR0` — the enclave image.
- `PCR1` — the kernel and boot parameters.
- `PCR2` — the application / root filesystem.

The gateway verifies the attestation and these PCR measurements against the
admitted release manifest before issuing any job credential. A runner whose
measurements are absent from the manifest receives no Private-repo Graded work.

### Claim-scoped ephemeral credentials

Repository access credentials and job authorizations are short-lived, minted
per job, and bound to the exact job ID, claim nonce, attested release
measurements, and approved worker image/policy digests. Credentials remain
confined to the attested runtime. They are never shared across jobs and never
persisted outside the enclave boundary.

### Restart-state persistence on tmpfs

Inside the enclave, runtime scratch and execution state run in volatile memory
(`tmpfs`), keeping job payloads and credentials out of persistent guest disks.
Across enclave restarts, runner identity and repository binding records —
`runner.json` and `repos.json` under `/var/lib/ormas/runner/`, mode `0600` — are
preserved on the parent host. The startup boot payload restores them onto the
enclave's memory-backed `tmpfs` state directory. The miner keeps a stable
`runner_id` / `miner_id` identity without persisting repository contents or
ephemeral secrets.

## Multi-worker-per-UID operation

One mining organization, one SN76 UID and one verified hotkey can run multiple
workers under the same `miner_id` once the operator enables
`multi_worker_enabled` for the organization. A worker set can mix public-repo
Graded workers and private-repo Graded AWS Nitro workers, or run multiple AWS
Nitro enclaves.

Each worker keeps its own gateway-assigned `runner_id` and uses it for polling,
offers, claims, heartbeats and delivery. Accepted receipts carry the canonical
`worker_id`, so rewards from every worker aggregate onto the single SN76 UID.

### Per-enclave miner_slot isolation

Every private-repo Graded AWS Nitro enclave requires its own distinct
private-repo `miner_slot` and qualification. Never share a `miner_slot`
between enclaves.

### Org-scoped concurrency caps

Organization-level `max_concurrent_jobs` and optional `daily_claim_cap` are
shared across all sibling workers under the organization. Per-token daily caps
also always apply; when both are configured they are enforced simultaneously,
and the gateway returns `429` when either limit is reached. Offer heads are
organization-scoped for anti-stuffing, so sibling registrations cannot multiply
one job's offer book.

## Sizing, Spot Capacity, and Cost Optimization

Use this sizing model after cohort admission. Run **one active private-repo
Graded job per Nitro enclave**. Concurrent repository workloads then stay in
separate hardware-isolated VMs instead of sharing enclave CPU, memory, scratch
and execution state. Horizontal scaling also lets each host stop independently
when idle; packing several jobs into one enclave weakens that isolation and
keeps the whole host running until every job finishes.

### Instance sizing and monthly cost

For the current 28 GiB enclave, `r6a.xlarge` is the preferred burst size. It
has the same 32 GiB host memory as `m6a.2xlarge`, but half as many host vCPUs.
Changing the host type and enclave vCPU allocation does not change the
enclave's `PCR0`/`PCR1`/`PCR2`/`PCR5` measurements; the running release must
still pass the admitted PCR qualification before it receives credentials.

| Host and purchase option | Host vCPUs / RAM | Enclave `vcpu_count` / RAM | Illustrative hourly rate | Always-on monthly, compute + EBS | 25%-duty monthly, compute + EBS |
|---|---:|---:|---:|---:|---:|
| `m6a.2xlarge`, On-Demand | 8 / 32 GiB | 6 / 28 GiB | $0.3456 | $252.83 | $66.21 |
| `m6a.2xlarge`, Spot | 8 / 32 GiB | 6 / 28 GiB | $0.1370 | $102.64 | $28.66 |
| `r6a.xlarge`, Spot | 4 / 32 GiB | 2 / 28 GiB | $0.0845 | $64.84 | $19.21 |

These are illustrative `us-east-2` rates captured on 2026-12-22, not a price
guarantee; Spot prices vary by Availability Zone and time. The table uses a
720-hour month, 180 active hours at 25% duty, and a 50 GB gp3 EBS volume at
$0.08/GB-month ($4.00/month per persistent host). Thus `m6a.2xlarge` Spot cuts
compute cost by about 60% against its On-Demand rate, while `r6a.xlarge` Spot
cuts it by about 75.5%. Data transfer, public-IP and other AWS charges are not
included.

### Recommended fleet shape

For an admitted external SN76 private-repo fleet, use:

1. **One On-Demand `m6a.2xlarge` anchor host outside the managed burst
   pool.** Do not include it in `autoscaler.py`'s managed instance list. It
   stays continuously warm, so the fleet always has one enclave ready without
   a cold start.
2. **N persistent Spot burst hosts as the entire managed pool**, preferably
   `r6a.xlarge`, with `m6a.2xlarge` as the alternative. Put only these hosts in
   the managed burst list and set the burst pool's `min_hot=0`. Launch them
   with `--instance-interruption-behavior stop`, keep their EBS volumes
   attached, and give every enclave its own `miner_slot` and qualification.
3. **Idle auto-stop through `autoscaler.py`.** It starts stopped managed hosts
   for queued demand and stops only hosts verified idle and unleased. When the
   autoscaler stops a host, the operator controls the later `StartInstances`
   call and can wake it on demand. A stopped host incurs zero compute charge;
   its persistent 50 GB gp3 volume costs about $4.00/month.

The monthly fleet estimate is the anchor's always-on total plus N times the
chosen burst row at the observed duty cycle. For example, one On-Demand anchor
and three `r6a.xlarge` Spot burst hosts at 25% duty cost about
`$252.83 + 3 × $19.21 = $310.46/month`, before unlisted AWS charges.

AWS Spot vCPUs use a separate service quota from On-Demand vCPUs. The
`r6a.xlarge` shape halves host vCPUs per 32 GiB host: a 30-host burst pool
needs 120 Spot vCPUs rather than 240 with `m6a.2xlarge`. That makes 10–30+
host capacity planning simpler, but the required Spot quota must still be
requested and granted before launch.

### Spot interruption and lease safety

An operator-initiated idle stop differs from AWS Spot reclamation. When AWS
interrupts a Spot host with `--instance-interruption-behavior stop`, AWS
controls when that capacity can return. The autoscaler cannot guarantee an
immediate restart on demand: check the instance state, keep serving through
the On-Demand anchor, and fall back to an On-Demand burst host if Spot capacity
remains constrained.

For a job still running when AWS interrupts its host, the stopped heartbeats
do not produce an accepted delivery. The old lease expires without a
completion charge or chain slash, and an expired lease cannot publish or
complete a partial result. Memory-backed job scratch disappears with the
stopped host, while the parent EBS volume retains the miner identity needed
for a later restart. The enclave must attest again before receiving new
credentials.

When the gateway processes an expired lease, it automatically requeues only a
Graded revision that is awaiting delivery and still within its
revision-delivery window; that requeue preserves the existing award and price.
Other expired running jobs park as `outcome_unknown` and stay unclaimable
instead of executing twice. Expiry revokes the old lease keys. Neither path
charges for an unaccepted result or corrupts settlement state; the client can
retry a parked job under a new agreement.

## Security and settlement boundaries

Private-repo Graded keeps these six boundaries:

1. **Measured release.** The runtime image, reproducible EIF, and worker
   policy have digest-bound approvals. A manifest identifies the admitted
   release and its expected `PCR0`/`PCR1`/`PCR2` measurements.
2. **Hardware attestation.** The AWS Nitro Security Module signs the
   attestation document. The gateway binds `PCR0`/`PCR1`/`PCR2` to the approved
   release before releasing a job credential.
3. **Claim-scoped credential release.** Repository access is bound to the exact
   job and claim nonce. Restricted releases carry the approved worker image
   and policy digests.
4. **Separated execution.** The measured enclave shell controls credentials,
   attestation and delivery. A worker performs the task inside its declared
   confinement boundary.
5. **Independent acceptance.** Delivery remains pending until the frozen
   acceptance policy is satisfied. A local verification result does not
   establish acceptance or payment.
6. **Release-backed settlement.** Missing or incomplete release evidence
   produces an unpaid delivery outcome under the protocol's private-repo
   settlement guard.

The attested workspace has an explicit confidentiality boundary. Any external
execution service used by a future miner requires separate data-handling review
and approval. Hardware attestation establishes the measured runtime; it does
not certify an external service's retention or infrastructure.

## Future outside-miner onboarding sequence

Wait for cohort admission and its then-current release guide. The expected
onboarding sequence is:

1. Obtain explicit cohort admission and private-repo tenant approval for the
   miner identity, including the assigned `miner_slot`.
2. Download the immutable release named by that admission. Verify its manifest
   and reproducible EIF build: rebuild from the pinned inputs and
   `SOURCE_DATE_EPOCH`, then compare image digests and `PCR0`/`PCR1`/`PCR2`
   measurements before making any hardware commitment.
3. Provision the approved AWS Nitro enclave and keep miner credentials in
   private files with restricted permissions.
4. Register only the approved task cells and run the current doctor checks.
5. Complete qualification for the exact private-repo catalog, profile, protocol
   and approved release. Keep the assigned miner identity stable across
   restarts.
6. Where the organization runs several workers, have the operator enable
   `multi_worker_enabled`, set the organization concurrency caps, and assign a
   distinct private-repo `miner_slot` per enclave.
7. Complete Nitro PCR qualification and obtain confirmation of cohort admission
   before offering ordinary work.

The cohort announcement will name the supported AWS Nitro release,
qualification procedure and operating terms. Those details must come from the
then-current published guide.

## Security and operating requirements

Keep miner keys, repository credentials, worker configuration and signing keys
private. Use separate identities for task acceptance and chain signing. Keep
runner state files (`runner.json` and `repos.json`) at mode `0600`, and preserve
recovery records and lease cadence across restarts. Follow the wire rules in
[Protocol](protocol.md), the acceptance and settlement summary in
[Contract](CONTRACT.md), and the owner-controlled design decisions in
[Decisions](DECISIONS.md).

Outside miners should wait for cohort admission and its release guide before
renting AWS Nitro hardware, then apply these sizing and cost controls to the
admitted release.
