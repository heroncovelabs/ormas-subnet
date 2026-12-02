# Protected Graded outside-miner engineering reference

> **Deferred outside-miner reference.** Protected Graded is invite-only Early
> Access running on operator-managed AWS Nitro infrastructure. Miner supply is
> operator-only during Early Access. Outside miners should wait for the announced
> outside-miner opening before renting hardware or deploying a confidential VM.

## Current availability

Qualified external miners can onboard for Standard Verified and public-repository
Standard Graded with SDK `v0.0.5+`. Follow [Install and connect](INSTALL.md) for
registration, doctor, exact Graded catalog/profile qualification and tenant
admission. The [public catalog](https://api.ormas.ai/v1/public/catalog.json) and
[public pricing](https://api.ormas.ai/v1/public/pricing.json) describe current
product availability.

Protected Graded client invitations and miner-supply admission are separate.
Early Access miner supply runs on operator-managed infrastructure. A runner key,
miner slot, registration, polling activity or Protected doctor output does not
grant an outside miner access to Early Access work.

## Scope of this reference

This document preserves the engineering model for a future outside-miner opening.
It is an architecture and qualification reference for that later phase. The
current Early Access deployment uses the operator's managed runbook and
infrastructure.

The source tree retains the design inputs for review:

- `protected/miner/` contains measured runtime recipes and manifest tooling.
- `protected/worker/CONTRACT.md` defines the split-worker boundary.
- `protected/worker/conformance/` contains the local conformance harness.
- [Protocol](protocol.md#protected-settlement-guard-live-in-invite-only-early-access)
  defines credential-release evidence and settlement enforcement.

Source support, a local conformance pass and a published recipe are engineering
artifacts. Live outside-miner availability begins only with an announced opening,
explicit admission and current Protected qualification.

## Deferred architecture

The future outside-miner design uses a measured confidential-computing runtime.
Its security and settlement boundaries are:

1. **Measured release.** The runtime image, compose, wrapper and worker policy
   have digest-bound approvals. A manifest identifies the admitted release.
2. **Hardware attestation.** The gateway binds the attestation to the approved
   release before releasing a job credential.
3. **Claim-scoped credential release.** Repository access is bound to the exact
   job and claim nonce. Restricted releases carry the approved worker image and
   policy digests.
4. **Separated execution.** The measured shell controls credentials, attestation
   and delivery. A worker performs the task inside its declared confinement
   boundary.
5. **Independent acceptance.** Delivery remains pending until the frozen
   acceptance policy is satisfied. A local verification result does not establish
   acceptance or payment.
6. **Release-backed settlement.** Missing or incomplete release evidence produces
   an unpaid delivery outcome under the protocol's Protected settlement guard.

The attested workspace has an explicit confidentiality boundary. Any external
execution service used by a future miner requires separate data-handling review
and approval. Hardware attestation establishes the measured runtime; it does not
certify an external service's retention or infrastructure.

## Future outside-miner sequence

Wait for the outside-miner announcement and its then-current release guide. The
expected onboarding sequence is:

1. Obtain explicit Protected tenant and slot approval for the miner identity.
2. Download the immutable release named by that approval and verify its manifest,
   image, compose and wrapper before making any hardware commitment.
3. Provision the approved confidential-computing environment and keep miner
   credentials in private files with restricted permissions.
4. Register only the approved task cells and run the current doctor checks.
5. Complete qualification for the exact Protected catalog, profile, protocol and
   approved release. Keep the assigned miner identity stable across restarts.
6. Complete the reserved qualification flow and obtain confirmation of tenant
   admission before offering ordinary work.

The opening announcement will name the supported infrastructure, release,
qualification procedure and operating terms. Those details must come from the
then-current published guide.

## Security and operating requirements

Keep miner keys, repository credentials, worker configuration and signing keys
private. Use separate identities for task acceptance and chain signing. Preserve
recovery records and lease cadence across restarts. Follow the wire rules in
[Protocol](protocol.md), the acceptance and settlement summary in
[Contract](CONTRACT.md), and the owner-controlled design decisions in
[Decisions](DECISIONS.md).

A future outside-miner release will provide its own cost and deployment guidance.
Outside miners should wait for that release before renting hardware.
