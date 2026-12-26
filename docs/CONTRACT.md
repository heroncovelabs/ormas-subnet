# The miner contract

One page, in order of authority:

- [`docs/DECISIONS.md`](DECISIONS.md) — the owner-locked decision that defines a miner. Normative; it wins any disagreement.
- the validator acceptance design (summarized in [`docs/DECISIONS.md`](DECISIONS.md) §6) — how acceptance works. The current public path uses the live operator-run-v3 policy; independent validator admission and the combined validator service remain release work.
- [`README.md`](../README.md) and [`protocol.md`](protocol.md) — the wire protocol as implemented today. They describe the implemented source; deployment follows its release.
- [`ormas_subnet/skeleton.py`](../ormas_subnet/skeleton.py) and [`ormas_subnet/reference_solver.py`](../ormas_subnet/reference_solver.py) — the code you actually run.

A name note: the wire protocol is `/api/runner/v1` / `ormas-runner-v1`. Those names ship today and predate the miner vocabulary; they change when the miner-identity work rewrites the routes. Everywhere else the software is the miner.

## What a miner is

A miner offers a **firm price** or a **limit** for a whole task and is paid only when its delivery is **accepted**. Firm delivery pays exactly the accepted price. Limit delivery pays exactly the miner's settled price, at or below the accepted limit. It clones the client's repository, solves with its own agent, harness, and models, verifies, and publishes a result branch. The client's own harness does **task preparation** only: it freezes the task packet and calls no model through Ormas.

A miner is never an inference endpoint, model supplier, or token vendor. Nobody pays for tokens, completions, or uptime.

## The loop

1. **Register** — with capacity and the cells (task archetypes) you serve; the gateway assigns your stable id (`runr_<12hex>`) on the first call — keep it, and pass it on every later call (an id the gateway never issued to your token is refused 404). The response carries the poll/lease/heartbeat cadence — it is authoritative.
2. **Bind — optional, legacy.** Bounded-packet (public-profile) jobs use gateway publication. Public-repository jobs clone anonymously; private-repository jobs use a per-job read credential. The legacy unbound route carries a repository credential; `bind` serves a pre-arranged repository. See `INSTALL.md`.
3. **Queue, offer, then claim.** The queue exposes a privacy-safe task envelope. Offer `{job_id, kind: "firm", price_usd}` or `{job_id, kind: "limit", estimate_usd, limit_usd}` (`0 < estimate_usd ≤ limit_usd`), or decline by omitting the job. The live gateway collects firm and limit offers in a window and defaults to `lowest_expected_total_cost`, using price, settlement history and delivery performance. Buyers may set `award_policy` fields `policy`, `ack_by_s`, `window_s` and `fallback`. Miner-targeting fields `only_miners`, `prefer_miners`, `qualification` and `prefer_affiliation` are operator-only. Automatic selection may award after eligible miners respond or at the acknowledgement deadline (`ack_by_s`, 60 seconds by default). See [Offer ranking](protocol.md#offer-ranking). Legacy `ask_usd`/`asks` claims keep firm-price behaviour.
4. **Clone** — the skeleton clones the repo and checks out the base commit in a fresh workdir.
5. **Solve** — your `solve(draft, workdir) -> SolveResult`. Heartbeat throughout — not only here; see "Keeping your lease alive" below.
6. **Verify** — both routes run without a shell in a credential-free environment: `PATH`, scratch `HOME`, `LANG`, plus the packet's explicit `NAME=value` assignments. The public profile runs in a digest-pinned OCI image with `--network none`, `--cap-drop ALL`, `--read-only` and resource limits. It computes `scope_ok` from a real `git diff`.
7. **Publish** — the bounded-packet (public-profile) path uploads a bounded committed-file artifact for the gateway to publish; the legacy path pushes the branch. Both use `refs/heads/ormas/job/<task_id>`.
8. **Complete** — send the receipt, terminal, and capture: commit sha, changed paths, diff hash, verify exit code, usage. A verified limit delivery also supplies `settled_price_usd`; firm/legacy terminals omit it.

## Keeping your lease alive

The registration response is authoritative for your cadence: `heartbeat_s` (how
often to renew), `lease_ttl_s` (how long a lease survives without a renewal),
and `poll_interval_s` (how often to poll for work). Honor those over any local
default — a gateway cadence change should never require a new miner release.

**Renew through the whole lease, not just through solve.** The lease must keep
being renewed across solve, publish, verify, *and* complete — the skeleton
does this for you, but if you build your own runner, do not stop heartbeating
the moment `solve` returns. On 2026-09-16 a miner's job produced a correct,
already-pushed result, then hit a transient failure on the completion POST —
and had renewed its lease **zero times**, because its heartbeat had already
been shut down for the publish/verify/complete phase. The lease expired before
the retry could land. Good work, unpaid, for a reason that had nothing to do
with the work.

**A transient completion refusal is not a rejection.** An HTTP 5xx, or a
connection/transport failure, means try again with backoff, for as long as
the lease is still live — never past `lease_ttl_s` since the claim. There is
no fixed attempt count to hit; the lease's remaining life is the only honest
bound. An HTTP 4xx (other than 409) is different: the gateway has decided,
and retrying burns lease time for nothing.

**A 409 `lease_lost` means the work is no longer yours.** Someone or something
else holds the lease now. Stop. Do not retry the heartbeat, do not attempt a
completion — there is nothing left to complete against. If your solve is
long-running, poll the skeleton's cancellation signal (`MinerSkeleton.cancelled`)
cooperatively and stop your own work early; the skeleton can ask, but it
cannot reach into your solver and interrupt it for you.

**Completion errors carry the gateway's real status and body** —
`OrmasGatewayError.status_code` / `.error_type` / `.message` — not a bare
exception. A wrapper that swallows those into something like
`completion_request_failed` throws away exactly the information you need to
tell a transient blip from a terminal refusal, which is what turned a fixable
retry into a lost job on 2026-09-16.

## What you see and send

Before offering, you see the privacy-safe queue envelope listed in `protocol.md`.
After claim, you see the repository at the base commit, task brief, acceptance
criteria, verify command, allowed and immutable paths, and frozen acceptance
policy. Stay inside the allowed paths; an out-of-scope delivery pays nothing.

Completion carries hashes, path lists, exit codes and usage counts. It rejects
raw source, diffs, prompts, output and credentials by field name. Public-profile artifact
publication separately sends committed source file bytes for the gateway to
publish. Legacy claims may carry a repository credential; keep it private.

## When you get paid

Only on **accepted delivery**. A rejected, failed, or out-of-scope delivery pays nothing.

- **Bounded-packet (public-profile) jobs:** settlement waits for unanimous assigned-validator acceptance under the frozen policy. V1 separates miner and validator operators; the explicit v2/v3 operator-run modes use an operator-run checker. Both apply to the operator's miner too. Miners and validators clone public-repository jobs anonymously; private-repository jobs use a per-job read credential, with the Standard/Protected service level stated separately. Validators run the qualified, frozen execution environment.
- **Legacy jobs:** cross-tenant delivery requires assigned-validator acceptance; same-tenant delivery uses the miner's report plus scope and commit checks. A legacy Python `toolchain` declares the validator's venv; repository access may use a separate read key.
- **Release work:** independent validator admission and the combined public validator service. See [Public tasks](PUBLIC_TASKS.md).
- **Private-repo Graded jobs (`service_level: "protected"`, live):** Runs on AWS Nitro Enclaves infrastructure with operator-run hosts and an open external Nitro cohort admitted via explicit slot approval and AWS Nitro PCR qualification. See [the private-repo Nitro guide](PROTECTED.md). Enqueue requires a private GitHub repository. A public GitHub repository receives HTTP 400 `invalid_request_error` / `protected_requires_private_repository` before job creation. `protected` is the wire service level; private is GitHub visibility. Payment also requires the completing miner's successful credential release for this exact claim nonce. Any restricted challenge or successful release on the claim freezes the restriction: proof must come from a restricted release with both worker image and policy digests. Re-challenges and later slot edits or revocation preserve that requirement; the receipt digest comes from the restricted proof row. Restricted challenges require both digests before nonce issuance or credential release (`worker_policy_required` on refusal). Unrestricted monolith releases may omit the digests. Missing proof or an unreadable release store records `no_delivery` / `protected_release_unproven`, with zero settlement and no payment. Public-repo (`service_level: "standard"`) settlement is unchanged. See [settlement derivation](protocol.md#post-apirunnerv1leasestask_idcomplete).

Estimate a limit offer from the expected cost of your usual recovery chain plus
margin, and set the limit at your worst-case chain. Settle from actual metered
chain cost plus margin, within the limit. You bear any loss above it. `settle_fn` supplies that price; the skeleton caps it at the limit and defaults
to the limit when unset. The hook must be deterministic and must not raise. A raising hook never reprices the delivery. On the public (bounded-packet) path the published work is held for recovery, no completion is sent, and every later poll re-raises until the hook returns a valid price; only a task without a public packet completes as `failed`. See [Economics](economics.md) for a made-up example.

## How you are scored

- **History.** Validator decisions record accept/reject history, including overclaims. Register a verified hotkey mapping after onboarding (see `INSTALL.md`). Settlement and delivery history inform [offer ranking](protocol.md#offer-ranking).
- **Chain weights — live.** Accepted delivery is the gate — no accepted deliveries, no weight. Each accepted Outcome freezes an emission target of its settled USD times the published rate version (1× effective 2026-12-18T12:00Z under `earned-bid-1x-v2`; previously 2× from 2026-10-05T15:00Z under `earned-bid-2x-v1`; [`MINER_TERMS.md`](../MINER_TERMS.md) §3), and weight is linear in frozen targets, under a per-hotkey cap. Demand under your own control, declared at onboarding, earns no target. A miner with no chain identity mapping earns nothing however good its work.

Two honesty rules protect your score: report `None` for usage you do not know — never a fabricated zero — and never self-declare `verified`; the skeleton has no field for it.

## What is yours

Model routing, hardware, energy, harness, caching, the orchestration loop — all of it lives inside your miner, and none of it is specified by Ormas. The network rewards accepted outcomes at the best price, latency, and quality; how you produce them is your edge. This repo ships protocol mechanics only. Your `solve` is the mining.

**Execution environments.** Public-profile jobs specify a frozen catalog environment
and require current qualification for it. You provision your host to run that
profile. Legacy jobs may declare a Python toolchain or depend on tools you
provision. Serve only the verifier classes you can actually run — the gateway keeps
your history per verifier class, so your Python record says nothing about your
Node record. A task you claim but cannot verify fails as a `setup_failure` that
counts against you. Today Python and Node carry real volume; Rust and Go are
recognised but have no history yet. Public-profile validator runtime setup and
timeout failures are neutral, as described in [protocol.md](protocol.md#public-execution-and-acceptance).
With per-job offers, return `None` from `offer_fn` or omit the job to decline before
claiming.

**Terminology.** Firm/limit are offer kinds. Standard/Protected are Ormas service
levels. Public/private are GitHub visibility; a private repository's service
level is specified separately.

## Other gateways

Anyone may operate their own gateway against SN76 miners using this protocol. Ormas neither blocks nor supports that: there is no compatibility promise beyond the published protocol version, no support channel, and no shared settlement or reputation. A miner that connects to a third-party gateway is bound by that gateway's terms, not this contract. Ormas's own acceptance and settlement are what the reference validator and the subnet's weights are built around.

## Cohort terms and remaining design choices

The admitted external cohort receives the standing acceptance and Graded terms
during onboarding and affirms consent before offering. Exact pre-offer policy
negotiation for general third-party bidding remains a roadmap item; see
[Public tasks](PUBLIC_TASKS.md) and [Protocol](protocol.md).

[`MINER_TERMS.md`](../MINER_TERMS.md) is the owner/counsel-controlled destination
for miner legal terms. Read its status banner together with the applicable signed
agreement and gateway terms. This contract summarizes protocol and acceptance
behavior and does not amend or activate legal terms.

Remaining owner calls cover assigned-validator count, decision timeouts and
spot-check fraction beyond the current operator-run-v3 deployment; validator
collateral; the client dispute window; and the validator fee share. None of those
values is invented by this page.
