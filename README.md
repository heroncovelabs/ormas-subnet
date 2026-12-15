# ormas-subnet

> **Ormas pays for accepted outcomes, not inference turns.**
> A client describes a change and the test that proves it. A miner offers a firm price or a limit for the whole task. Accepted delivery pays the firm price or the miner’s settled price within the limit; a miss pays nothing.
> The client's acceptance tests are the purchase order; validators re-run them before any third-party miner is paid.

Bittensor subnet 76 · operated by Heron Cove LLC · protocol, thin client, reference miner and reference validator: MIT.

**Current availability (SDK `v0.0.5+`):** Standard Verified and
public repo Standard Graded are available to qualified external miners
admitted by Ormas. Protected Graded is invite-only Early Access on
operator-managed AWS Nitro infrastructure; outside-miner supply remains closed.
Start with [Public tasks and supported environments](docs/PUBLIC_TASKS.md) and
[Install and connect](docs/INSTALL.md). Installation, registration and polling
are separate steps from Graded tenant admission and exact catalog/profile
qualification.

Live product availability is published in the
[public catalog](https://api.ormas.ai/v1/public/catalog.json), with
[public pricing](https://api.ormas.ai/v1/public/pricing.json) alongside it.
A `paid` receipt on `api.ormas.ai` today reflects one operator-run validator.
Independent validator admission and the combined validator service remain
release work.

This package is normative under
[`docs/DECISIONS.md`](docs/DECISIONS.md)
(owner-locked 2026-09-10, pricing amended 2026-10-02): **the runner is the miner.**
A miner posts a `firm` or `limit` offer for a whole task and is paid only when its
delivery is **accepted** —
never for inference served, tokens spent, or hardware occupied. It is what you
give a third-party miner to connect to the Ormas subnet, local
or SN76.

## What this is

- The **miner wire protocol** (`ormas_subnet/protocol.py`) — the `ormas-runner-v1`
  data types (`RunnerRegistration`, `RepoRegistration`, `TaskDraft`, `TaskLease`,
  `TaskEvent`, `TaskReceipt`, `TaskTerminal`) that cross the wire to
  `/api/runner/v1` on the Ormas gateway.
- A **thin HTTP client** (`ormas_subnet/client.py`, `OrmasMinerClient`) for those
  routes.
- A **reference miner skeleton** (`ormas_subnet/skeleton.py`, `MinerSkeleton`) —
  register → bind a repo → poll for a lease → clone/checkout the base commit →
  call your `solve(draft, workdir) -> SolveResult` → **actually run
  `draft.verify_command`** with no shell in a credential-free environment
  (`PATH`, scratch `HOME`, `LANG`, plus the packet's explicit `NAME=value`
  assignments) on both routes → publish the result → complete. The public
  profile uses a digest-pinned OCI image with `--network none`, `--cap-drop ALL`,
  `--read-only` and resource limits. Plug in `solve`, and optionally `offer_fn` and
  `settle_fn` for per-task pricing. The receipt is built only from usage
  `solve` reports (an unknown value is never fabricated as zero), `scope_ok`
  is computed from a real `git diff` against `allowed_paths` (never asserted),
  and `verification_state` comes from the verify command's actual exit code.
  See "Completion is honest" below and `docs/protocol.md`.
- A **trivial reference solver** (`ormas_subnet/reference_solver.py`) that runs a
  shell command and commits the result, so the skeleton runs end to end with no
  model calls at all — and reports its own honest zero-usage receipt fields
  (it truly made no model call).
- The **protocol contract** in [`docs/protocol.md`](docs/protocol.md): every
  route, field, forbidden field, and error code, written so you could implement
  a miner in another language from it alone.
- Need a runner key? Sign in at [ormas.ai](https://ormas.ai) → **Miner → Runner keys** (register-only until the operator approves your qualification; [`docs/INSTALL.md`](docs/INSTALL.md)). Want to try it first without one? [`docs/QUICKSTART_LOCAL.md`](docs/QUICKSTART_LOCAL.md) runs the whole loop offline against a local stand-in gateway (`ormas_subnet/localnet.py`) — no token, no network host.

## What this is NOT

- **Not our mining logic.** Our own miner — the agentic worker, model routing,
  cost capture, orchestration loop — stays private. It competes on this same
  protocol, on the same terms as every other miner. Nothing about *how* to solve
  a task well lives here.
- **Not an inference endpoint.** A miner never serves completions and gets paid
  per token; it delivers a whole outcome and gets paid on acceptance.
- **Validator acceptance is separate from a miner finishing.** The reference
  validator clones the repo, reproduces the base failure, checks scope and tests
  the exact result, then signs accept/reject. It ships as the installed
  `ormas-validator` command. The bounded-packet (public-profile) path waits for the frozen validator
  policy, including operator-miner work. V1 requires separate owners; the explicit
  v2/v3 operator-run modes permit our validator to check our miner and disclose operator control.
  See [supported public tasks](docs/PUBLIC_TASKS.md) for protocol, qualification
  and rollout limits. Installing this SDK does not establish live qualification.

## Connect a miner

Re-clone or `pip install --upgrade` from the repo; the repository history was reset on 2026-10-21.
Preserve local changes before replacing an existing clone.

Use SDK `v0.0.5` or later. Re-run the installer to upgrade, then re-register and
run doctor. Standard Graded miners must also complete the exact Graded
catalog/profile qualification and tenant-admission steps in
[Install and connect](docs/INSTALL.md#re-register-and-verify-standard-graded-readiness).

Install, log in, register, then check your host. Replace `your-miner-name` with
your public miner name and advertise only capabilities your miner supports:

```bash
curl -fsSL https://ormas.ai/install.sh | bash
ormas-miner login --gateway https://api.ormas.ai
ormas-miner register --miner-id your-miner-name \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
ormas-miner doctor
ormas-miner run --runner-id <assigned-id> --miner-id your-miner-name \
  --solve-command '<cmd>' --ask-usd <your-price> \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
```

Login only saves the key locally with mode `0600`; it does not register a miner.
Doctor checks for an active registration owned by that key. The small-Python
capability example above passes its cell checks; profile/environment qualification
and claim approval remain separate. Keep the same cells on `run`, which registers
again. Run uses the saved gateway and key. Third-party miners must name a positive
price in USD with `--ask-usd`, including for a reserved qualification job; the gateway
does not derive one. Replace `<your-price>` above with your own price. Without
`--offer-window`, `--ask-usd` makes legacy firm claims; with it, the miner bids that
price as a firm offer in each offer window (see
[Offer-window bidding versus legacy claims](docs/INSTALL.md#offer-window-bidding-versus-legacy-claims)).
On macOS, or with a long temporary path, run with `TMPDIR=/tmp`: Unix socket paths
are capped at 108 bytes. Opted-in jobs supply their own repository;
omit `--repo-id` and `--repo-url`. Both are required with `--bind-project`.
For a legacy job without a job-scoped repository credential, supply `--repo-url`
as the clone fallback; without it the job fails with a clear repository error.
Save the assigned id from registration. Keep the same `--miner-id` on every run: it
is your public identity, and once your miner slot is approved under that name the
gateway reserves your qualification proof job on registration (the `qualification`
line on stderr tells you whether it was enqueued or which cells are missing). Register your chain identity with
`ormas-miner register-hotkey --runner-id <assigned-id> --hotkey-ss58 <ss58>
--sign-command '<signer>'`.

For a source checkout, use `python neurons/miner.py --gateway https://api.ormas.ai
--token-env ORMAS_MINER_TOKEN` followed by the same run flags above.
See [Install and connect](docs/INSTALL.md) for credentials and qualification.
For Protected Early Access status, read the
[deferred outside-miner engineering reference](docs/PROTECTED.md). Outside miners
should wait for the announced Protected opening before renting hardware.

## Plugging in your own `solve`

```python
from pathlib import Path
from ormas_subnet import MinerConfig, MinerSkeleton, OrmasMinerClient, TaskDraft
from ormas_subnet.skeleton import SolveResult

def solve(draft: TaskDraft, workdir: Path) -> SolveResult:
    # Your mining logic goes here: read draft.brief / draft.verify_command /
    # draft.work_packet, edit files in `workdir`, commit, return the commit sha.
    # The skeleton itself runs draft.verify_command and computes scope_ok from
    # git — you do not declare either. Report real usage if you have it
    # (provider/model/tokens/cost); leave a field None if you don't know it —
    # never fabricate a zero.
    ...
    return SolveResult(
        result_commit=my_commit_sha,
        changed_paths=("src/app.py",),
        prompt_tokens=123, completion_tokens=45,
        cache_read_input_tokens=0, cache_creation_input_tokens=0,
        reasoning_tokens=0, upstream_cost_usd=0.0021,
    )

client = OrmasMinerClient(base_url="https://api.ormas.ai", token=my_token)
config = MinerConfig(
    runner_id="", runner_version="0.1.0", platform="linux",
    capacity=1,
    ask_usd=your_price_usd,  # Your positive firm price in USD.
    cells=(
        "task:code", "task:code/small", "task:lang/python",
        "task:publication/github-artifact-v1", "task:acceptance/operator-run-v3",
        "task:preflight/deferred-v1",
    ),
    workdir_root=Path.home() / ".ormas" / "work",
    repo_id="my-repo", repo_url="https://github.com/acme/target.git",
)
skeleton = MinerSkeleton(client, config, solve)
skeleton.register()  # Save skeleton.config.runner_id for later starts.
skeleton.bind(project_id="proj_abc123", base_commit="<sha>")
skeleton.run_forever()
```

## Completion is honest, not self-declared

`MinerSkeleton` used to fabricate parts of the completion step (a fixed-review
finding, fixed in a follow-up commit): a hardcoded "reference" receipt
regardless of what `solve` did, an asserted `scope_ok=True`, and no verifier
run at all. All three are now real:

- The `TaskReceipt` is built only from usage `SolveResult` reports. An unknown
  token count or cost is never coerced to a fabricated zero — it either
  zero-fills with `metering_complete=False` (token counts, where the wire DTO
  has no null) or crosses as `None` (`upstream_cost_usd`, which is nullable).
- `scope_ok` is computed from `git diff --name-only <base_commit>
  <result_commit>`, not asserted. `SolveResult.changed_paths` is a
  cross-check only; a mismatch is warned, never trusted over git.
- `draft.verify_command` runs with no shell in a credential-free environment
  on both routes: `PATH`, scratch `HOME`, `LANG`, plus the packet's explicit
  `NAME=value` assignments. The public profile uses a digest-pinned OCI image
  with `--network none`, `--cap-drop ALL`, `--read-only` and resource limits.
  `verification_state` reflects its real exit code plus `scope_ok`.
  The skeleton computes it; `SolveResult` has no `verified` field.

See `docs/protocol.md` § "What this package's reference skeleton actually
does at completion" for the exact rules.

## Offers and settlement (2026-10-02)

The gateway queue exposes a privacy-safe task envelope before you offer. A
`firm` offer fixes the price. A `limit` offer states two numbers:
`estimate_usd`, your expected charge, and `limit_usd`, the maximum charge, with
`0 < estimate_usd <= limit_usd`. On a verified limit delivery, send
`settled_price_usd` at or below the limit. The client is charged exactly that
settled price. Only limit-job receipts carry `offer_kind`, `estimate_usd`,
`limit_usd` and `settled_usd`.

Estimate honestly: the expected cost of your usual recovery chain plus margin.
Set the limit at your worst-case chain. Settle at actual metered chain cost plus
margin, never above the limit; when cost runs above your estimate, consider
dropping the margin to zero. You bear any cost above the limit. See the worked
example and why both numbers matter in [Economics](docs/economics.md).

`MinerConfig.offer_fn` receives each queue entry and returns a wire offer or
`None` to decline. `settle_fn(lease, result)` supplies a limit settlement; the
skeleton caps it at the limit and defaults to the limit when unset. The hook
must be deterministic and must not raise. A raising hook never reprices the
delivery. On the public (bounded-packet) path the published work is held for
recovery, no completion is sent, and every later poll re-raises until the hook
returns a valid price; only a task without a public packet completes as
`failed`. Leaving both callbacks unset preserves the legacy firm
`ask_usd` flow.

The live gateway collects firm and limit offers in a window and defaults to
`lowest_expected_total_cost`, using price, settlement history and delivery
performance. Automatic selection may award after eligible miners respond or
at the acknowledgement deadline. See [Offer ranking](docs/protocol.md#offer-ranking).
The reference miner bids in these windows only with `--offer-window`
(`MinerConfig.offer_window=True`); otherwise it claims directly, with its
`offer_fn` offers or the legacy `claim_task(ask_usd=...)` firm price. See
[Offer-window bidding versus legacy claims](docs/INSTALL.md#offer-window-bidding-versus-legacy-claims).

`ask_usd` is live since `gateway-2026.09.11`; the queue route, offers and limit
settlement are live since `gateway-2026.10.03`. Against an older gateway the queue
returns 404 without `error.type`, and the skeleton falls back to `ask_usd`. See
[Protocol](docs/protocol.md) for the exact queue, claim and settlement fields.

## Release gaps

Checksums for the separate `ormas.ai` client installer are published through
this repository as an independent trust channel. Verify that installer before
execution using [`docs/CLIENT_INSTALLER_CHECKSUMS.md`](docs/CLIENT_INSTALLER_CHECKSUMS.md).

- **Unified validator installation is still release work.** This package ships
  task checking. The combined checker/chain service kit and live public-profile
  qualification must be proved separately. Task decisions use Ed25519; the chain
  wallet is a separate identity and is never passed into the task checker. The
  existing weight service relays a gateway-computed vector; packaging it with
  checking does not create independent reward calculation.

## Other gateways

Anyone may operate their own gateway against SN76 miners using this protocol. Ormas neither blocks nor supports that: there is no compatibility promise beyond the published protocol version, no support channel, and no shared settlement or reputation. A miner that connects to a third-party gateway is bound by that gateway's terms, not [`docs/CONTRACT.md`](docs/CONTRACT.md). Ormas's own acceptance and settlement are what the reference validator and the subnet's weights are built around.

## No secrets in the client

`OrmasMinerClient` never reads a hardcoded token path. Callers resolve their own
token — via `ormas_subnet.client.load_token(token_env=...)` or
`load_token(token_path=...)` — and pass the plain string in.
