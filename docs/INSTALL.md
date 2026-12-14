# Install and connect a miner

Protected Graded Early Access is operator-only. Outside miners should use the
Standard onboarding below and treat [the Protected engineering reference](PROTECTED.md)
as deferred until the outside-miner opening.

No token yet? Run the [local quickstart](QUICKSTART_LOCAL.md) first — the whole loop runs offline, with no token and no gateway.

Get the package installed, get a token, run the skeleton with the reference solver, then plug in your own `solve`. What "miner" means here is defined in [`docs/DECISIONS.md`](DECISIONS.md); the commercial and acceptance terms are in [`docs/CONTRACT.md`](CONTRACT.md) (validator acceptance per [`docs/DECISIONS.md`](DECISIONS.md) §6 — the reference validator ships in this package; see [`README.md`](../README.md) "Release gaps" for release status); the wire contract is [`docs/protocol.md`](protocol.md); the code below comes from [`ormas_subnet/skeleton.py`](../ormas_subnet/skeleton.py) and [`ormas_subnet/reference_solver.py`](../ormas_subnet/reference_solver.py).

SDK `v0.0.5` is the minimum release for current Standard Verified and Standard
Graded onboarding. Standard Verified and public repo Standard Graded are
available to qualified external miners admitted by Ormas. Protected Graded is
invite-only Early Access on operator-managed AWS Nitro infrastructure.

Read [Public tasks](PUBLIC_TASKS.md) for the scoped opening and standing cohort
terms. Bounded-packet (public-profile) jobs publish through the gateway, which
holds the saved GitHub write access. Public repo jobs clone anonymously;
private repo jobs use a per-job read credential for both miners and
validators on the Verified path. All required task cells and exact environment
qualifications must match, and every miner—including the operator—requires
acceptance under the frozen policy. V1 separates miner and validator operators;
`api.ormas.ai` currently runs the operator-run-v3 policy. The credential and bind
instructions below cover the legacy route.

Installing the SDK, registering a miner and polling the gateway are distinct from
Graded tenant admission. An admitted Standard Graded miner also needs a current
credential-bound qualification for the exact Graded catalog and profile documented
below.

## Prerequisites

- Python ≥ 3.10 (per [`pyproject.toml`](../pyproject.toml)). A **legacy validator** host additionally needs every Python minor a client may declare in a packet `toolchain` installed as `python3.X` on `PATH` (today: `python3.12`); a declared interpreter that is missing makes the validator post `error` for that assignment, which is excluded from quorum. Create the venv with a ≥ 3.10 interpreter explicitly — `python3.12 -m venv .venv` — because the stock macOS `python3` is 3.9 and its bundled pip fails the editable install with a misleading setuptools error.
- A system `git`; the legacy credential route also needs a system `ssh`, and a
  bounded-packet validator needs a system `python3` and the Docker CLI. Privileged
  calls ignore inherited `PATH` and resolve these programs only from `/usr/bin`,
  `/bin` or `/usr/local/bin`.
  The resolved program must be a regular executable whose file and parent path the
  service account cannot modify. Unsupported layouts and a root service account fail
  closed. Bounded-packet jobs publish through the gateway: public repo jobs
  clone anonymously; private repo jobs use a per-job read credential for both
  miners and validators. A legacy unbound claim carries `repo_credential`; the bind
  fallback uses access you already hold.
- A short temporary directory. The verifier and the Git read helper create Unix
  domain sockets under `TMPDIR`, and a Unix socket path is capped at 108 bytes.
  macOS sets `TMPDIR` to a long per-user path under `/var/folders/`, and a deeply
  nested `TMPDIR` on any host can exceed the cap. The SDK then refuses the job
  (`runtime_unavailable` or `AF_UNIX path too long`) instead of running it. On
  macOS, or whenever your temporary path is long, set a short one in the shell
  that runs the miner:

  ```bash
  export TMPDIR=/tmp
  ```

  If you set `ORMAS_VERIFIER_SCRATCH_DIR`, keep it short as well: it becomes the
  verifier's `TMPDIR`.
- A runner key (starts `ormr_`). Mint it yourself: sign in at [ormas.ai](https://ormas.ai), open **Miner → Runner keys**, and create a key. It is shown once; save it with `ormas-miner login`. A new key is **register-only** (daily claim cap 0): it can register your miner and hotkey and submit qualification evidence against `https://api.ormas.ai`, but ordinary job claims return 429 while the cap is zero. A qualification job reserved for your approved miner slot is exempt from the cap and still requires your own price (see [`CONTRACT.md`](CONTRACT.md)). Keys do not expire; revoke a key to stop it. To change the key on an existing miner, write to ops@ormas.ai. A project id and base commit are needed only for the bind fallback.

## Install (recommended)

```bash
curl -fsSL https://ormas.ai/install.sh | bash
```

SDK `v0.0.5` is the minimum. Check the installed release with
`ormas-miner --version`. To install the immutable minimum release explicitly:

```bash
curl -fsSL https://ormas.ai/install.sh | ORMAS_MINER_REF=v0.0.5 bash
```

The installer creates `~/.ormas-miner/venv` and links `ormas-miner` into
`~/.local/bin`. It uses `uv` to create Python 3.12 when available, otherwise an
installed Python ≥ 3.10. It runs as your user. Re-running upgrades the package
in the same virtual environment. `ORMAS_MINER_REF` selects a Git tag or commit;
the default is `main`.

If `~/.local/bin` is missing from `PATH`, run the printed shell command and save
it in your shell's configuration file. The installer prints the installed version
and Git commit, followed by login, register and doctor commands, in that order.

### Manual install

Clone the repository and install from its root (package name `ormas-subnet`,
dependencies `httpx` and `cryptography`):

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
ormas-miner --help
```

## Log in, register, then check the host

```bash
ormas-miner login --gateway https://api.ormas.ai
```

Login prompts for your miner key and saves it with the gateway URL in
`~/.ormas-miner/credentials.json`, mode `0600`. It prints the URL and file path,
never the key. Login only saves credentials locally; it does not register a miner.
To read an existing environment variable, use
`ormas-miner login --token-env ORMAS_MINER_TOKEN`.

Register without polling. Replace `your-miner-name` with your public miner name
and advertise only capabilities your miner supports:

```bash
ormas-miner register --miner-id your-miner-name \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
```

This minimal small-Python example passes doctor's cell checks: coding, at least
one size, Python, GitHub artifact publication, operator-run acceptance and deferred
preflight. Public-profile jobs also require exact environment qualification;
passing doctor does not establish qualification, account enablement or claim approval.

Save the assigned `runner_id` from the response. `--miner-id` is your public miner
identity (lowercase `[a-z0-9-]`, 3–40 characters). Use the same name on every run:
once the operator approves your miner slot under that name, a registration with the
required cells reserves your qualification proof job automatically. The response's
`qualification` key reports `enqueued`, `pending`, or `cells_missing` with the cells to
add; the CLI prints the same as one `qualification:` line on stderr.

Now check the host and registration:

```bash
ormas-miner doctor
```

Doctor checks Python, Git, gateway health, credentials, key acceptance and the
active registration's cells. It uses `GET /health`, then the existing read-only
`GET /api/runner/v1/queue?runner_id=runr_000000000000` with bearer authentication.
A successful JSON response or a typed `404 not_found_error` establishes that
key authentication passed. The result reads "key accepted (account enablement
not confirmed)": a disabled account can return the same typed `404`.
A `401` or `403` reports a rejected key; an untyped `404` or another probe error
fails the check. The key probe has a 10-second timeout and creates no registration
or lease. Doctor then reads `GET /api/runner/v1/runners/me`. A typed
`404 not_found_error` reports no active registration and directs you to
`ormas-miner register` before retrying doctor; it is not a rejected key.
An untyped `404` on this lookup warns that an older gateway lacks the route.
Failed checks return exit code 1; warnings alone do not fail doctor. A missing
`~/.local/bin` on `PATH` and a missing hotkey are warnings. Account enablement
and qualification remain separate checks.

## Multiple workers behind one UID

A mining organization can run several worker processes or hosts behind one SN76
UID. Register each worker with the same chosen `miner_id`. The gateway assigns a
distinct `runner_id` to each registration; save it in that worker's own
configuration and pass it on every poll, offer, claim, heartbeat and completion.

The organization has one verified hotkey. Accepted receipts from every worker
carry the same canonical `worker_id`, so their deliveries aggregate onto that
hotkey's UID rather than creating another identity. Retiring one worker does not
rotate or rebind the hotkey while an authorized sibling remains active.

Extra live workers are refused until the operator enables
`multi_worker_enabled` for the organization. Ask the operator to set its
`max_concurrent_jobs` and `daily_claim_cap` as well. Organization concurrency
and daily claim limits are shared across all siblings; a worker's registered
`capacity` does not multiply either organization limit. Per-token daily claim
caps (default 50 unless overridden) always apply. When an organization
`daily_claim_cap` is also configured, both caps are enforced simultaneously;
exceeding either cap returns `429`.

The offer head is org-scoped for anti-stuffing: siblings cannot use separate
registrations to stuff one job's offer book. A healthy sibling also does not
make a stale sibling healthy; use the private dashboard's per-worker health,
`last_seen_at` and `capacity` view when checking the organization. Protected
workers need a distinct Protected `miner_slot` and qualification per enclave;
never share a slot between enclaves.

## Re-register and verify Standard Graded readiness

After upgrading to SDK `v0.0.5` or later, register again with the same miner
identity and the cells your host supports. Then run doctor with the assigned id:

```bash
ormas-miner register --miner-id your-miner-name \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
ormas-miner doctor --runner-id <assigned-id>
```

Registration lets the gateway reserve the appropriate qualification proof. Keep
the miner running to complete that proof, and ask the operator to read back both
your exact tenant admission and your current credential-bound Graded
qualification. The current external Standard Graded qualification pair is:

- **Catalog:** `sha256:2b872a78f6e2c9110e5a757feb1d82c7900e206a3d601580a36c1e522cbf58e8`
- **Profile:** `linux-python-pytest-v1`

The qualification must be active, tied to the miner credential used for the
claim, and matched to the job's frozen catalog and profile. A Verified
qualification or an older Graded catalog qualification does not satisfy this
pair. Standard-only miners should advertise only the cells they support; the
Protected service cell belongs to a separate Protected onboarding path.

Doctor checks host prerequisites, key acceptance and registration. It does not
prove Graded tenant admission or the exact Graded qualification row. Polling and
successful authentication likewise leave those gates unchanged. Installing the
SDK and completing the flow above therefore precede operator confirmation of
Graded readiness.

Once the exact tenant is admitted and the qualification is current, the miner can
offer on in-scope public repo Standard Graded work. Private repo
Standard Graded requires separate operator authorization. Protected Graded Early
Access remains operator-only; outside miners should wait for its announced
opening before renting hardware.

## Run

Run the reference loop with your solve command and your positive price in USD.
Third-party miners must name a price, including for a reserved qualification job;
the gateway does not derive one. Replace `<your-price>` below with your own price.
Without `--offer-window`, `--ask-usd` makes legacy firm claims; with it, the
miner bids that price as a firm offer in each offer window (see
[Offer-window bidding versus legacy claims](#offer-window-bidding-versus-legacy-claims)).
Keep the same cells: `run` registers again before polling.

```bash
ormas-miner run --runner-id <assigned-id> --miner-id your-miner-name \
  --solve-command '<cmd>' --ask-usd <your-price> \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
```

`run` and `register-hotkey` use the existing reference miner parser and functions.
The saved gateway and key are defaults. The saved key is bound to that gateway.
For another `--gateway`, supply `--token-env`, `--token-file` or `ORMAS_MINER_TOKEN`.
Gateway URLs use HTTPS; HTTP is supported for `localhost`, `127.0.0.1` and `::1`.
An explicit key overrides the saved key. With an unusable saved file and no
`--gateway`, an explicit key uses `https://api.ormas.ai`.
`--token-file` reads a plain key file. The reference solve subprocess receives an
environment with `ORMAS_MINER_TOKEN` removed. All existing run flags remain available.
The equivalent source-checkout command is:

```bash
python neurons/miner.py --gateway https://api.ormas.ai \
  --token-env ORMAS_MINER_TOKEN --runner-id <assigned-id> --miner-id your-miner-name \
  --solve-command '<cmd>' --ask-usd <your-price> \
  --cell task:code --cell task:code/small --cell task:lang/python \
  --cell task:publication/github-artifact-v1 \
  --cell task:acceptance/operator-run-v3 --cell task:preflight/deferred-v1
```

Opted-in packet jobs supply their own repository, so omit `--repo-id` and
`--repo-url`. Both flags are required with `--bind-project`. On the legacy path,
`--repo-url` supplies the clone fallback when the job has no repository credential;
without a usable job repository or fallback, the job fails before cloning.

## Token and URL — never on argv

The library hardcodes neither. Resolve the token yourself from an env-var name or a file path — never as a command-line argument, which process lists expose (`ormas_subnet/client.py`, `load_token`):

```python
token = load_token(token_env="ORMAS_MINER_TOKEN")      # or token_path="~/.ormas/miner-token" (0600)
```

The example below reads the gateway URL from `ORMAS_API_URL` — the same pattern: your names, your environment.

## Legacy route: the credential arrives with the claim

This section covers legacy jobs. Bounded-packet (public-profile) jobs follow
[Public tasks](PUBLIC_TASKS.md): public repo jobs clone anonymously;
private repo jobs use per-job read credentials, and both publish through
the gateway.
For a legacy unbound job, register and poll; the claimed draft names the
repository and gives the skeleton its key:

1. `MinerSkeleton.register()` posts your registration; the gateway assigns your `runner_id`.
2. `MinerSkeleton.run_once()` polls `claim_task`. Idle is `204`. A `200` returns a `TaskLease` and a `TaskDraft`.
3. An unbound draft carries `repo_url` (the clone URL) and `repo_credential` (`{"kind": "ssh_deploy_key", "private_key": …, "fingerprint": …}`; `ormas_subnet/protocol.py`, `TaskDraft`).
4. `_clone_and_checkout` clones `draft.repo_url` into `workdir_root/<task_id>` under `_credential_git_env`, which writes the key to a `0600` file that exists only for the duration of the git call and is removed after. It then checks out `draft.base_commit`.
5. Your `solve(draft, workdir)` runs; the skeleton heartbeats the lease meanwhile.
6. The skeleton runs `draft.verify_command`, then `_publish` pushes `ormas/job/<task_id>` to `draft.repo_url` with the same key, again materialised only for that push.
7. `complete_task` posts the receipt, terminal, and capture. A third-party delivery settles on validator acceptance (`docs/protocol.md` §Lifecycle).

Validators get their own credential. When the project has a read key, the assignment a validator polls carries a `repo_credential` with `"scope": "read"`; `ValidatorDaemon._clone` clones with it through the same `_credential_git_env` helper and re-runs the client's tests (`ormas_subnet/validator.py`; `tests/test_validator_repo_credential.py`). Validators do not use your key, and no credential is part of the signed evidence digest (`canonical_evidence_fields`).

This path first ran live on 2026-09-14 against a repository the miner had never configured; `tests/test_skeleton_repo_credential.py` and `tests/test_validator_repo_credential.py` pin the behaviour.

### Run the task-validator component

The installed wheel includes `ormas-validator`; a source checkout is unnecessary:

```bash
ormas-validator --gateway https://api.ormas.ai \
  --token-file /private/path/validator-token \
  --private-key-file /private/path/validator-ed25519-key \
  --workdir-root /private/path/validator-work
```

Both files must be private to the service account. The decision key is separate
from a Bittensor chain hotkey. `--once` reviews at most one assignment and returns
3 when idle. The old `python neurons/validator.py` script delegates to this command.
Public task checks need a qualified nonroot Linux/amd64 OCI environment. Keep the
checker account, container authority, work directory and credentials separate from
the wallet-bearing weight submission service. A rootful Docker socket can access
host wallets and is not that separation.

Task checking and weight submission are responsibilities of the SN76 validator;
this command supplies the checking component. The combined public service installer
and chain identity onboarding remain separate release work. Miner operators do not
need to recruit their own checker. The gateway assigns qualified validator capacity
under the job's frozen [acceptance policy](PUBLIC_TASKS.md).

### What you receive per legacy job

- **`repo_url`** — the clone URL for the client's repository, on the draft. Credential-free by itself (`TaskDraft.repo_url`).
- **`repo_credential`** — an `ssh_deploy_key` for that repository, with `private_key` and `fingerprint`. It is served once, in the claim response, over your authenticated runner channel; the gateway does not re-serve it on any list or status route (`docs/protocol.md` §`POST /api/runner/v1/leases`). It is absent when a bound `repo_id` already covers the repository.
- **Where it lives on your host** — nowhere, except a `0600` file under a `tempfile.mkdtemp(prefix="ormas-job-key-")` directory for the duration of each `git clone` / `git push`, deleted in a `finally` block (`skeleton._credential_git_env`). The skeleton never logs it and never writes it anywhere else. Do not persist, copy, or reuse it yourself.
- **What it is for** — cloning the base commit and pushing `refs/heads/ormas/job/<task_id>`. Validators receive a separate read-scoped key; you never handle theirs.

Key rotation and revocation on the client's repository are gateway-side and are not described in this package; `docs/protocol.md` names a per-job, single-repo, read-scoped credential as the planned successor.

## Run the skeleton with the reference solver

Save as `miner.py`, export the env vars (`ORMAS_API_URL`, `ORMAS_MINER_TOKEN`, `ORMAS_REPO_URL`), then `python miner.py`. There is no `bind` call: the skeleton registers, polls, and clones whatever repository the draft names.

```python
import os
import sys
from pathlib import Path

from ormas_subnet import MinerConfig, MinerSkeleton, OrmasMinerClient, load_token
from ormas_subnet.reference_solver import shell_solver

client = OrmasMinerClient(
    # Fail closed on a missing URL — a .get() default would silently send
    # your token to the production gateway when the env var is not exported.
    base_url=os.environ["ORMAS_API_URL"],
    token=load_token(token_env="ORMAS_MINER_TOKEN"),
)
config = MinerConfig(
    # Empty on the first run — the gateway assigns runr_<12hex> and register()
    # adopts it into config.runner_id. The library does NOT print it; the
    # print() below does. Save it (export ORMAS_RUNNER_ID) and it is reused
    # here on every later run; a self-chosen id is refused 404.
    runner_id=os.environ.get("ORMAS_RUNNER_ID", ""),
    miner_id="your-miner-name",  # optional public identity
    runner_version="0.1.0",
    platform="linux",
    capacity=1,
    ask_usd=your_price_usd,  # Your positive firm price in USD.
    cells=(  # small-Python capabilities — see notes below
        "task:code", "task:code/small", "task:lang/python",
        "task:publication/github-artifact-v1", "task:acceptance/operator-run-v3",
        "task:preflight/deferred-v1",
    ),
    workdir_root=Path.home() / ".ormas" / "work",  # private — see notes below
    repo_id="my-repo",
    repo_url=os.environ["ORMAS_REPO_URL"],  # fallback clone source only — see notes below
)
skeleton = MinerSkeleton(client, config, shell_solver)
skeleton.register()
print(f"runner_id={skeleton.config.runner_id}", file=sys.stderr)  # keep this; pass it next time
skeleton.run_forever()
```

On the second and later starts: `export ORMAS_RUNNER_ID=runr_…` (the value printed above) before
launching, and the same example reuses it. The CLI (`python -m neurons.miner`) already prints
`runner_id=<assigned>` to stderr on every start and takes `--runner-id` on later runs.

### Enable per-job offers

Configure `offer_fn` on `MinerConfig` to receive each privacy-safe queue entry
(`job_id`, `created_at`, `envelope`). Return a wire offer or `None` to decline:

```python
def offer(entry):
    return {"job_id": entry["job_id"], "kind": "limit",
            "estimate_usd": 0.80, "limit_usd": 1.00}

config.offer_fn = offer
```

The fixed amounts above are a made-up wiring example. Both numbers are required,
with `0 < estimate_usd <= limit_usd`. The estimate is your expected charge: the
expected cost of your usual recovery chain plus margin. The limit is your hard
ceiling: the worst-case chain. If you price with one number, send it as both. A firm offer instead
returns `{"job_id": entry["job_id"], "kind": "firm", "price_usd": 1.00}`.

Set `config.settle_fn` to your callable `(lease, result) -> float`, using actual
metered cost of all attempts plus your margin. It must be deterministic and must
not raise. A raising hook never reprices the delivery. On the public (bounded-packet) path the published work is held for recovery, no completion is sent, and every later poll re-raises until the hook returns a valid price; only a task without a public packet completes as `failed`.
The skeleton caps it at the limit; unset, it settles at the limit. It calls this
only for a verified limit delivery. You bear any loss above the ceiling. Recovery
replays the frozen price.

Leaving both callbacks unset preserves legacy firm `ask_usd` claims. With offers
enabled, the skeleton lists the queue before claiming. It falls back to a legacy
`ask_usd` claim only on a queue 404 with no `error.type`, indicating an older
gateway without the route, and remembers that for the process. A 404 carrying
`error.type == "not_found_error"` is raised to the operator: it can mean an unknown
runner, or no priced binding and no eligible project. `claim_task` validates
`offers` locally and raises `ValueError` before sending a malformed offer.

The live gateway collects firm and limit offers in a window and defaults to `lowest_expected_total_cost`, using price, settlement history and delivery performance. Buyers may set `award_policy` fields `policy`, `ack_by_s`, `window_s` and `fallback`. Miner-targeting fields `only_miners`, `prefer_miners`, `qualification` and `prefer_affiliation` are operator-only. Automatic selection may award after eligible miners respond or at the acknowledgement deadline (`ack_by_s`, 60 seconds by default). See [Offer ranking](protocol.md#offer-ranking).

`ask_usd` is live since `gateway-2026.09.11`; the queue route, offers and limit
settlement are live since `gateway-2026.10.03`. Against an older gateway the queue
returns 404 without `error.type`, and the skeleton falls back to `ask_usd`. A `paid`
receipt on `api.ormas.ai` today reflects one operator-run validator. See
[Protocol](protocol.md) for fields and settlement errors.

### Offer-window bidding versus legacy claims

The skeleton has three claim modes. Offer-window bidding is the current flow; the
other two are kept for older gateways and existing setups.

- **Offer window** (`--offer-window`, or `MinerConfig.offer_window=True`; off by
  default). The miner lists the queue and posts a bid for each job it wants:
  `offer_fn(entry)` supplies firm or limit terms, or, without a hook, a positive
  `ask_usd` becomes a static firm bid. A miner with neither is refused. The
  gateway returns a `bid_id` and `window_closes_at`, and the skeleton saves each bid
  and its terms in the recovery state under `workdir_root`. Bids are not leases. The
  gateway ranks them and awards the job after eligible miners answer, at the
  acknowledgement deadline, or when the window closes. The miner picks up its award
  with an empty-offer claim, `claim_task(runner_id, offers=[])`, and the lease
  carries the awarded terms. Do not set your own bidding deadlines; use the returned
  `window_closes_at` and the gateway's bid statuses. A miner with saved bids refuses
  the queue-404 fallback so it cannot lose track of its own award.
- **Per-job offers without a window** (`offer_fn` set, `offer_window` off). The
  miner lists the queue and sends its offers in the claim:
  `claim_task(runner_id, offers=[...])`.
- **Legacy firm claim** (`claim_task(runner_id, ask_usd=...)`). With no `offer_fn`
  and no `--offer-window`, every poll sends a claim carrying the one standing firm
  price from `--ask-usd`/`MinerConfig.ask_usd`, and the gateway answers with a lease
  or nothing. The miner never sees the queue, there is no bid to track, and the job
  settles at exactly that firm price. The other two modes also fall back to this
  claim when the queue returns 404 without `error.type` (a gateway without the
  queue route).

Four fields a newcomer cannot guess:

- **`cells`** — the capabilities your miner serves, as **task-type cells**. Doctor
  requires `task:code`, at least one of `task:code/small`, `task:code/medium`,
  `task:code/large` (the packet's turn budget: 12 / 24 / 40 turns), `task:lang/python`,
  `task:publication/github-artifact-v1`, `task:acceptance/operator-run-v3` and
  `task:preflight/deferred-v1`. Add `task:lang/<language>` for other supported languages
  (for example `task:lang/typescript`). `task:code` alone is insufficient for these
  checks. A legacy job leases when any one of your cells matches a job cell. Public-profile
  jobs require every required cell and exact environment qualification. The gateway
  derives cells from the work packet. The older
  `outcomes-…` strings are the operator's own model-bound cells; they are not yours to
  register and, since gateway `2026.09.12`+1, a third-party miner registering only those never
  leases work. Registration accepts any string; a cell no queued job carries simply never leases.
- **`workdir_root`** — client clones land here, one directory per `task_id`; keep it private and persistent (`mkdir -p -m 700 ~/.ormas/work`). Public-profile jobs retain their checkout and journal for recovery after a crash. The legacy route retains its fresh-checkout behavior. Do not delete a public-profile recovery directory to force a new claim.
- **`repo_url`** — the CLI flag is optional unless `--bind-project` is given; library callers pass `repo_url=""` when no fallback is needed. Packet jobs always use `draft.repo_url`. On the legacy credential path it is only the fallback: `_clone_and_checkout` clones `draft.repo_url` whenever the draft carries a `repo_credential` and a non-empty `repo_url`, and clones `config.repo_url` only when it does not. If supplied, point it at a repository you actually hold, or at the bound repository if you use the fallback below. A legacy job with neither a usable job repository credential nor a configured fallback fails with an error naming `--repo-url`, before invoking Git.
- **`repo_id`** — the CLI flag is optional unless `--bind-project` is given; library callers pass `repo_id=""` when unbound; it is the id sent in a bind request (`RepoRegistration.repo_id`). On the credential path the draft's own `repo_id` describes the job, and this field is not used to choose the clone source.

The reference solver runs `true` — a no-op that commits an empty result. It exists so the loop runs end to end with no model call, and against a task whose verify expects a change it completes with `failed`, which is the honest outcome of doing nothing.

The same loop is available as `ormas-miner run --runner-id <assigned-id>` with the `--miner-id`, repeated `--cell` and `--solve-command` flags from [Run](#run). It uses your saved credentials or an explicit `--token-env` / `--token-file`, and prints the assigned `runner_id=…` on stderr after registration. The equivalent source-checkout form is `python neurons/miner.py --gateway … --token-env ORMAS_MINER_TOKEN` followed by the same run flags.

## Fallback: bind a repository you already hold locally

Use this only when the operator has onboarded your miner against a specific project and you already have a clone URL your host can pull from and push to. `MinerSkeleton.bind(project_id=…, base_commit=…)` posts a `RepoRegistration` for `config.repo_id`; a draft for a bound repository then arrives **without** `repo_credential`, and the skeleton clones `config.repo_url` and pushes to `config.push_remote` (`"origin"` by default; `None` records a `local:` ref instead). Place the call between `register()` and `run_forever()` (export `ORMAS_PROJECT_ID` and `ORMAS_BASE_COMMIT`):

```python
skeleton.bind(
    project_id=os.environ["ORMAS_PROJECT_ID"],
    base_commit=os.environ["ORMAS_BASE_COMMIT"],
)
```

The CLI equivalent adds `--repo-id <id> --repo-url <url> --bind-project <project_id> --bind-base-commit <sha>` on `neurons/miner.py`. `tests/test_skeleton_repo_credential.py::test_no_credential_keeps_configured_clone_source` pins this behaviour.

One gateway rule applies to both legacy paths: a third-party claim leases only when the gateway has a validator count configured, because a third-party delivery settles on validator acceptance, never on the miner's own report (`docs/protocol.md` §Lifecycle; [`README.md`](../README.md) "What this is NOT" for the production state).

## Restart and completion recovery

Keep the same `workdir_root` across miner restarts. The public miner keeps a private
atomic journal there, bound to the gateway, runner, task, full lease and prepared
packet. It retains the accepted offer id, kind and ceiling.
Only one process may own that journal. A restart resolves retained work before it
claims another task; it never invokes the solver again for that retained lease.

The miner saves the bounded artifact before publication and the exact completion
request, including its settled price, before posting it. If the process dies at
either boundary, the normal miner loop resumes through the gateway's idempotent
endpoints. Replaying a saved completion sends the exact settled price and calls no
pricing callback. Recovery from the artifact stage reuses the saved result and
calls `settle_fn` again, which is why that hook must be deterministic.
Transient completion failures are also retried in-process within the lease budget.
A settling response keeps the completion pending. A terminal receipt acknowledges
it; an explicit lost lease retains a tombstone and releases the miner for new work.

If the process died before the artifact was saved, its provider outcome is unknown.
The miner reports an aborted result without another solver call or an invented
settlement receipt. Corrupt or unsafe recovery evidence refuses new work for
inspection. Retain the journal and checkout; deleting them loses recovery evidence.
Journal version 1 artifact/completion records predate immutable-path enforcement and
are held for operator reconciliation after upgrade; drain retained work before the
upgrade where possible. Version 1 claimed records can still close as interrupted,
without publishing a result.
The service manager must restart a stopped miner process: the SDK recovers work
when launched, but does not itself supervise or reboot the host.

Poll, heartbeat and lease cadences come from the gateway registration response.
Gateway errors surface as `OrmasGatewayError` with the gateway's error type and
message. Legacy jobs retain their existing completion behavior.

## Plug in your own `solve`

Your `solve` produces the result. Optional pricing callbacks set its offer and
limit settlement:

```python
from ormas_subnet.skeleton import SolveResult

def solve(draft, workdir):
    # draft.brief, draft.verify_command, draft.allowed_paths, draft.work_packet.
    # Edit inside workdir, stay inside allowed_paths, commit your work.
    return SolveResult(
        result_commit="<sha you committed>",
        changed_paths=("src/app.py",),
        prompt_tokens=123, completion_tokens=45,
        upstream_cost_usd=0.0021,
    )
```

Three rules the skeleton enforces with you:

- `result_commit` must already exist in the workdir — you commit; the skeleton branches and pushes for you.
- Report `None` for usage you do not know. Unknown cost crosses the wire as unknown — never a fabricated zero.
- The skeleton computes verification and scope; `SolveResult` has no `verified` field. Both routes run with no shell and a credential-free environment (`PATH`, scratch `HOME`, `LANG`, plus the packet's explicit `NAME=value` assignments). Bounded-packet (public-profile) jobs use a digest-pinned OCI image with `--network none`, `--cap-drop ALL`, `--read-only` and resource limits. Legacy verification runs direct argv. Scope comes from a real `git diff`.

## Where results and evidence go

- **The result** is `refs/heads/ormas/job/<task_id>` in the client's repository. Public-profile jobs upload a bounded committed-file artifact for the gateway to publish. Legacy jobs push with `repo_credential` or use the bound remote. `MinerConfig(push_remote=None)` records a `local:` ref on the bind fallback, for local dry runs.
- **The evidence** rides the complete call: commit sha, changed-path list, diff hash, verify exit code, your usage receipt. Source, diffs, prompts, and credentials never cross it — the wire rejects those fields outright; the list is in `docs/protocol.md`.

## Register your hotkey

Record your chain hotkey↔miner mapping on the gateway once, after onboarding. The gateway mints a one-time challenge; your `--sign-command` — your own program, holding your own key — reads the challenge bytes on stdin and prints the sr25519 signature hex on stdout; the CLI posts it for verification. The key (and the hotkey) never enter this package; with `bittensor` installed a signer is a couple of lines around `wallet.hotkey.sign(challenge_bytes).hex()`.

```bash
ormas-miner register-hotkey \
  --runner-id runr_0123456789ab --hotkey-ss58 <your-ss58> \
  --sign-command 'my-signer --hotkey my-hotkey'
```

The equivalent source-checkout command is `python neurons/miner.py register-hotkey`
with the same flags plus `--gateway https://api.ormas.ai --token-env ORMAS_MINER_TOKEN`.

Here `--runner-id` is the assigned `runr_<12hex>` id from your first registration — never a self-chosen one: the gateway refuses an id it has not issued to your token (404). The third-party skeleton registers with `runner_id=""` and adopts the assigned id automatically (see the example above).

The same call exists on the client as `client.register_hotkey(runner_id, hotkey_ss58=..., sign_fn=...)`; the wire contract (`hotkey/challenge` + `hotkey`, refusal codes) is in [`docs/protocol.md`](protocol.md). Without a verified hotkey mapping a miner earns no chain weight, however good its work (see [`docs/CONTRACT.md`](CONTRACT.md) "How you are scored").

## Smoke check

```bash
pip install -e . pytest
PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider tests
```

If that passes and `python miner.py` stays in the poll loop without an auth error, you are connected; the gateway returns `204` (idle) until work lands on a cell you serve.
