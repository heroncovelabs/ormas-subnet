# Changelog

## 0.0.10 (2027-01-01)

- **Active Graded verifier catalog (`sha256:4d4b4301...`):** Raised repository `source_max_bytes` from 128 MiB (`134217728`) to 512 MiB (`536870912`) across all OCI verifier profiles (`linux-python-pytest-v1`, `linux-python-pytest-311-v1`, `linux-node-test-v1`, `linux-node-pnpm-test-v1`, `linux-go-test-v1`, `linux-cargo-test-v1`). Updated the active Graded support catalog to `sha256:4d4b4301fda4a428412be3aef4a214a77e77036ff53c73b70a83cb0d34074761` (compiler `4ef4ea603b8585de...`) and the legacy standard catalog to `sha256:8b80cc137ca97a8fc0118c011906d3afe00b64cb8dc2ba6cefe77c9c35fbdead` (compiler `cbd698f3e42f1809...`).
- **Archived prior Graded catalog (`sha256:7148cdbb...`):** Archived the `2026-12-27.1` Graded catalog (`sha256:7148cdbb84e01d5f9d347669580cb68d898506d7ee4ef4c217e9929d2fe8057f`) and verifier runtime (`324c8f8c5601c8d5`) in `outcomes_support_history/` so in-flight jobs and frozen packets continue validating cleanly.
- **Upgrade (public-repo miners):** Drain active leases and awards, run `pip install --upgrade git+https://github.com/heroncovelabs/ormas-subnet@v0.0.10` (or re-run `curl -fsSL https://ormas.ai/install.sh | bash`), restart the runner so self-serve qualification runs against `sha256:4d4b4301...`, and verify with `ormas-miner doctor`. Private-repo host kit pin (`nitro-host-kit-0.0.19.4-b604c8740b00`) is unchanged in this release.

## 0.0.9 (2026-12-28)

- **Non-fatal informational progress heartbeats (`skeleton.py`):** Informational `renew=False` progress heartbeats (such as `state="verifying"` right before verification/publication) now perform one bounded short retry on transient HTTP `429/500/502/503/504` or transport/network errors (`httpx.RequestError`, `OSError`) and log a warning rather than aborting an otherwise passing solve.
- **Fail-closed safety preserved:** Dead-lease / authorization refusals (`409` `lease_lost`, `404`, `410`, `401`, `403`, including raw `httpx.HTTPStatusError` on both initial and retry attempts) and all `renew=True` lease renewals remain strictly fail-closed.
- **Active verifier catalog unchanged:** `sha256:7148cdbb84e01d5f9d347669580cb68d898506d7ee4ef4c217e9929d2fe8057f` (no requalification required for runners already on `v0.0.8`).

## 0.0.8 — 2026-12-27

- Added Go `proxy.golang.org` 302 redirect allowlist (`storage.googleapis.com` /
  `proxy-golang-org-prod`) to the OCI verifier runtime so `linux-go-test-v1`
  dependency fetches succeed cleanly under strict egress filtering. Updated the
  active Graded support catalog to `sha256:7148cdbb84e01d5f9d347669580cb68d898506d7ee4ef4c217e9929d2fe8057f`
  (compiler `324c8f8c47a7484f...`) and standard catalog to `sha256:3e3a0e2075caf5f7d5def38596a3c3b8451b0ae2e53bc2d96d3b7052ea24be4e`.
- Archived the `2026-12-14.1` Graded catalog (`sha256:898d33279fc72c37ef1533d91e048405234aa40243fcf445a6bd4b57085f53f4`),
  standard catalog (`sha256:d6a6c3461e9f...`), and Graded verifier runtime
  (`847eb788e80fd5ba`) so existing qualifications and in-flight jobs continue
  uninterrupted.
- Upgrade: drain running leases and awards, run
  `pip install --upgrade git+https://github.com/heroncovelabs/ormas-subnet@v0.0.8`
  (or re-run `curl -fsSL https://ormas.ai/install.sh | bash`), restart the
  runner, and verify with `ormas-miner doctor`.

## 0.0.7 — 2026-12-06

- Isolated Node.js Graded candidate helper scripts into a dedicated read-only
  `node_helpers` mount (`0755`/`0644`) so rootless Docker validators and runners
  execute `linux-node-test-v1` (and other Node Graded profiles) without exposing
  host group 0 or acceptance helpers to the candidate container. Updated the
  active Graded catalog to `sha256:285e3656c19c481f577374c7df86f16d03d1398a3d60ec5e82983a84b3c26f75`
  (compiler `5ab81d70cf2ee7b4410208a90174817d34553e45cbf6dacf3a1590a5e22e2596`).
- Archived the `2026-12-04.1` Graded catalog (`sha256:72273ad28035c86b0c318bc9c192c02dd0cd632c78500ac5cf0d3de6a80c2cb4`)
  and compiler (`cd0f811494e2a455...`) alongside `2026-11-16` so existing Python
  qualifications and frozen packets continue running uninterrupted — miners on
  `0.0.6` serving Python only do not need an immediate upgrade.
- Honored gateway `Retry-After` / HTTP 429 poll backoff in the thin client and
  reduced idle poll pressure in the reference runner skeleton.
- Updated the admitted measured Nitro Private miner manifest (`image_digest`
  `748f62f34a772bd979f38f5063da6b3e8bba4cca2a0041818d1c4970185d0734`).
- Upgrade (for Node Graded profiles and poll backoff): drain running leases and
  awards, re-run `curl -fsSL https://ormas.ai/install.sh | bash` (or
  `pip install --upgrade git+https://github.com/heroncovelabs/ormas-subnet@v0.0.7`),
  restart the runner, and verify with `ormas-miner doctor`.

## 0.0.6 — 2026-12-05

- Added the `2026-12-04.1` support catalog, including the Node.js `22.23.2` /
  `npm 10.9.8` `linux-node-test-v1` profile alongside Python (`linux-python-pytest-v1`
  and `linux-python-pytest-git-v1`) on Graded catalog digest
  `sha256:72273ad28035c86b0c318bc9c192c02dd0cd632c78500ac5cf0d3de6a80c2cb4`.
- Preserved dual-compiler compatibility for frozen Python Graded packets built
  against the previous `2026-11-16` catalog (`sha256:2b872a78f6e2...`).
- Updated the admitted measured Nitro Protected miner manifest to
  `aaff8b8b7a5ec634ebe9b14aa6179506e0700920456a903e24fc1c002b573aea`.
- Upgrade as for 0.0.5: drain running leases and awards on the old build, back up
  state, then re-register (`ormas-miner register ...`) and run `ormas-miner doctor`
  to qualify on the `2026-12-04.1` profiles.

## 0.0.5 — 2026-11-30

- Miners publish results through gateway-backed `gateway_artifact` delivery, and
  validators replay delivered commits locally before running verification.
- Hardened repository, verifier, and SSH boundaries: trusted executable and
  interpreter resolution, escaping workspace symlink and hardlink checks,
  `gitattributes` and `file`/`ext` protocol guards, and clean group teardown in
  isolated git calls.
- Graded completion payloads include the held artifact digest, and Protected
  miner shells bind execution to opt-in claim authority with two-route
  protected inference relay support.
- Updated the admitted measured Nitro Protected miner manifest to
  `7a2724ffb2a2c198b79d1af909914410bfea01135b72aea1f62aa4f610bb676b`.
- Resolved the test-suite Ruff lint errors deferred from 0.0.4.
- Upgrade as for 0.0.4: drain running leases and awards on the old build, back up
  state, then register again and run `ormas-miner doctor`.

## 0.0.4 — 2026-11-15

- The reference miner answers Graded rounds, including offer-window awards, and
  keeps claiming after a refused reply. Revision jobs carry their round lineage
  and are claimed under the parent's frozen bid.
- Refused or mismatched award leases are journaled and survive a restart.
- Verified Git catalogs and their compiler identities are included. The active
  compiler set adds `5bc3da22728e0e7cd0c7b447194b36f77e273310f1c2ce822e4d1ce07348b4ac`;
  revoked compilers stay refused.
- Verifier containers run with umask 022. An opt-in local package cache
  (`ORMAS_VERIFIER_PACKAGE_CACHE`) reuses locked wheels; unset keeps the old behaviour.
- Patch-scope checks refuse secret paths in root-covering scopes, and raw artifact
  paths validate without private modules, so the package runs standalone.
- Idle TLS channels persist across normal polls.
- Upgrade as for 0.0.2: drain running leases and awards on the old build, back up
  state, then register again and run `ormas-miner doctor`.

## 0.0.2 — 2026-10-14

- Accept frozen packets on the deployed `2026-10-14.4` catalog
  (`sha256:ff7c1e51b36c54f8aa8b63d2b9b6ea91c4d1587ee39bc31575b7763ffbf40367`)
  only with its draining verifier compiler
  (`214eadfb183270c187f0dba07ad16123ea402a90dcd2e13d883b906d2060db1c`).
  This older embedded verifier predates trusted-tool hardening. The allowance
  matches the gateway's draining policy but is scoped to the exact pair.
- Keep the public `.4` catalog (`sha256:398f6c9f…`, compiler `2ba99054…`) as the
  default. Revision labels alone do not identify a catalog. Revoked compilers,
  including `6208cd15…`, and revoked acceptance drivers remain refused.
- Before restarting on this version, finish running leases and confirm delivery,
  complete or let outstanding awards lapse, and resolve recovery-pending work on
  the old build. Keep polling while draining. Queued jobs with no offer from your
  miner need no migration. Back up state; do not delete unresolved recovery records.
  After upgrading, register again and run `ormas-miner doctor` as described in the
  [install guide](docs/INSTALL.md#log-in-register-then-check-the-host). Registration
  requests qualification from the gateway; doctor alone does not prove it. Check
  your qualification status before resuming offers. This release adds no future catalogs.
