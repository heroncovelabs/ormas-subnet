# Changelog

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
