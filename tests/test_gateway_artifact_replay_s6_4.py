"""Wave 2 S6-4: Validator replay of gateway-held public artifacts."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from ormas_subnet import outcomes_support as support
from ormas_subnet import validator as module


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8").strip()


def _make_public_repo_and_artifact(tmp_path: Path):
    """Create a real local base repo + miner candidate commit + raw public artifact.

    The origin repo only has ``base_commit`` — ``result_commit`` is NEVER pushed
    to ``origin_repo``, proving validator replay reconstructs the commit solely
    from the downloaded ``application/vnd.ormas.public-artifact.v1`` bytes.
    """
    origin_repo = tmp_path / "origin"
    origin_repo.mkdir()
    (origin_repo / "package.json").write_text(
        json.dumps({"name": "replay-fixture", "version": "1.0.0", "private": True}),
        encoding="utf-8",
    )
    (origin_repo / "package-lock.json").write_text(
        json.dumps({
            "name": "replay-fixture",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {"": {"name": "replay-fixture", "version": "1.0.0"}},
        }),
        encoding="utf-8",
    )
    (origin_repo / "value.test.cjs").write_text("require('node:test')('value',()=>{});\n", encoding="utf-8")
    (origin_repo / "src").mkdir()
    (origin_repo / "src" / "cli.cjs").write_text("module.exports = () => 1;\n", encoding="utf-8")
    (origin_repo / "src" / "obsolete.cjs").write_text("module.exports = () => 0;\n", encoding="utf-8")

    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "base"]):
        support.public_git(
            ["-c", "user.name=Ormas tests", "-c", "user.email=tests@ormas.invalid", *args],
            cwd=origin_repo,
        )
    base_commit = _git(origin_repo, "rev-parse", "HEAD")

    original_cmd = "node --test value.test.cjs"
    environment, config, _ = support.prepare_environment(
        {
            "profile_id": "linux-node-test-v1",
            "lock_paths": ["package-lock.json", "package.json"],
            "languages": ["javascript"],
        },
        cwd=str(origin_repo),
        command=original_cmd,
        timeout_s=30,
    )
    command = support.effective_command(config)
    command_sha = hashlib.sha256(command.encode()).hexdigest()
    requirements = support.execution_requirements(
        environment,
        config,
        languages=["javascript"],
        command_digest="sha256:" + command_sha,
    )
    contract = {
        "schema_version": "outcomes.validation-contract.v2",
        "work_packet_sha256": "f" * 64,
        "execution_environment": environment,
        "execution_requirements": requirements,
        "verifier_profile": {
            "schema_version": "outcomes.verifier-profile.v1",
            "profile_id": "external-driver-v1",
            "original_command": original_cmd,
            "generated_command_sha256": command_sha,
            "timeout_s": 30.0,
            "max_files": config["limits"]["max_files"],
            "max_bytes": config["limits"]["max_bytes"],
            "execution_mode": "oci-v1",
            "assertion_failure_exit_code": 86,
        },
        "verify_base": {
            "schema_version": "outcomes.base-preflight.v2",
            "source": "packet",
            "outcome": "assertion_failed",
            "verifier_digest": requirements["verifier_digest"],
            "environment_digest": requirements["environment_digest"],
            "base_sha": base_commit,
        },
    }
    packet = {
        "execution_environment": environment,
        "execution_requirements": requirements,
        "verifier_profile": contract["verifier_profile"],
        "verify_base": contract["verify_base"],
        "verification_command": command,
        "task_features": {"languages": requirements["languages"]},
        "execution_policy": {
            "repo_base_sha": base_commit,
            "allowed_paths": ["src/"],
            "immutable_paths": ["package.json", "package-lock.json", "value.test.cjs"],
        },
    }

    # Build a miner candidate commit in a separate clone (never pushed back to origin_repo).
    miner_work = tmp_path / "miner_work"
    subprocess.run(["git", "clone", "-q", str(origin_repo), str(miner_work)], check=True)
    (miner_work / "src" / "cli.cjs").write_text("module.exports = () => 42;\n", encoding="utf-8")
    exec_script = miner_work / "src" / "run.sh"
    exec_script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    exec_script.chmod(0o755)
    (miner_work / "src" / "obsolete.cjs").unlink()
    for args in (["add", "-A"], ["commit", "-q", "-m", "miner candidate"]):
        support.public_git(
            ["-c", "user.name=Miner", "-c", "user.email=miner@ormas.invalid", *args],
            cwd=miner_work,
        )
    miner_commit = _git(miner_work, "rev-parse", "HEAD")

    buf = io.BytesIO()
    _length, artifact_sha256, tree_sha = support.build_public_artifact(packet, miner_work, miner_commit, buf)
    artifact_bytes = buf.getvalue()

    job_id = "job_s6_4_replay"
    commit_timestamp = 1764374400
    result_commit = support.public_artifact_candidate_commit_sha(
        job_id=job_id,
        commit_timestamp=commit_timestamp,
        base_commit=base_commit,
        tree_sha=tree_sha,
    )

    fields = module.canonical_evidence_fields(
        job_id=job_id,
        miner_id="miner:public",
        base_commit=base_commit,
        result_commit=result_commit,
        repo_url="https://github.com/example/public.git",
        verify_command=command,
        allowed_paths=["src/"],
        immutable_paths=["package.json", "package-lock.json", "value.test.cjs"],
        execution_contract=contract,
    )
    assignment = {
        "assignment_id": "asgn_s6_4_replay",
        **fields,
        "evidence_digest_sha256": module.evidence_digest_hex(fields),
        "repo_credential": None,
        "delivery_mode": "gateway_artifact",
        "artifact_sha256": artifact_sha256,
        "artifact_tree_sha": tree_sha,
        "artifact_commit_timestamp": commit_timestamp,
    }
    return SimpleNamespace(
        origin_repo=origin_repo,
        base_commit=base_commit,
        result_commit=result_commit,
        tree_sha=tree_sha,
        artifact_sha256=artifact_sha256,
        artifact_bytes=artifact_bytes,
        commit_timestamp=commit_timestamp,
        job_id=job_id,
        packet=packet,
        assignment=assignment,
    )


def _patch_local_public_clone(monkeypatch: pytest.MonkeyPatch, origin_repo: Path) -> None:
    real_public_git = support.public_git

    def _local_public_git(args, *, cwd, index_file=None, timeout_s=120, input_bytes=None, extra_env=None):
        if args and args[0] == "clone":
            target = args[-1]
            subprocess.run(["git", "clone", "-q", "--no-checkout", str(origin_repo), target], check=True)
            return b""
        return real_public_git(
            args,
            cwd=cwd,
            index_file=index_file,
            timeout_s=timeout_s,
            input_bytes=input_bytes,
            extra_env=extra_env,
        )

    monkeypatch.setattr(support, "public_git", _local_public_git)


def test_materialize_public_artifact_commit_replays_upsert_exec_and_delete(tmp_path):
    fx = _make_public_repo_and_artifact(tmp_path)
    workdir = tmp_path / "validator_clone"
    subprocess.run(["git", "clone", "-q", "--no-checkout", str(fx.origin_repo), str(workdir)], check=True)

    # Confirm origin_repo does not contain result_commit before replay.
    check = subprocess.run(
        ["git", "cat-file", "-e", f"{fx.result_commit}^{{commit}}"],
        cwd=workdir,
        capture_output=True,
    )
    assert check.returncode != 0

    materialized = support.materialize_public_artifact_commit(
        packet=fx.packet,
        workdir=workdir,
        artifact_bytes=fx.artifact_bytes,
        expected_artifact_sha256=fx.artifact_sha256,
        expected_tree_sha=fx.tree_sha,
        expected_result_commit=fx.result_commit,
        job_id=fx.job_id,
        commit_timestamp=fx.commit_timestamp,
    )
    assert materialized == fx.result_commit
    assert _git(workdir, "rev-parse", "refs/ormas/result") == fx.result_commit
    assert _git(workdir, "rev-parse", f"{fx.result_commit}^{{tree}}") == fx.tree_sha
    assert _git(workdir, "rev-parse", f"{fx.result_commit}^") == fx.base_commit

    diff_paths = _git(workdir, "diff", "--name-only", "--no-renames", fx.base_commit, fx.result_commit).splitlines()
    assert diff_paths == ["src/cli.cjs", "src/obsolete.cjs", "src/run.sh"]

    subprocess.run(["git", "checkout", "-q", fx.result_commit], cwd=workdir, check=True)
    assert (workdir / "src" / "cli.cjs").read_text(encoding="utf-8") == "module.exports = () => 42;\n"
    assert not (workdir / "src" / "obsolete.cjs").exists()
    assert (workdir / "src" / "run.sh").read_text(encoding="utf-8") == "#!/bin/sh\necho ok\n"
    assert bool((workdir / "src" / "run.sh").stat().st_mode & stat.S_IXUSR)


def test_materialize_public_artifact_commit_fails_closed_on_tampering(tmp_path):
    fx = _make_public_repo_and_artifact(tmp_path)
    workdir = tmp_path / "validator_clone"
    subprocess.run(["git", "clone", "-q", "--no-checkout", str(fx.origin_repo), str(workdir)], check=True)

    # 1. Tampered artifact bytes fail SHA-256 check.
    with pytest.raises(ValueError, match="public_artifact_hash_mismatch"):
        support.materialize_public_artifact_commit(
            packet=fx.packet,
            workdir=workdir,
            artifact_bytes=fx.artifact_bytes[:-1] + b"X",
            expected_artifact_sha256=fx.artifact_sha256,
            expected_tree_sha=fx.tree_sha,
            expected_result_commit=fx.result_commit,
            job_id=fx.job_id,
            commit_timestamp=fx.commit_timestamp,
        )

    # 2. Trailing garbage bytes fail length check even with matching SHA-256.
    padded = fx.artifact_bytes + b"extra"
    with pytest.raises(ValueError, match="public_artifact_length_invalid"):
        support.materialize_public_artifact_commit(
            packet=fx.packet,
            workdir=workdir,
            artifact_bytes=padded,
            expected_artifact_sha256=hashlib.sha256(padded).hexdigest(),
            expected_tree_sha=fx.tree_sha,
            expected_result_commit=fx.result_commit,
            job_id=fx.job_id,
            commit_timestamp=fx.commit_timestamp,
        )

    # 3. Mismatched commit timestamp fails binding before reading artifact.
    with pytest.raises(ValueError, match="public_artifact_binding_mismatch"):
        support.materialize_public_artifact_commit(
            packet=fx.packet,
            workdir=workdir,
            artifact_bytes=fx.artifact_bytes,
            expected_artifact_sha256=fx.artifact_sha256,
            expected_tree_sha=fx.tree_sha,
            expected_result_commit=fx.result_commit,
            job_id=fx.job_id,
            commit_timestamp=fx.commit_timestamp + 1,
        )

    # 4. Out-of-scope path in artifact fails closed.
    bad_header = json.dumps(
        {
            "schema_version": "ormas.public-artifact.v1",
            "base_commit": fx.base_commit,
            "tree_sha": fx.tree_sha,
            "files": [
                {
                    "path": "outside.js",
                    "op": "upsert",
                    "mode": "100644",
                    "byte_len": 2,
                    "sha256": hashlib.sha256(b"x\n").hexdigest(),
                }
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    bad_raw = len(bad_header).to_bytes(8, "big") + bad_header + b"x\n"
    with pytest.raises(ValueError, match="public_artifact_out_of_scope"):
        support.materialize_public_artifact_commit(
            packet=fx.packet,
            workdir=workdir,
            artifact_bytes=bad_raw,
            expected_artifact_sha256=hashlib.sha256(bad_raw).hexdigest(),
            expected_tree_sha=fx.tree_sha,
            expected_result_commit=fx.result_commit,
            job_id=fx.job_id,
            commit_timestamp=fx.commit_timestamp,
        )

    # 5. Delete of a non-existent base file fails closed.
    del_header = json.dumps(
        {
            "schema_version": "ormas.public-artifact.v1",
            "base_commit": fx.base_commit,
            "tree_sha": fx.tree_sha,
            "files": [
                {
                    "path": "src/does_not_exist.cjs",
                    "op": "delete",
                    "mode": None,
                    "byte_len": 0,
                    "sha256": None,
                }
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    del_raw = len(del_header).to_bytes(8, "big") + del_header
    with pytest.raises(ValueError, match="public_artifact_delete_missing"):
        support.materialize_public_artifact_commit(
            packet=fx.packet,
            workdir=workdir,
            artifact_bytes=del_raw,
            expected_artifact_sha256=hashlib.sha256(del_raw).hexdigest(),
            expected_tree_sha=fx.tree_sha,
            expected_result_commit=fx.result_commit,
            job_id=fx.job_id,
            commit_timestamp=fx.commit_timestamp,
        )


def test_validator_run_once_replays_gateway_artifact_and_accepts(tmp_path, monkeypatch):
    fx = _make_public_repo_and_artifact(tmp_path)
    _patch_local_public_clone(monkeypatch, fx.origin_repo)

    seen_phases: list[tuple[str, str]] = []

    def _fake_verify(command, *, cwd, **kwargs):
        assert command == fx.assignment["verify_command"]
        assert kwargs.get("trusted_public_python") is True
        cli_text = (Path(cwd) / "src" / "cli.cjs").read_text(encoding="utf-8")
        obsolete_exists = (Path(cwd) / "src" / "obsolete.cjs").exists()
        if "() => 1" in cli_text and obsolete_exists:
            seen_phases.append(("base", cli_text))
            return 86
        if "() => 42" in cli_text and not obsolete_exists and (Path(cwd) / "src" / "run.sh").exists():
            seen_phases.append(("result", cli_text))
            return 0
        return 1

    monkeypatch.setattr(module, "_run_verify_command", _fake_verify)

    posted: list[tuple[str, str, str]] = []
    artifact_fetches: list[str] = []

    class _FakeClient:
        def list_assignments(self):
            return [copy.deepcopy(fx.assignment)]

        def get_assignment_artifact(self, assignment_id: str) -> bytes:
            artifact_fetches.append(assignment_id)
            return fx.artifact_bytes

        def post_decision(self, assignment_id: str, *, decision: str, signature_hex: str):
            posted.append((assignment_id, decision, signature_hex))
            return {"ok": True}

    daemon = module.ValidatorDaemon(
        _FakeClient(),
        module.ValidatorConfig(tmp_path / "workdirs"),
        lambda digest: f"sig:{digest}",
    )
    assert daemon.run_once() is True
    assert artifact_fetches == ["asgn_s6_4_replay"]
    assert [phase for phase, _ in seen_phases] == ["base", "result"]
    assert posted == [("asgn_s6_4_replay", "accept", f"sig:{fx.assignment['evidence_digest_sha256']}")]


def test_validator_parallel_stages_replays_and_cleans_gateway_artifact(tmp_path, monkeypatch):
    fx = _make_public_repo_and_artifact(tmp_path)
    _patch_local_public_clone(monkeypatch, fx.origin_repo)

    def _fake_verify(_command, *, cwd, **_kwargs):
        cli_text = (Path(cwd) / "src" / "cli.cjs").read_text(encoding="utf-8")
        return 86 if "() => 1" in cli_text else (0 if "() => 42" in cli_text else 1)

    monkeypatch.setattr(module, "_run_verify_command", _fake_verify)

    class _FakeClient:
        def get_assignment_artifact(self, _assignment_id: str) -> bytes:
            return fx.artifact_bytes

    captured_payloads: list[dict] = []
    staged_paths_seen: list[Path] = []
    child_decisions: list[str | None] = []

    class _InlinePipeEnd:
        def __init__(self, box: list):
            self._box = box

        def send(self, msg):
            self._box.append(msg)

        def poll(self):
            return bool(self._box)

        def recv(self):
            return self._box.pop(0)

        def close(self):
            pass

    class _InlineProcess:
        def __init__(self, *, target, args, name, daemon):
            del name, daemon
            self._target = target
            self._args = args
            self._alive = False

        def start(self):
            send_conn, workdir_root, payload, review_fn = self._args
            captured_payloads.append(copy.deepcopy(payload))
            staged = Path(payload[module._GATEWAY_ARTIFACT_PATH_KEY])
            staged_paths_seen.append(staged)
            assert staged.exists()
            if os.name != "nt":
                assert (staged.stat().st_mode & 0o777) == 0o600
            decision = review_fn(workdir_root, payload)
            child_decisions.append(decision)
            if isinstance(decision, str):
                send_conn.send(decision)

        def is_alive(self):
            return self._alive

        def join(self, _timeout=None):
            pass

        def close(self):
            pass

    class _InlineCtx:
        def Pipe(self, duplex=False):
            del duplex
            box: list = []
            return _InlinePipeEnd(box), _InlinePipeEnd(box)

        def Process(self, **kwargs):
            return _InlineProcess(**kwargs)

    daemon = module.ValidatorDaemon(
        _FakeClient(),
        module.ValidatorConfig(tmp_path / "workdirs"),
        lambda digest: f"sig:{digest}",
    )
    in_flight: dict = {}
    pending: dict = {}
    posted: set = set()
    crashed: set = set()
    deferred: set = set()

    started = module._dispatch_reviews(
        daemon,
        _InlineCtx(),
        in_flight,
        pending,
        posted,
        crashed,
        deferred,
        [copy.deepcopy(fx.assignment)],
        slots=2,
    )
    assert started == 1
    assert child_decisions == ["accept"]
    assert staged_paths_seen and not staged_paths_seen[0].exists()

    reaped = module._reap_reviews(daemon, in_flight, pending, crashed, deferred, poll_interval_s=0.1)
    assert reaped is True
    assert "asgn_s6_4_replay" in pending
    assert pending["asgn_s6_4_replay"].decision == "accept"
    assert pending["asgn_s6_4_replay"].signature_hex == f"sig:{fx.assignment['evidence_digest_sha256']}"


def test_validator_parallel_records_error_on_tampered_artifact_without_spawning(tmp_path):
    fx = _make_public_repo_and_artifact(tmp_path)

    class _BadArtifactClient:
        def get_assignment_artifact(self, _assignment_id: str) -> bytes:
            return fx.artifact_bytes[:-1] + b"Z"

    class _ForbidCtx:
        def Pipe(self, **_kwargs):
            raise AssertionError("must not spawn child when downloaded artifact fails SHA-256")

        def Process(self, **_kwargs):
            raise AssertionError("must not spawn child when downloaded artifact fails SHA-256")

    daemon = module.ValidatorDaemon(
        _BadArtifactClient(),
        module.ValidatorConfig(tmp_path / "workdirs"),
        lambda digest: f"sig:{digest}",
    )
    in_flight: dict = {}
    pending: dict = {}
    started = module._dispatch_reviews(
        daemon,
        _ForbidCtx(),
        in_flight,
        pending,
        set(),
        set(),
        set(),
        [copy.deepcopy(fx.assignment)],
        slots=2,
    )
    assert started == 1
    assert not in_flight
    assert pending["asgn_s6_4_replay"].decision == "error"
    staging_dir = tmp_path / "workdirs" / module._GATEWAY_ARTIFACT_DIR
    assert not staging_dir.exists() or list(staging_dir.iterdir()) == []


@pytest.mark.parametrize(
    "mutator",
    [
        lambda a: a.__setitem__("delivery_mode", "unknown_mode"),
        lambda a: a.__setitem__("service_level", "protected"),
        lambda a: a.__setitem__("repo_credential", {"kind": "ssh_deploy_key"}),
        lambda a: a.__setitem__("artifact_sha256", "not-a-sha"),
        lambda a: a.__setitem__("artifact_tree_sha", "not-a-sha"),
        lambda a: a.__setitem__("artifact_commit_timestamp", -1),
        lambda a: a.__setitem__("artifact_commit_timestamp", a["artifact_commit_timestamp"] + 7),
    ],
)
def test_validator_preface_rejects_malformed_gateway_artifact_metadata(tmp_path, mutator):
    fx = _make_public_repo_and_artifact(tmp_path)
    bad = copy.deepcopy(fx.assignment)
    mutator(bad)
    daemon = module.ValidatorDaemon(
        None,  # type: ignore[arg-type]
        module.ValidatorConfig(tmp_path / "workdirs"),
        lambda digest: digest,
    )
    kind, digest = daemon._preface(bad)
    assert kind == "error"
    assert digest == fx.assignment["evidence_digest_sha256"]
