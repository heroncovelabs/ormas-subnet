"""Wave 2 S6-3: Public SDK miner delivery for `delivery_mode="gateway_artifact"`."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from ormas_subnet._recovery import PublicRecovery, RecoveryRequired
from ormas_subnet.protocol import TaskDraft, TaskLease
from ormas_subnet.skeleton import GitError, MinerConfig, MinerSkeleton, SolveResult


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True
    ).stdout.decode().strip()


def _repo(tmp_path: Path) -> tuple[Path, str, str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    (repo / "value.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "value.txt")
    _git(repo, "commit", "--quiet", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "value.txt").write_text("candidate\n", encoding="utf-8")
    _git(repo, "add", "value.txt")
    _git(repo, "commit", "--quiet", "-m", "candidate")
    candidate = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", candidate + "^{tree}")
    return repo, base, candidate, tree


def _skeleton(tmp_path: Path, client) -> MinerSkeleton:
    config = MinerConfig(
        runner_id="miner-public",
        runner_version="test",
        platform="linux",
        capacity=1,
        cells=("task:lang/python",),
        workdir_root=tmp_path / "work",
        repo_id="repo-public",
        repo_url="https://github.com/acme/demo.git",
    )
    return MinerSkeleton(client, config, lambda *_args: pytest.fail("solver called"))


def _sample_draft_wire(*, delivery_mode: str | None = None) -> dict:
    wire = {
        "schema_version": "ormas-runner-v1",
        "task_id": "task-artifact-1",
        "runner_id": "miner-public",
        "repo_id": "repo-public",
        "repo_url": "https://github.com/acme/demo.git",
        "base_commit": "a" * 40,
        "brief": "Fix value",
        "verify_command": "pytest -q",
        "allowed_paths": ["value.txt"],
        "budget_usd": 0.5,
        "work_packet": {"execution_requirements": {"repository_visibility": "public"}},
        "work_packet_sha256": "b" * 64,
        "attempt": 1,
        "parent_job_id": "",
        "repair_findings": [],
    }
    if delivery_mode is not None:
        wire["delivery_mode"] = delivery_mode
    return wire


def test_task_draft_delivery_mode_wire_roundtrip_and_validation():
    default_draft = TaskDraft.from_wire(_sample_draft_wire())
    assert default_draft.delivery_mode is None
    assert "delivery_mode" not in default_draft.to_wire()

    for mode in ("github_branch", "gateway_artifact"):
        draft = TaskDraft.from_wire(_sample_draft_wire(delivery_mode=mode))
        assert draft.delivery_mode == mode
        wire = draft.to_wire()
        assert wire["delivery_mode"] == mode
        assert TaskDraft.from_wire(wire).delivery_mode == mode

    with pytest.raises(ValueError, match="delivery_mode"):
        TaskDraft.from_wire(_sample_draft_wire(delivery_mode="invalid_mode"))


def test_publish_public_gateway_artifact_accepts_artifact_ref_without_git_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo, base, candidate, tree = _repo(tmp_path)
    digest = "d" * 64
    commit = "c" * 40

    class _Client:
        def __init__(self) -> None:
            self.heartbeats = 0
            self.publishes = 0

        def heartbeat_task(self, task_id, runner_id, lease_token, *, renew):
            assert renew is True
            self.heartbeats += 1

        def publish_result(self, task_id, runner_id, lease_token, *, source, length):
            assert source.read() == b"artifact-bytes"
            assert length == len(b"artifact-bytes")
            self.publishes += 1
            return {
                "result_ref": f"ormas-artifact:{digest}",
                "result_commit": commit,
                "artifact_sha256": digest,
                "tree_sha": tree,
            }

    client = _Client()
    miner = _skeleton(tmp_path, client)
    draft = TaskDraft.from_wire(
        {
            **_sample_draft_wire(delivery_mode="gateway_artifact"),
            "base_commit": base,
        }
    )
    lease = SimpleNamespace(lease_id="lease-art")

    def build_artifact(_draft, _workdir, _result, target):
        target.write(b"artifact-bytes")
        target.seek(0)
        return len(b"artifact-bytes"), digest, tree

    def forbid_public_git(*_args, **_kwargs):
        raise AssertionError("gateway_artifact must not invoke _public_git fetch or rev-list")

    monkeypatch.setattr("ormas_subnet.skeleton._build_public_artifact", build_artifact)
    monkeypatch.setattr("ormas_subnet.skeleton._public_git", forbid_public_git)

    ref, res = miner._publish_public(
        lease, draft, repo, SolveResult(candidate), capture={"scope_ok": True}
    )
    assert ref == f"ormas-artifact:{digest}"
    assert res.result_commit == commit
    assert client.heartbeats == 1
    assert client.publishes == 1


@pytest.mark.parametrize(
    ("draft_mode", "returned_ref", "visibility"),
    [
        ("gateway_artifact", "refs/heads/ormas/job/task-artifact-1", "public"),
        ("github_branch", "ormas-artifact:" + "d" * 64, "public"),
        (None, "ormas-artifact:" + "d" * 64, "public"),
        ("gateway_artifact", "ormas-artifact:" + "e" * 64, "public"),
        ("gateway_artifact", "ormas-artifact:" + "d" * 64, "private"),
    ],
)
def test_publish_public_rejects_cross_mode_and_visibility_mismatches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    draft_mode: str | None,
    returned_ref: str,
    visibility: str,
):
    repo, base, candidate, tree = _repo(tmp_path)
    digest = "d" * 64
    commit = "c" * 40

    uploads = 0

    class _Client:
        def heartbeat_task(self, *_args, **_kwargs):
            return {"ok": True}

        def publish_result(self, *_args, **_kwargs):
            nonlocal uploads
            uploads += 1
            return {
                "result_ref": returned_ref,
                "result_commit": commit,
                "artifact_sha256": digest,
                "tree_sha": tree,
            }

    miner = _skeleton(tmp_path, _Client())
    draft = TaskDraft.from_wire(
        {
            **_sample_draft_wire(delivery_mode=draft_mode),
            "base_commit": base,
            "work_packet": {"execution_requirements": {"repository_visibility": visibility}},
        }
    )
    lease = SimpleNamespace(lease_id="lease-mismatch")

    def build_artifact(_draft, _workdir, _result, target):
        target.write(b"artifact-bytes")
        target.seek(0)
        return len(b"artifact-bytes"), digest, tree

    monkeypatch.setattr("ormas_subnet.skeleton._build_public_artifact", build_artifact)
    monkeypatch.setattr(
        "ormas_subnet.skeleton._public_git",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("unexpected git call")),
    )

    with pytest.raises(GitError):
        miner._publish_public(
            lease, draft, repo, SolveResult(candidate), capture={"scope_ok": True}
        )
    if draft_mode == "gateway_artifact" and visibility != "public":
        assert uploads == 0


def test_run_leased_task_refuses_gateway_artifact_without_public_packet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo, base, candidate, _tree = _repo(tmp_path)
    legacy_pushes: list[str] = []

    class _Client:
        def heartbeat_task(self, *_args, **_kwargs):
            return {"ok": True}

    miner = _skeleton(tmp_path, _Client())
    miner.solve_fn = lambda _draft, _workdir: SolveResult(candidate)
    monkeypatch.setattr(miner, "_clone_and_checkout", lambda _draft: repo)
    monkeypatch.setattr(miner, "_publish", lambda *a, **kw: legacy_pushes.append("pushed") or "refs/heads/bad")
    monkeypatch.setattr("ormas_subnet.skeleton._run_verify_command", lambda *_a, **_kw: 0)

    draft = TaskDraft.from_wire(
        {
            **_sample_draft_wire(delivery_mode="gateway_artifact"),
            "repo_url": str(repo),
            "base_commit": base,
            "work_packet": {"schema_version": "legacy"},
        }
    )
    lease = SimpleNamespace(
        lease_id="lease-no-pkt",
        now="2026-11-29T00:00:00Z",
        heartbeat_interval_s=3600,
    )
    with pytest.raises(GitError, match="gateway_artifact delivery requires public execution packet"):
        miner._run_leased_task(lease, draft, 0.0)
    assert legacy_pushes == []


def test_public_recovery_replays_gateway_artifact_without_workdir_or_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    payload = b"gateway-artifact-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    tree = "1" * 40
    commit = "2" * 40

    class _ReplayClient:
        base_url = "https://gateway.example.invalid"

        def __init__(self) -> None:
            self.published = 0
            self.completions: list[dict] = []

        def heartbeat_task(self, *_args, **_kwargs):
            return {"ok": True}

        def publish_result(self, task_id, runner_id, lease_token, *, source, length):
            assert source.read() == payload
            assert length == len(payload)
            self.published += 1
            return {
                "result_ref": f"ormas-artifact:{digest}",
                "result_commit": commit,
                "artifact_sha256": digest,
                "tree_sha": tree,
            }

        def complete_task(self, task_id, runner_id, lease_token, *, receipt, terminal, capture, **_kw):
            self.completions.append(
                {
                    "task_id": task_id,
                    "terminal": terminal.to_wire(),
                    "receipt": receipt.to_wire(),
                    "capture": dict(capture),
                }
            )
            return {"status": "done", "receipt": {"receipt_id": "rcpt_1"}}

    client = _ReplayClient()
    miner = _skeleton(tmp_path, client)
    store = PublicRecovery(
        miner.config.workdir_root,
        client.base_url,
        miner.config.runner_id,
    )
    miner._public_recovery = store
    lease = TaskLease(
        lease_id="lease-rec-1",
        task_id="task-artifact-1",
        now="2026-11-29T00:00:00Z",
        expires_at="2026-11-29T00:10:00Z",
        selected_cell="task:lang/python",
        provider_pin="unset",
        fallback_policy="unset",
        hold_ref="unset",
        outcome_price_usd=0.25,
    )
    draft = TaskDraft.from_wire(_sample_draft_wire(delivery_mode="gateway_artifact"))

    record = store.begin(lease, draft)
    assert record["delivery_mode"] == "gateway_artifact"
    store.checkpoint_artifact(
        lambda target: (target.write(payload), target.seek(0), (len(payload), digest, tree))[2],
        result={"result_commit": "3" * 40},
        capture={"status": "verified", "scope_ok": True, "file_count": 1, "changed_paths": ["value.txt"], "wall_s": 0.1},
    )
    # Intentionally never create the workdir checkout: artifact recovery on
    # gateway_artifact mode does not touch git or the local checkout.
    assert not (miner.config.workdir_root / draft.task_id).exists()

    monkeypatch.setattr(
        "ormas_subnet.skeleton._public_git",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("unexpected git call during recovery")),
    )

    pending = store.pending()
    assert pending is not None
    assert miner._recover_public(pending) is True
    assert client.published == 1
    assert len(client.completions) == 1
    assert client.completions[0]["terminal"]["result_ref"] == f"ormas-artifact:{digest}"
    assert client.completions[0]["terminal"]["result_commit"] == commit
    assert store.pending() is None


def test_public_recovery_rejects_corrupt_delivery_mode(tmp_path: Path):
    store = PublicRecovery(
        tmp_path / "work",
        "https://gateway.example.invalid",
        "miner-public",
    )
    bad = {
        "version": 2,
        "gateway": store.namespace,
        "runner_id": "miner-public",
        "task_id": "task-artifact-1",
        "lease_id": "lease-1",
        "packet_hash": "b" * 64,
        "base_commit": "a" * 40,
        "repo_url": "https://github.com/acme/demo.git",
        "work_packet": {"execution_requirements": {"repository_visibility": "public"}},
        "delivery_mode": "bogus",
        "stage": "claimed",
    }
    raw = json.dumps(bad, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope = json.dumps(
        {"record": bad, "sha256": hashlib.sha256(raw).hexdigest()},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    store.path.write_bytes(envelope)
    store.path.chmod(0o600)
    with pytest.raises(RecoveryRequired, match="identity mismatch"):
        store.pending()
