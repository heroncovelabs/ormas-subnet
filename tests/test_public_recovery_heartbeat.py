"""Public recovery renews its recovered lease for the whole recovery (issue #12)."""

from __future__ import annotations

from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from ormas_subnet._recovery import PublicRecovery
from ormas_subnet.protocol import TaskLease, TaskReceipt, TaskTerminal
from ormas_subnet.skeleton import MinerConfig, MinerSkeleton


class _CompletionClient:
    """Serve one completion outcome and record whether the heartbeat was live."""

    base_url = "https://gateway.example.invalid"

    def __init__(self, outcome, heartbeat_running: threading.Event) -> None:
        self.outcome = outcome
        self.heartbeat_running = heartbeat_running
        self.heartbeat_live_at_completion: bool | None = None
        self.claims = 0

    def claim_task(self, *_args, **_kwargs):
        self.claims += 1
        return None

    def heartbeat_task(self, *_args, **_kwargs):
        return {"ok": True}

    def complete_task(self, *_args, **_kwargs):
        self.heartbeat_live_at_completion = self.heartbeat_running.is_set()
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _freeze_aborted_completion(root: Path, client) -> PublicRecovery:
    lease = TaskLease(
        lease_id="lease-public", task_id="task-public", now="2026-09-23T12:00:00Z",
        expires_at="2026-09-23T12:05:00Z", selected_cell="task:lang/python",
        provider_pin="unset", fallback_policy="unset", hold_ref="unset", outcome_price_usd=1.25,
    )
    draft = SimpleNamespace(
        task_id="task-public",
        runner_id="miner-public",
        base_commit="a" * 40,
        verify_command="python -m pytest -q tests/test_value.py",
        allowed_paths=("value.py",),
        work_packet={"schema_version": "ormas.public-execution-packet.v2"},
        work_packet_sha256="b" * 64,
        repo_url="https://github.com/acme/demo.git",
        repo_credential=None,
    )
    store = PublicRecovery(root, client.base_url, "miner-public")
    store.begin(lease, draft)
    store.freeze(
        receipt=TaskReceipt(
            lease_id=lease.lease_id, generation_ids=(), actual_provider="unknown", model=None,
            prompt_tokens=0, completion_tokens=0, cache_read_input_tokens=0,
            cache_creation_input_tokens=0, reasoning_tokens=0, upstream_cost_usd=None,
            finish_reason=None, metering_complete=False,
        ),
        terminal=TaskTerminal(
            lease_id=lease.lease_id, verification_state="aborted", result_ref=None,
            settlement_state="unset", rating=None, result_commit="",
        ),
        capture={
            "status": "failed", "scope_ok": False, "file_count": 0, "changed_paths": [],
            "wall_s": 1.0, "failure_class": "public_execution_interrupted",
        },
    )
    return store


def _config(root: Path) -> MinerConfig:
    return MinerConfig(
        runner_id="miner-public", runner_version="test", platform="linux", capacity=1,
        cells=("task:lang/python",), workdir_root=root, repo_id="repo-public",
        repo_url="https://github.com/acme/demo.git", push_remote=None,
    )


@pytest.fixture
def heartbeat_probe(monkeypatch: pytest.MonkeyPatch):
    """Replace ``_heartbeat_loop`` with a recorder that blocks until told to stop."""
    probe = SimpleNamespace(running=threading.Event(), calls=[], threads=[], stopped=[])

    def fake_heartbeat_loop(_self, task_id, lease, stop, state):
        probe.calls.append((task_id, lease.lease_id))
        probe.threads.append(threading.current_thread())
        probe.running.set()
        probe.stopped.append(stop.wait(5.0))
        probe.running.clear()

    monkeypatch.setattr(MinerSkeleton, "_heartbeat_loop", fake_heartbeat_loop)
    return probe


def _no_solve(*_args):
    pytest.fail("public recovery must not invoke the solver")


def _assert_heartbeat_stopped_and_joined(probe) -> None:
    assert probe.calls == [("task-public", "lease-public")]
    assert probe.threads[0].daemon is True
    assert probe.stopped == [True], "recovery must signal the heartbeat to stop"
    assert not probe.threads[0].is_alive(), "recovery must join the heartbeat thread"


def test_recovery_runs_heartbeat_and_stops_it_on_completion(
    tmp_path: Path, heartbeat_probe,
) -> None:
    client = _CompletionClient({"status": "outcome_unknown"}, heartbeat_probe.running)
    store = _freeze_aborted_completion(tmp_path / "work", client)

    assert MinerSkeleton(client, _config(tmp_path / "work"), _no_solve).run_once() is True

    assert client.heartbeat_live_at_completion is True
    assert client.claims == 0
    assert store.pending() is None
    _assert_heartbeat_stopped_and_joined(heartbeat_probe)


def test_recovery_stops_heartbeat_when_completion_raises(
    tmp_path: Path, heartbeat_probe,
) -> None:
    client = _CompletionClient(
        KeyboardInterrupt("synthetic process loss during recovery"), heartbeat_probe.running,
    )
    store = _freeze_aborted_completion(tmp_path / "work", client)

    with pytest.raises(KeyboardInterrupt, match="during recovery"):
        MinerSkeleton(client, _config(tmp_path / "work"), _no_solve).run_once()

    assert client.heartbeat_live_at_completion is True
    assert store.pending() is not None, "an unacknowledged completion stays retained"
    _assert_heartbeat_stopped_and_joined(heartbeat_probe)
