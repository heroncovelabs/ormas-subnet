"""L1–L8: certain verifier launch evidence reaches the frozen completion."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from ormas_subnet import skeleton
from ormas_subnet._recovery import PublicRecovery
from ormas_subnet.protocol import TaskLease
from ormas_subnet.skeleton import MinerConfig, MinerSkeleton, SolveResult


@pytest.fixture
def run_completion(tmp_path, monkeypatch):
    """Use the real verifier, completion builder and recovery journal locally."""
    def run(outcome, *, mode="legacy", solver_class=None):
        lease = TaskLease(
            lease_id="lease-launch", task_id="task-launch",
            now="2026-11-25T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
            selected_cell="task:code", provider_pin="unset", fallback_policy="unset",
            hold_ref="unset", outcome_price_usd=1.0,
        )
        packet = {}
        if mode == "graded":
            packet = {
                "acceptance_level": "graded",
                "graded_contract": {"base_sha": "a" * 40, "immutable_paths": []},
                "execution_policy": {"repo_base_sha": "a" * 40, "immutable_paths": []},
                "delivery_limits": {"max_bytes": 4096, "max_files": 1},
            }
        draft = SimpleNamespace(
            task_id=lease.task_id, runner_id="miner-launch", base_commit="a" * 40,
            verify_command="python3 -c 'raise SystemExit(0)'", allowed_paths=("value.py",),
            work_packet=packet, work_packet_sha256="b" * 64,
            repo_url="https://repository.invalid/example.git",
        )
        result = SolveResult(result_commit="c" * 40, changed_paths=("value.py",),
                             failure_class=solver_class)
        state = SimpleNamespace(sent=[], publications=[], verify_calls=[], launches=[],
                                launch_errors=[], bindings=[])

        class Client:
            base_url = "https://gateway.invalid"

            def heartbeat_task(self, *args, **kwargs):
                return {"ok": True}

            def complete_task(self, task_id, runner_id, lease_id, *, receipt, terminal, capture):
                state.sent.append({
                    "task_id": task_id, "runner_id": runner_id, "lease_id": lease_id,
                    "receipt": receipt.to_wire(), "terminal": terminal.to_wire(),
                    "capture": deepcopy(capture),
                })
                # Keep the actual frozen recovery record available for inspection.
                return {"status": "settling"}

        config = MinerConfig("miner-launch", "test", "linux", 1, ("task:code",),
                             tmp_path / "work", "repo-launch", draft.repo_url,
                             push_remote=None)
        miner = MinerSkeleton(Client(), config, lambda *_args: result)
        workdir = tmp_path / "checkout"
        workdir.mkdir()
        monkeypatch.setattr(miner, "_clone_and_checkout", lambda _draft: workdir)
        monkeypatch.setattr(miner, "_heartbeat_loop", lambda *_args: None)
        monkeypatch.setattr(miner, "_material_diff_sha256", lambda *_args: "d" * 64)
        monkeypatch.setattr(miner, "_compute_scope", lambda *_args: (True, ("value.py",)))
        monkeypatch.setattr(skeleton, "_public_packet",
                            lambda _draft: {} if mode == "public" else None)
        monkeypatch.setattr(skeleton, "trusted_executable", lambda _name: Path("/usr/bin/python3"))
        monkeypatch.setattr(skeleton.time, "monotonic", lambda: 13.0)

        def publish(task_id, _workdir, solved, *, draft):
            state.publications.append("legacy")
            return "local:ormas/job/" + task_id

        def publish_public(_lease, _draft, _workdir, solved, *, capture):
            state.publications.append("public")
            return "refs/heads/ormas/job/" + draft.task_id, replace(solved, result_commit="e" * 40)

        def publish_graded(*_args, **_kwargs):
            state.publications.append("graded")

        monkeypatch.setattr(miner, "_publish", publish)
        monkeypatch.setattr(miner, "_publish_public", publish_public)
        monkeypatch.setattr(miner, "_publish_graded", publish_graded)

        @contextmanager
        def bind(_command, env, **kwargs):
            state.bindings.append(kwargs)
            if isinstance(outcome, ValueError):
                raise outcome
            yield env

        def launch(argv, **kwargs):
            state.launches.append((argv, kwargs))
            if mode == "public" and len(state.launches) == 1:
                return subprocess.CompletedProcess(argv, 86)
            if isinstance(outcome, OSError):
                raise outcome
            return subprocess.CompletedProcess(argv, outcome)

        original_verify = skeleton._run_verify_command

        def observe_verify(*args, **kwargs):
            state.verify_calls.append(dict(kwargs))
            callback = kwargs.get("on_launch_error")
            if callback is not None:
                def observed(error):
                    state.launch_errors.append(error)
                    callback(error)
                kwargs["on_launch_error"] = observed
            return original_verify(*args, **kwargs)

        monkeypatch.setattr(skeleton, "verification_call", bind)
        monkeypatch.setattr(skeleton.subprocess, "run", launch)
        monkeypatch.setattr(skeleton, "_run_verify_command", observe_verify)
        store = None
        if mode in {"public", "graded"}:
            store = PublicRecovery(config.workdir_root, miner.client.base_url, config.runner_id)
            store.begin(lease, draft)
            miner._public_recovery = store
        miner._run_leased_task(lease, draft, start=10.0)
        assert len(state.sent) == 1
        return state, store

    return run


def _expected_capture(code, status, failure_class=None):
    capture = {
        "status": status, "scope_ok": True, "file_count": 1,
        "changed_paths": [{"path": "value.py"}], "wall_s": 3.0,
        "attempts": [{"verify_exit_code": code}], "material_diff_sha256": "d" * 64,
    }
    if failure_class is not None:
        capture["failure_class"] = failure_class
    return capture


def _assert_completion(state, code, status, *, failure_class=None, mode="legacy"):
    sent = state.sent[0]
    expected_capture = _expected_capture(code, status, failure_class)
    assert set(sent["capture"]) == set(expected_capture)
    assert sent == {
        "task_id": "task-launch", "runner_id": "miner-launch", "lease_id": "lease-launch",
        "receipt": {
            "schema_version": "ormas-runner-v1",
            "lease_id": "lease-launch", "generation_ids": [], "actual_provider": "unknown",
            "prompt_tokens": 0, "completion_tokens": 0, "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0, "reasoning_tokens": 0,
            "upstream_cost_usd": None, "finish_reason": None, "metering_complete": False,
            "child_model_ids": [],
        },
        "terminal": {
            "schema_version": "ormas-runner-v1",
            "lease_id": "lease-launch", "verification_state": status,
            "result_ref": (None if mode == "graded" else
                           "refs/heads/ormas/job/task-launch" if mode == "public" else
                           "local:ormas/job/task-launch"),
            "result_commit": "" if mode == "graded" else ("e" if mode == "public" else "c") * 40,
            "settlement_state": "unset", "rating": None,
        },
        "capture": expected_capture,
    }


def test_L1_launch_failure_augments_only_failure_class(run_completion):
    error = OSError("verifier launch refused")
    state, _ = run_completion(error)
    _assert_completion(state, 127, "failed", failure_class="setup_failure")
    assert len(state.launch_errors) == 1
    assert state.launch_errors[0] is error
    assert len(state.launches) == 1


@pytest.mark.parametrize(("code", "status"), [(1, "failed"), (127, "failed"), (0, "verified")],
                         ids=["L2-exit-1", "L3-exit-127", "L4-exit-0"])
def test_L2_L3_L4_started_verifier_keeps_ordinary_result(run_completion, code, status):
    state, _ = run_completion(code)
    _assert_completion(state, code, status)
    assert state.launch_errors == []
    assert len(state.launches) == 1


def test_L5_launch_evidence_supersedes_solver_class(run_completion):
    state, _ = run_completion(OSError("launch refused"), solver_class="verify_failed")
    _assert_completion(state, 127, "failed", failure_class="setup_failure")


def test_L6_retained_evidence_failure_stays_74(run_completion):
    state, _ = run_completion(ValueError("retained evidence missing"))
    _assert_completion(state, 74, "failed")
    assert state.launch_errors == []
    assert state.launches == []
    assert len(state.bindings) == 1


def test_L7_public_base_86_then_launch_failure_freezes_sent_completion(run_completion):
    error = OSError("result launch refused")
    state, store = run_completion(error, mode="public")
    _assert_completion(state, 127, "failed", failure_class="setup_failure", mode="public")
    assert state.publications == ["public"]
    assert len(state.launches) == 2
    assert state.launch_errors == [error]
    assert state.launch_errors[0] is error
    base_call, result_call = state.verify_calls
    assert base_call == {"cwd": base_call["cwd"], "trusted_public_python": True}
    assert callable(result_call["on_launch_error"])
    assert result_call["trusted_public_python"] is True
    assert store.pending()["stage"] == "completion"
    assert store.pending()["completion"] == {
        key: state.sent[0][key] for key in ("receipt", "terminal", "capture")
    }


def test_L8_graded_launch_failure_holds_no_artifact_or_result_reference(run_completion):
    state, store = run_completion(OSError("launch refused"), mode="graded")
    _assert_completion(state, 127, "failed", failure_class="setup_failure", mode="graded")
    assert state.publications == []
    assert len(state.launches) == 1
    assert len(state.verify_calls) == 1
    assert store.pending()["completion"] == {
        key: state.sent[0][key] for key in ("receipt", "terminal", "capture")
    }


@pytest.mark.parametrize("timeout_s", [None, 5])
@pytest.mark.parametrize("raise_setup_errors", [False, True])
def test_L1_callback_sees_same_launch_exception_once(
    tmp_path, monkeypatch, timeout_s, raise_setup_errors,
):
    error = OSError("launch refused")
    seen, launches = [], []

    def launch(argv, **kwargs):
        launches.append(kwargs)
        raise error

    if timeout_s is None:
        monkeypatch.setattr(skeleton.subprocess, "run", launch)
    else:
        monkeypatch.setattr(skeleton.subprocess, "Popen", launch)
    monkeypatch.setattr(skeleton, "verification_call", lambda _cmd, env, **_kw: _bound(env))
    kwargs = dict(cwd=tmp_path, timeout_s=timeout_s, raise_setup_errors=raise_setup_errors,
                  on_launch_error=seen.append)
    if raise_setup_errors:
        with pytest.raises(OSError) as caught:
            skeleton._run_verify_command("verifier", **kwargs)
        assert caught.value is error
    else:
        assert skeleton._run_verify_command("verifier", **kwargs) == 127
    assert len(seen) == 1 and seen[0] is error
    assert len(launches) == 1
    if timeout_s is None:
        assert "timeout" not in launches[0]
    else:
        assert launches[0]["start_new_session"] is True


@contextmanager
def _bound(env):
    yield env


@pytest.mark.parametrize("code", [1, 127, 0], ids=["L2", "L3", "L4"])
def test_started_process_never_calls_launch_callback(tmp_path, monkeypatch, code):
    seen = []
    monkeypatch.setattr(skeleton, "verification_call", lambda _cmd, env, **_kw: _bound(env))
    monkeypatch.setattr(skeleton.subprocess, "run",
                        lambda argv, **kwargs: subprocess.CompletedProcess(argv, code))
    assert skeleton._run_verify_command("verifier", cwd=tmp_path, on_launch_error=seen.append) == code
    assert seen == []


@pytest.mark.parametrize("error", [ValueError("retained evidence"), OSError("binding failed")])
def test_L6_binding_errors_never_call_launch_callback(tmp_path, monkeypatch, error):
    seen, launches = [], []

    @contextmanager
    def bind(*args, **kwargs):
        raise error
        yield  # pragma: no cover - the context refuses entry

    monkeypatch.setattr(skeleton, "verification_call", bind)
    monkeypatch.setattr(skeleton.subprocess, "run", lambda *a, **kw: launches.append(a))
    assert skeleton._run_verify_command("verifier", cwd=tmp_path, on_launch_error=seen.append) == (
        74 if isinstance(error, ValueError) else 127
    )
    assert seen == launches == []


def test_timeout_propagates_without_launch_callback(tmp_path, monkeypatch):
    seen = []
    error = subprocess.TimeoutExpired("verifier", 5)

    class _TimeoutPopen:
        pid = 54321
        returncode = None

        def __init__(self, *args, **kwargs):
            assert kwargs.get("start_new_session") is True

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return None

        def communicate(self, timeout=None):
            assert timeout == 5
            raise error

        def wait(self, timeout=None):
            return -9

    monkeypatch.setattr(skeleton, "verification_call", lambda _cmd, env, **_kw: _bound(env))
    monkeypatch.setattr(skeleton.subprocess, "Popen", _TimeoutPopen)
    monkeypatch.setattr(skeleton.os, "killpg", lambda _pid, _sig: None)
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        skeleton._run_verify_command("verifier", cwd=tmp_path, timeout_s=5,
                                     on_launch_error=seen.append)
    assert caught.value is error
    assert seen == []


@pytest.mark.parametrize("boundary", ["parsing", "trusted-python"])
@pytest.mark.parametrize("raise_setup_errors", [False, True])
def test_prelaunch_resolution_never_calls_callback(
    tmp_path, monkeypatch, boundary, raise_setup_errors,
):
    seen, launches = [], []
    monkeypatch.setattr(skeleton.subprocess, "run", lambda *a, **kw: launches.append(a))
    command = "'" if boundary == "parsing" else "python3 -c pass"

    def unavailable(_name):
        raise skeleton.TrustedExecutableUnavailable("trusted interpreter missing")

    monkeypatch.setattr(skeleton, "trusted_executable", unavailable)
    kwargs = dict(cwd=tmp_path, on_launch_error=seen.append,
                  trusted_public_python=boundary == "trusted-python",
                  raise_setup_errors=raise_setup_errors)
    if raise_setup_errors:
        with pytest.raises(ValueError):
            skeleton._run_verify_command(command, **kwargs)
    else:
        assert skeleton._run_verify_command(command, **kwargs) == (1 if boundary == "parsing" else 127)
    assert seen == launches == []
