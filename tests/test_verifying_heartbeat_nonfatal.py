"""The informational ``renew=False`` verifying heartbeat must not kill a solve.

Regression for the 2026-12-28 wolf76 verifying-heartbeat abort: a single
transient gateway 503 on the ``state="verifying"`` progress heartbeat aborted
an otherwise passing solve right before verification/publication.

The progress event is informational — the renewing heartbeat thread owns the
lease — so transient gateway/network failures get one short retry and are then
logged and swallowed. Explicit lease-dead/auth refusals (409/404/410/401/403)
still fail closed: no verification and no completion on a dead lease.
"""
from __future__ import annotations

from copy import deepcopy
import logging
from types import SimpleNamespace

import httpx
import pytest

from ormas_subnet import skeleton
from ormas_subnet.client import OrmasGatewayError
from ormas_subnet.protocol import TaskLease
from ormas_subnet.skeleton import MinerConfig, MinerSkeleton, SolveResult


class _HeartbeatClient:
    """Fake gateway client with a scripted renew=False heartbeat outcome."""

    base_url = "https://gateway.invalid"

    def __init__(self, heartbeat_results):
        self.heartbeat_results = list(heartbeat_results)
        self.heartbeat_calls = []
        self.complete_calls = []
        self.events = []

    def heartbeat_task(self, task_id, runner_id, lease_token, *, renew, event=None):
        self.heartbeat_calls.append({"renew": renew, "event": event})
        if renew:
            return {"ok": True}
        self.events.append("heartbeat")
        result = self.heartbeat_results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    def complete_task(self, task_id, runner_id, lease_token, *, receipt, terminal,
                      capture, **kwargs):
        del kwargs
        self.complete_calls.append({
            "task_id": task_id,
            "receipt": receipt,
            "terminal": terminal,
            "capture": deepcopy(capture),
        })
        self.events.append("complete")
        return {"status": "settling"}


@pytest.fixture
def prepare_verifying(tmp_path, monkeypatch):
    """Build one leased legacy task; call ``run()`` to execute the lease path."""

    def prepare(heartbeat_results):
        lease = TaskLease(
            lease_id="lease-hb", task_id="task-hb",
            now="2026-12-28T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
            selected_cell="task:code", provider_pin="unset", fallback_policy="unset",
            hold_ref="unset", outcome_price_usd=1.0,
        )
        draft = SimpleNamespace(
            task_id=lease.task_id, runner_id="miner-hb", base_commit="a" * 40,
            verify_command="verify", allowed_paths=("value.py",),
            work_packet={}, work_packet_sha256="b" * 64,
            repo_url="https://repository.invalid/example.git",
        )
        result = SolveResult(result_commit="c" * 40, changed_paths=("value.py",))
        client = _HeartbeatClient(heartbeat_results)
        config = MinerConfig(
            "miner-hb", "test", "linux", 1, ("task:code",),
            tmp_path / "work", "repo-hb", draft.repo_url, push_remote=None,
        )
        miner = MinerSkeleton(client, config, lambda *_args: result)
        workdir = tmp_path / "checkout"
        workdir.mkdir()
        monkeypatch.setattr(miner, "_clone_and_checkout", lambda _draft: workdir)
        monkeypatch.setattr(miner, "_heartbeat_loop", lambda *_args: None)
        monkeypatch.setattr(miner, "_material_diff_sha256", lambda *_args: "d" * 64)
        monkeypatch.setattr(miner, "_compute_scope", lambda *_args: (True, ("value.py",)))
        monkeypatch.setattr(
            miner, "_publish",
            lambda task_id, _workdir, _result, *, draft: "local:ormas/job/" + task_id,
        )

        def verify(*_args, **_kwargs):
            client.events.append("verify")
            return 0

        monkeypatch.setattr(skeleton, "_run_verify_command", verify)
        # Keep the retry bounded without spending wall-clock time in tests.
        monkeypatch.setattr(
            skeleton, "_PROGRESS_HEARTBEAT_RETRY_DELAY_S", 0.0, raising=False,
        )
        state = SimpleNamespace(
            miner=miner, client=client, lease=lease, draft=draft,
        )

        def run():
            miner._run_leased_task(lease, draft, start=10.0)
            return state

        state.run = run
        return state

    return prepare


def _gateway_error(status, error_type, message="transient"):
    return OrmasGatewayError(status_code=status, error_type=error_type, message=message)


def _http_status_error(status, error_type="error", message="raw transport status"):
    """A raw httpx status error, as an injected HTTP client/hook could raise."""
    request = httpx.Request(
        "POST", "https://gateway.invalid/api/runner/v1/leases/task-hb/heartbeat",
    )
    response = httpx.Response(
        status, request=request,
        json={"error": {"type": error_type, "message": message}},
    )
    return httpx.HTTPStatusError(
        f"HTTP {status}", request=request, response=response,
    )


def _progress_calls(client):
    return [call for call in client.heartbeat_calls if call["renew"] is False]


def test_single_transient_503_retries_once_and_completes(prepare_verifying):
    state = prepare_verifying([
        _gateway_error(503, "unavailable", "gateway blip"),
        {"ok": True},
    ]).run()

    assert len(_progress_calls(state.client)) == 2, "one retry after the 503"
    assert state.client.events == ["heartbeat", "heartbeat", "verify", "complete"]
    assert len(state.client.complete_calls) == 1
    terminal = state.client.complete_calls[0]["terminal"]
    assert terminal.verification_state == "verified"
    assert state.client.complete_calls[0]["capture"]["status"] == "verified"
    assert state.miner.last_run["completion_error"] is None


def test_persistent_503_logs_warning_and_still_completes(prepare_verifying, caplog):
    state = prepare_verifying([
        _gateway_error(503, "unavailable", "gateway down"),
        _gateway_error(503, "unavailable", "gateway down"),
    ])
    with caplog.at_level(logging.WARNING, logger=skeleton._LOGGER.name):
        state.run()

    assert len(_progress_calls(state.client)) == 2, "at most one retry"
    assert state.client.events == ["heartbeat", "heartbeat", "verify", "complete"]
    assert len(state.client.complete_calls) == 1
    assert state.client.complete_calls[0]["terminal"].verification_state == "verified"
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("503" in message and "task-hb" in message for message in warnings), warnings


@pytest.mark.parametrize("status,error_type", [
    (409, "lease_lost"),
    (404, "not_found"),
    (410, "gone"),
    (401, "unauthorized"),
    (403, "forbidden"),
])
def test_lease_dead_or_auth_refusal_fails_closed(prepare_verifying, status, error_type):
    state = prepare_verifying([_gateway_error(status, error_type, "lease is gone")])

    with pytest.raises(OrmasGatewayError) as caught:
        state.run()

    assert caught.value.status_code == status
    assert len(_progress_calls(state.client)) == 1, "no retry on a fatal refusal"
    assert state.client.events == ["heartbeat"], "no verification on a dead lease"
    assert state.client.complete_calls == [], "no completion on a dead lease"


def test_lease_lost_on_retry_fails_closed(prepare_verifying):
    state = prepare_verifying([
        _gateway_error(503, "unavailable", "blip"),
        _gateway_error(409, "lease_lost", "lease reassigned"),
    ])

    with pytest.raises(OrmasGatewayError) as caught:
        state.run()

    assert caught.value.status_code == 409
    assert len(_progress_calls(state.client)) == 2
    assert state.client.events == ["heartbeat", "heartbeat"], "no verify/complete"
    assert state.client.complete_calls == []


@pytest.mark.parametrize("status,error_type", [
    (409, "lease_lost"),
    (404, "not_found"),
    (410, "gone"),
    (401, "unauthorized"),
    (403, "forbidden"),
])
def test_raw_http_status_refusal_fails_closed(prepare_verifying, status, error_type):
    """A raw httpx.HTTPStatusError is not a transport error: never swallow it."""
    state = prepare_verifying([
        _http_status_error(status, error_type),
        {"ok": True},
    ])

    with pytest.raises(httpx.HTTPStatusError) as caught:
        state.run()

    assert caught.value.response.status_code == status
    assert len(_progress_calls(state.client)) == 1, "no retry on a fatal raw status"
    assert state.client.events == ["heartbeat"], "no verification on a dead lease"
    assert state.client.complete_calls == [], "no completion on a dead lease"


def test_raw_http_status_lease_lost_on_retry_fails_closed(prepare_verifying):
    state = prepare_verifying([
        _gateway_error(503, "unavailable", "blip"),
        _http_status_error(409, "lease_lost"),
    ])

    with pytest.raises(httpx.HTTPStatusError) as caught:
        state.run()

    assert caught.value.response.status_code == 409
    assert len(_progress_calls(state.client)) == 2
    assert state.client.events == ["heartbeat", "heartbeat"], "no verify/complete"
    assert state.client.complete_calls == []


def test_raw_http_status_503_is_nonfatal(prepare_verifying, caplog):
    state = prepare_verifying([
        _http_status_error(503, "unavailable"),
        _http_status_error(503, "unavailable"),
    ])
    with caplog.at_level(logging.WARNING, logger=skeleton._LOGGER.name):
        state.run()

    assert len(_progress_calls(state.client)) == 2, "at most one retry"
    assert state.client.events == ["heartbeat", "heartbeat", "verify", "complete"]
    assert len(state.client.complete_calls) == 1
    assert state.client.complete_calls[0]["terminal"].verification_state == "verified"
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("503" in message and "task-hb" in message for message in warnings), warnings


@pytest.mark.parametrize("error", [
    TimeoutError("heartbeat timed out"),
    OSError("connection reset"),
])
def test_network_errors_are_nonfatal(prepare_verifying, caplog, error):
    state = prepare_verifying([error, error])
    with caplog.at_level(logging.WARNING, logger=skeleton._LOGGER.name):
        state.run()

    assert len(_progress_calls(state.client)) == 2, "at most one retry"
    assert state.client.events == ["heartbeat", "heartbeat", "verify", "complete"]
    assert len(state.client.complete_calls) == 1
    assert state.client.complete_calls[0]["terminal"].verification_state == "verified"
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any(str(error) in message for message in warnings), warnings


def test_progress_heartbeat_retry_uses_injected_sleep(tmp_path):
    lease = TaskLease(
        lease_id="lease-hb", task_id="task-hb",
        now="2026-12-28T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
        selected_cell="task:code", provider_pin="unset", fallback_policy="unset",
        hold_ref="unset", outcome_price_usd=1.0,
    )
    draft = SimpleNamespace(task_id=lease.task_id)
    client = _HeartbeatClient([
        _gateway_error(503, "unavailable"),
        _gateway_error(503, "unavailable"),
    ])
    miner = MinerSkeleton(
        client,
        MinerConfig(
            "miner-hb", "test", "linux", 1, ("task:code",),
            tmp_path / "work", "repo-hb", "https://repository.invalid/example.git",
            push_remote=None,
        ),
        lambda *_args: SolveResult(result_commit="c" * 40),
    )
    sleeps = []

    assert miner._emit_progress_heartbeat(
        lease, draft, state="verifying", sleep=sleeps.append,
    ) is False

    assert sleeps == [skeleton._PROGRESS_HEARTBEAT_RETRY_DELAY_S]
    assert len(_progress_calls(client)) == 2