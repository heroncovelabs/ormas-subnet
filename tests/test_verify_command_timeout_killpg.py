"""Verifier timeout kills the entire process group via start_new_session + os.killpg."""
from __future__ import annotations

import fcntl
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ormas_subnet import skeleton as sk


def _is_process_alive(pid: int) -> bool:
    """Return True iff ``pid`` is running (not gone and not a Linux zombie)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            text = stat_path.read_text()
        except OSError:
            return False
        rparen = text.rfind(")")
        if rparen != -1:
            fields = text[rparen + 2:].split()
            if fields and fields[0] == "Z":
                return False
    return True


def _wait_until_dead(pid: int, lock_path: Path, deadline_s: float = 2.0) -> bool:
    """Poll until ``pid`` has terminated and its flock is released."""
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        if not _is_process_alive(pid):
            with open(lock_path, "a+") as handle:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    return True
        time.sleep(0.02)
    return False


def _write_grandchild_scripts(tmp_path: Path) -> tuple[Path, Path]:
    """Create child + grandchild helper scripts where the grandchild inherits stdout/stderr."""
    gc_script = tmp_path / "grandchild.py"
    gc_script.write_text(
        "import fcntl, os, sys, time\n"
        "lock_path, info_path, parent_pid = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "fh = open(lock_path, 'a+')\n"
        "fcntl.flock(fh.fileno(), fcntl.LOCK_EX)\n"
        "tmp_path = info_path + '.tmp'\n"
        "with open(tmp_path, 'w') as out:\n"
        "    out.write(f'{parent_pid} {os.getpid()} {os.getpgrp()}\\n')\n"
        "os.replace(tmp_path, info_path)\n"
        "time.sleep(30)\n"
    )
    child_script = tmp_path / "child.py"
    child_script.write_text(
        "import os, subprocess, sys, time\n"
        "gc_script, lock_path, info_path, exit_early = sys.argv[1:5]\n"
        "subprocess.Popen([\n"
        "    sys.executable, '-S', gc_script, lock_path, info_path, str(os.getpid()),\n"
        "])\n"
        "while not os.path.exists(info_path):\n"
        "    time.sleep(0.01)\n"
        "if exit_early == '1':\n"
        "    sys.exit(0)\n"
        "time.sleep(30)\n"
    )
    return child_script, gc_script


def _read_process_info(info_path: Path) -> tuple[int, int, int]:
    child_pid_s, gc_pid_s, gc_pgid_s = info_path.read_text().strip().split()
    return int(child_pid_s), int(gc_pid_s), int(gc_pgid_s)


def _force_cleanup_pid(pid: int | None) -> None:
    if pid is None:
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


@pytest.mark.parametrize(
    "direct_child_exits_early",
    [False, True],
    ids=["direct_child_blocks", "direct_child_exits_early"],
)
def test_timeout_kills_grandchild_holding_stdout_stderr_pipes(
    tmp_path: Path, direct_child_exits_early: bool,
) -> None:
    """On timeout, a grandchild inheriting stdout/stderr is SIGKILLed promptly."""
    info_path = tmp_path / "grandchild.info"
    lock_path = tmp_path / "grandchild.lock"
    child_script, gc_script = _write_grandchild_scripts(tmp_path)
    command = shlex.join([
        sys.executable, "-S", str(child_script),
        str(gc_script), str(lock_path), str(info_path),
        "1" if direct_child_exits_early else "0",
    ])

    gc_pid: int | None = None
    start = time.monotonic()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            sk._run_verify_command(command, cwd=tmp_path, timeout_s=0.5)
        elapsed = time.monotonic() - start
        assert elapsed < 5.0, f"timeout cleanup blocked for {elapsed:.2f}s"
        assert info_path.exists(), "grandchild never started before timeout"
        child_pid, gc_pid, gc_pgid = _read_process_info(info_path)
        assert gc_pgid == child_pid, (
            f"expected grandchild pgid {gc_pgid} to equal verifier session leader {child_pid}"
        )
        assert gc_pgid != os.getpgrp(), (
            "verifier must run in its own session/process group (start_new_session=True)"
        )
        assert _wait_until_dead(gc_pid, lock_path), (
            f"grandchild pid={gc_pid} survived verifier timeout"
        )
    finally:
        if gc_pid is None and info_path.exists():
            _, gc_pid, _ = _read_process_info(info_path)
        _force_cleanup_pid(gc_pid)


@pytest.mark.parametrize(
    "killpg_error",
    [None, ProcessLookupError("no such process group"), PermissionError("operation not permitted")],
    ids=["normal_killpg", "group_already_exited", "killpg_permission_fallback"],
)
def test_timeout_killpg_reaps_child_and_handles_exited_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, killpg_error: BaseException | None,
) -> None:
    """Timeout invokes start_new_session=True, os.killpg(..., SIGKILL), wait(), and re-raises."""
    popen_kwargs: list[dict[str, object]] = []
    killpg_calls: list[tuple[int, int]] = []
    launch_errors: list[OSError] = []
    timeout_exc = subprocess.TimeoutExpired(["verifier"], 1.5)

    class _FakePopen:
        pid = 42424
        returncode: int | None = None

        def __init__(self, argv, **kwargs) -> None:
            popen_kwargs.append(dict(kwargs))
            self.waited = 0
            self.killed = 0
            self.exited = False

        def __enter__(self) -> _FakePopen:
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            self.exited = True

        def communicate(self, timeout=None):
            assert timeout == 1.5
            raise timeout_exc

        def kill(self) -> None:
            self.killed += 1

        def wait(self, timeout=None) -> int:
            self.waited += 1
            self.returncode = -int(signal.SIGKILL)
            return self.returncode

    instances: list[_FakePopen] = []

    def fake_popen(argv, **kwargs) -> _FakePopen:
        inst = _FakePopen(argv, **kwargs)
        instances.append(inst)
        return inst

    def fake_killpg(pgid: int, sig: int) -> None:
        killpg_calls.append((pgid, sig))
        if killpg_error is not None:
            raise killpg_error

    monkeypatch.setattr(sk.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(sk.os, "killpg", fake_killpg)

    with pytest.raises(subprocess.TimeoutExpired) as caught:
        sk._run_verify_command(
            "verifier",
            cwd=tmp_path,
            timeout_s=1.5,
            on_launch_error=launch_errors.append,
        )

    assert caught.value is timeout_exc
    assert launch_errors == []
    assert len(popen_kwargs) == 1
    assert popen_kwargs[0]["start_new_session"] is True
    assert popen_kwargs[0]["stdout"] is subprocess.PIPE
    assert popen_kwargs[0]["stderr"] is subprocess.PIPE
    assert popen_kwargs[0]["text"] is True
    assert killpg_calls == [(42424, signal.SIGKILL)]
    assert len(instances) == 1
    assert instances[0].waited >= 1
    assert instances[0].exited is True
    if isinstance(killpg_error, PermissionError):
        assert instances[0].killed == 1
    else:
        assert instances[0].killed == 0


def test_timeout_none_preserves_unbounded_behavior_and_return_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """timeout_s=None keeps subprocess.run without timeout/start_new_session and preserves exit codes."""
    cmd_ok = shlex.join([sys.executable, "-S", "-c", "import sys; sys.exit(0)"])
    cmd_fail = shlex.join([sys.executable, "-S", "-c", "import sys; sys.exit(7)"])
    assert sk._run_verify_command(cmd_ok, cwd=tmp_path, timeout_s=None) == 0
    assert sk._run_verify_command(cmd_fail, cwd=tmp_path, timeout_s=None) == 7
    assert sk._run_verify_command(cmd_ok, cwd=tmp_path, timeout_s=5.0) == 0
    assert sk._run_verify_command(cmd_fail, cwd=tmp_path, timeout_s=5.0) == 7

    recorded: list[dict[str, object]] = []

    def fake_run(argv, **kwargs):
        recorded.append(dict(kwargs))
        return subprocess.CompletedProcess(argv, 42, stdout="", stderr="")

    monkeypatch.setattr(sk.subprocess, "run", fake_run)
    assert sk._run_verify_command("verifier", cwd=tmp_path, timeout_s=None) == 42
    assert len(recorded) == 1
    assert "timeout" not in recorded[0]
    assert "start_new_session" not in recorded[0]


@pytest.mark.parametrize("timeout_s", [None, 5.0], ids=["unbounded", "bounded"])
@pytest.mark.parametrize("raise_setup_errors", [False, True], ids=["exit_127", "raise_oserror"])
def test_launch_oserror_handling_intact_for_bounded_and_unbounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeout_s: float | None,
    raise_setup_errors: bool,
) -> None:
    """OSError at process launch fires on_launch_error once and honors raise_setup_errors."""
    seen: list[OSError] = []
    err = FileNotFoundError("no such verifier")

    def fail_launch(*_args, **_kwargs):
        raise err

    if timeout_s is None:
        monkeypatch.setattr(sk.subprocess, "run", fail_launch)
    else:
        monkeypatch.setattr(sk.subprocess, "Popen", fail_launch)

    if raise_setup_errors:
        with pytest.raises(FileNotFoundError) as caught:
            sk._run_verify_command(
                "verifier",
                cwd=tmp_path,
                timeout_s=timeout_s,
                raise_setup_errors=True,
                on_launch_error=seen.append,
            )
        assert caught.value is err
    else:
        rc = sk._run_verify_command(
            "verifier",
            cwd=tmp_path,
            timeout_s=timeout_s,
            raise_setup_errors=False,
            on_launch_error=seen.append,
        )
        assert rc == 127
    assert seen == [err]


@pytest.mark.real_verifier_sandbox
def test_bounded_verify_preserves_bwrap_and_env_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When timeout_s is set, legacy bwrap argv and host env isolation stay intact."""
    monkeypatch.setenv("ORMAS_TEST_SECRET", "must-not-leak")
    monkeypatch.setattr(sk, "_verifier_bwrap_path", lambda: "/usr/bin/bwrap")
    observed: list[tuple[list[str], dict[str, object]]] = []

    class _FakePopen:
        pid = 51515
        returncode = 0

        def __init__(self, argv, **kwargs) -> None:
            observed.append((list(argv), dict(kwargs)))

        def __enter__(self) -> _FakePopen:
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

        def communicate(self, timeout=None):
            assert timeout == 3.0
            return "", ""

    monkeypatch.setattr(sk.subprocess, "Popen", _FakePopen)
    rc = sk._run_verify_command(
        "pytest -q",
        cwd=tmp_path,
        trusted_public_python=False,
        timeout_s=3.0,
        raise_setup_errors=True,
    )
    assert rc == 0
    assert len(observed) == 1
    argv, kwargs = observed[0]
    assert argv[0] == "/usr/bin/bwrap"
    assert "--unshare-all" in argv
    assert kwargs["start_new_session"] is True
    assert "ORMAS_TEST_SECRET" not in (kwargs["env"] or {})
    assert "ORMAS_TEST_SECRET" not in argv
