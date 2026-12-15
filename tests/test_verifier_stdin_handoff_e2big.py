"""Regression tests for Linux MAX_ARG_STRLEN (E2BIG) verifier stdin handoff."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

from ormas_subnet import outcomes_support, skeleton


def test_prepare_python_c_stdin_handoff_rewrites_oversized_python_script():
    script = "x = 1\n" * 40_000  # > 131_072 bytes (Linux MAX_ARG_STRLEN)
    argv = [sys.executable, "-I", "-S", "-c", script, "payload-arg"]
    launch_argv, stdin_script = outcomes_support.prepare_python_c_stdin_handoff(argv)
    assert launch_argv == [sys.executable, "-I", "-S", "-", "payload-arg"]
    assert stdin_script == script


def test_prepare_python_c_stdin_handoff_leaves_short_or_non_python_unchanged():
    short_argv = ["python3", "-I", "-S", "-c", "print(1)", "arg"]
    assert outcomes_support.prepare_python_c_stdin_handoff(short_argv) == (short_argv, None)

    non_python = ["python3-config", "-I", "-S", "-c", "x" * 100_000, "arg"]
    assert outcomes_support.prepare_python_c_stdin_handoff(non_python) == (non_python, None)


def test_skeleton_runs_oversized_python_c_script_via_stdin(tmp_path, monkeypatch):
    # Embed >132 KiB script so argv exceeds Linux MAX_ARG_STRLEN (131_072 B).
    body = "import sys\nassert sys.argv[1] == 'ok-token'\n" + ("# " + "a" * 98 + "\n") * 1400
    assert len(body.encode("utf-8")) > 131_072
    cmd = shlex.join(["python3", "-I", "-S", "-c", body, "ok-token"])
    monkeypatch.setattr(skeleton, "trusted_executable", lambda name: Path(sys.executable))
    # Run both unbounded (timeout_s=None) and bounded (timeout_s=30).
    assert skeleton._run_verify_command(
        cmd, cwd=tmp_path, trusted_public_python=True, timeout_s=None,
    ) == 0
    assert skeleton._run_verify_command(
        cmd, cwd=tmp_path, trusted_public_python=True, timeout_s=30,
    ) == 0
