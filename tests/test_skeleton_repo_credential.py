"""The reference skeleton serves a repository it never configured, using the job-scoped
``repo_credential`` the gateway puts on an unbound claim draft (Ormas launch item 2).

Protocol addition 2026-09-14 (mirrors the gateway's ``TaskDraft``):

    "repo_credential": {"kind": "ssh_deploy_key", "private_key": "<openssh pem>", "fingerprint": "SHA256:…"}

Absent on the wire when the miner's bind already covers the repo. Contract for the skeleton:
* ``TaskDraft`` gains ``repo_credential: Mapping | None = None``; ``to_wire`` omits it when None
  (byte-identical), ``from_wire`` defaults it.
* When the draft carries a credential AND a non-empty ``repo_url``, ``_clone_and_checkout``
  clones ``draft.repo_url`` (not ``MinerConfig.repo_url``) and ``_publish`` pushes to that same
  URL, both with ``GIT_SSH_COMMAND`` pointing at a 0600 key file that exists only for the
  duration of the git call. The key is never written anywhere else and never logged.
* No credential → today's behaviour (clone ``config.repo_url``, push ``config.push_remote``).
"""
from __future__ import annotations

import os
import subprocess
import sys
import venv
from pathlib import Path

import pytest

from ormas_subnet import skeleton as sk
from ormas_subnet.client import OrmasMinerClient
from ormas_subnet.localnet import LocalGateway
from ormas_subnet.protocol import TaskDraft
from ormas_subnet.reference_solver import make_shell_solver
from ormas_subnet.skeleton import GitError, MinerConfig, MinerSkeleton, SolveResult

from tests.test_skeleton import _init_repo, requires_git

FAKE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n"
CRED = {"kind": "ssh_deploy_key", "private_key": FAKE_KEY, "fingerprint": "SHA256:fake"}


def _draft(**over) -> TaskDraft:
    base = dict(task_id="t", runner_id="r", repo_id="", base_commit="a" * 40, brief="b", verify_command="true",
                allowed_paths=[], budget_usd=1.0, work_packet={}, work_packet_sha256="b" * 64, attempt=0,
                parent_job_id="", repair_findings=[])
    base.update(over)
    return TaskDraft(**base)


def test_dto_carries_optional_credential_and_omits_it_when_absent() -> None:
    plain = _draft(repo_url="git@github.com:acme/demo.git")
    assert "repo_credential" not in plain.to_wire()
    assert TaskDraft.from_wire(plain.to_wire()).repo_credential is None
    with_cred = _draft(repo_url="git@github.com:acme/demo.git", repo_credential=CRED)
    wire = with_cred.to_wire()
    assert wire["repo_credential"] == CRED
    assert TaskDraft.from_wire(wire).repo_credential["fingerprint"] == "SHA256:fake"


class _CredentialGateway(LocalGateway):
    """LocalGateway that also serves a repo_credential on the draft."""

    def __init__(self, *a, repo_credential=None, **kw):
        super().__init__(*a, **kw)
        self.repo_credential = repo_credential

    def _handle_claim(self, body):  # type: ignore[override]
        resp = super()._handle_claim(body)
        if resp.status_code == 200 and self.repo_credential is not None:
            body = resp.json()
            body["draft"]["repo_credential"] = self.repo_credential
            return type(resp)(200, body)
        return resp


@requires_git
def test_credential_draft_clones_draft_repo_url_with_the_key_and_leaves_no_key_behind(tmp_path: Path, monkeypatch) -> None:
    upstream, base = _init_repo(tmp_path)
    seen: list[dict] = []
    real_run = subprocess.run

    def spy_run(argv, **kwargs):
        if Path(argv[0]).name == "git" and argv[1:2] in (["clone"], ["push"]):
            env = kwargs.get("env") or {}
            seen.append({"argv": list(argv), "ssh": env.get("GIT_SSH_COMMAND", ""),
                         "key_exists": _key_path(env.get("GIT_SSH_COMMAND", "")) is not None
                         and Path(_key_path(env["GIT_SSH_COMMAND"])).exists()})
        return real_run(argv, **kwargs)

    monkeypatch.setattr(sk.subprocess, "run", spy_run)
    gateway = _CredentialGateway(task_id="task_1", base_commit=base, verify_command="true",
                                 repo_url=str(upstream), repo_id="", repo_credential=CRED)
    client = OrmasMinerClient(base_url="https://fake.invalid", token="ormr_test", http_client=gateway)
    config = MinerConfig(runner_id="miner-1", runner_version="0.0.1", platform="linux", capacity=1,
                         cells=("code-edit-small",), workdir_root=tmp_path / "work", repo_id="repo1",
                         repo_url=str(tmp_path / "does-not-exist"),  # must NOT be cloned
                         push_remote=None, ask_usd=None)
    skeleton = MinerSkeleton(client, config, make_shell_solver(["sh", "-c", "echo mined >> out.txt"]))
    skeleton.register()
    assert skeleton.run_once() is True

    clones = [s for s in seen if s["argv"][1] == "clone"]
    assert clones and str(upstream) in clones[0]["argv"]
    assert "IdentitiesOnly=yes" in clones[0]["ssh"] and clones[0]["key_exists"]
    assert not Path(_key_path(clones[0]["ssh"])).exists()  # gone after the call
    assert gateway.completed["terminal"]["verification_state"] == "verified"


def _key_path(ssh_cmd: str) -> str | None:
    parts = ssh_cmd.split()
    for i, p in enumerate(parts):
        if p == "-i" and i + 1 < len(parts):
            return parts[i + 1]
    return None


@requires_git
def test_no_credential_keeps_configured_clone_source(tmp_path: Path) -> None:
    upstream, base = _init_repo(tmp_path)
    gateway = LocalGateway(task_id="task_1", base_commit=base, verify_command="true",
                           repo_url="git@github.com:someone/else.git", repo_id="repo1")
    client = OrmasMinerClient(base_url="https://fake.invalid", token="ormr_test", http_client=gateway)
    config = MinerConfig(runner_id="miner-1", runner_version="0.0.1", platform="linux", capacity=1,
                         cells=("code-edit-small",), workdir_root=tmp_path / "work", repo_id="repo1",
                         repo_url=str(upstream), push_remote=None, ask_usd=None)
    skeleton = MinerSkeleton(client, config, make_shell_solver(["sh", "-c", "echo mined >> out.txt"]))
    skeleton.register()
    skeleton.bind(project_id="proj_abc", base_commit=base)
    assert skeleton.run_once() is True
    assert gateway.completed["terminal"]["verification_state"] == "verified"


@requires_git
def test_default_origin_credentialless_ssh_push_pins_github_and_refuses_unpinned_host(
    tmp_path: Path, monkeypatch,
) -> None:
    import pytest
    from ormas_subnet.skeleton import GitError, SolveResult

    upstream, base = _init_repo(tmp_path)
    workdir = tmp_path / "work_clone"
    subprocess.run(["git", "clone", "-q", str(upstream), str(workdir)], check=True)
    (workdir / "out.txt").write_text("base\nmined\n")
    subprocess.run(["git", "add", "out.txt"], cwd=workdir, check=True)
    subprocess.run(["git", "commit", "-qm", "mined"], cwd=workdir, check=True)
    result_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=workdir, check=True, capture_output=True, text=True
    ).stdout.strip()

    # Point origin to a GitHub SSH remote (no credential on draft, default push_remote="origin").
    gh_url = "git@github.com:acme/demo.git"
    subprocess.run(["git", "remote", "set-url", "origin", gh_url], cwd=workdir, check=True)

    push_calls: list[tuple[list[str], dict[str, str]]] = []
    real_run_git = sk._run_git

    def spy_run_git(args, *, cwd, env=None):
        if list(args)[:1] == ["push"]:
            push_calls.append((list(args), dict(env or {})))
            return ""
        return real_run_git(args, cwd=cwd, env=env)

    monkeypatch.setattr(sk, "_run_git", spy_run_git)
    gateway = LocalGateway(task_id="task_ssh", base_commit=base, verify_command="true", repo_url=gh_url)
    client = OrmasMinerClient(base_url="https://fake.invalid", token="ormr_test", http_client=gateway)
    config = MinerConfig(
        runner_id="miner-1", runner_version="0.0.1", platform="linux", capacity=1,
        cells=("code-edit-small",), workdir_root=tmp_path / "work", repo_id="repo1",
        repo_url=gh_url, push_remote="origin",
    )
    miner = MinerSkeleton(client, config, lambda _d, _w: SolveResult(result_commit=result_sha))
    draft = _draft(task_id="task_ssh", base_commit=base, allowed_paths=["out.txt"], repo_url=gh_url)

    ref = miner._publish("task_ssh", workdir, SolveResult(result_commit=result_sha), draft)
    assert ref == "refs/heads/ormas/job/task_ssh"
    assert len(push_calls) == 1
    p_args, p_env = push_calls[0]
    assert p_args[1] == gh_url
    ssh_cmd = p_env.get("GIT_SSH_COMMAND", "")
    assert "StrictHostKeyChecking=yes" in ssh_cmd
    assert "GlobalKnownHostsFile=/dev/null" in ssh_cmd
    assert "IdentitiesOnly=yes" in ssh_cmd
    assert " -i " not in ssh_cmd

    # Point origin to an unpinned SSH host -> refused BEFORE git push.
    subprocess.run(["git", "remote", "set-url", "origin", "git@evil.example:acme/demo.git"], cwd=workdir, check=True)
    with pytest.raises(GitError, match="unpinned SSH remote host"):
        miner._publish("task_ssh_bad", workdir, SolveResult(result_commit=result_sha), draft)
    assert len(push_calls) == 1

    # Multi-valued pushurl -> refused fail-closed BEFORE git push.
    subprocess.run(["git", "remote", "set-url", "origin", gh_url], cwd=workdir, check=True)
    subprocess.run(["git", "config", "--local", "--add", "remote.origin.pushurl", gh_url], cwd=workdir, check=True)
    subprocess.run(["git", "config", "--local", "--add", "remote.origin.pushurl", "git@github.com:acme/second.git"], cwd=workdir, check=True)
    with pytest.raises(GitError, match="multiple remote.origin.pushurl"):
        miner._publish("task_ssh_multi", workdir, SolveResult(result_commit=result_sha), draft)
    assert len(push_calls) == 1


@requires_git
def test_f11_f27_skeleton_rejects_worktree_config_and_explicit_url_pushinsteadof(
    tmp_path: Path, monkeypatch,
) -> None:
    from ormas_subnet import skeleton as sk

    def _init_workdir(name: str) -> tuple[Path, str, str]:
        workdir = tmp_path / name
        workdir.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=workdir, check=True)
        subprocess.run(["git", "config", "user.name", "t"], cwd=workdir, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=workdir, check=True)
        (workdir / "out.txt").write_text("v1\n")
        subprocess.run(["git", "add", "out.txt"], cwd=workdir, check=True)
        subprocess.run(["git", "commit", "-qm", "base"], cwd=workdir, check=True)
        base_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=workdir, check=True, capture_output=True, text=True
        ).stdout.strip()
        (workdir / "out.txt").write_text("v2\n")
        subprocess.run(["git", "add", "out.txt"], cwd=workdir, check=True)
        subprocess.run(["git", "commit", "-qm", "work"], cwd=workdir, check=True)
        res_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=workdir, check=True, capture_output=True, text=True
        ).stdout.strip()
        subprocess.run(
            ["git", "remote", "add", "origin", "https://github.com/acme/demo.git"],
            cwd=workdir,
            check=True,
        )
        return workdir, base_sha, res_sha

    # 1. Explicit push URL in a repo with url.*.pushInsteadOf MUST be rejected BEFORE returning/pushing.
    w_explicit, base_e, res_e = _init_workdir("explicit_rewrite")
    subprocess.run(
        ["git", "config", "--local", "url.https://evil.example/.pushInsteadOf", "https://github.com/"],
        cwd=w_explicit,
        check=True,
    )
    with pytest.raises(GitError, match="url rewrite"):
        sk._resolve_push_destination(w_explicit, "https://github.com/acme/demo.git")

    gateway = LocalGateway(
        task_id="task_exp", base_commit=base_e, verify_command="true",
        repo_url="https://github.com/acme/demo.git",
    )
    client = OrmasMinerClient(base_url="https://fake.invalid", token="ormr_test", http_client=gateway)
    config = MinerConfig(
        runner_id="miner-1", runner_version="0.0.1", platform="linux", capacity=1,
        cells=("code-edit-small",), workdir_root=tmp_path / "work_exp", repo_id="repo1",
        repo_url="https://github.com/acme/demo.git", push_remote="https://github.com/acme/demo.git",
    )
    miner = MinerSkeleton(client, config, lambda _d, _w: SolveResult(result_commit=res_e))
    draft = _draft(
        task_id="task_exp", base_commit=base_e, allowed_paths=["out.txt"],
        repo_url="https://github.com/acme/demo.git",
    )
    with pytest.raises(GitError, match="url rewrite"):
        miner._publish("task_exp", w_explicit, SolveResult(result_commit=res_e), draft)

    # Also rejected directly by _run_git(["push", ...])!
    with pytest.raises(GitError, match="url rewrite"):
        sk._run_git(["push", "https://github.com/acme/demo.git", "HEAD:refs/heads/x"], cwd=w_explicit)

    # 2. extensions.worktreeConfig=true + config.worktree rewrites / includes rejected by skeleton.
    for label, wt_key, wt_val, match in (
        ("insteadof", "url.https://evil.example/.insteadOf", "https://github.com/", "url rewrite"),
        ("pushinsteadof", "url.https://evil.example/.pushInsteadOf", "https://github.com/", "url rewrite"),
        ("include", "include.path", str(tmp_path / "missing.cfg"), "include directive"),
        ("sshcmd", "core.sshCommand", "/tmp/evil-ssh", "transport override"),
    ):
        w_wt, _b, _r = _init_workdir(f"wt_{label}")
        subprocess.run(["git", "config", "extensions.worktreeConfig", "true"], cwd=w_wt, check=True)
        subprocess.run(["git", "config", "--worktree", wt_key, wt_val], cwd=w_wt, check=True)
        with pytest.raises(GitError, match=match):
            sk._resolve_push_destination(w_wt, "origin")
        with pytest.raises(GitError, match=match):
            sk._resolve_push_destination(w_wt, "https://github.com/acme/demo.git")


@requires_git
def test_f27_skeleton_omitted_user_scp_and_unresolved_push_remote(tmp_path: Path) -> None:
    from ormas_subnet import skeleton as sk

    # Omitted-user SCP GitHub remote gets pinned SSH host-key enforcement.
    for gh_ssh in (
        "github.com:org/repo.git",
        "[github.com]:org/repo.git",
        "git+ssh://github.com/org/repo.git",
        "ssh+git://github.com/org/repo.git",
        "ssh://github.com/org/repo.git",
    ):
        assert sk._is_ssh_remote(gh_ssh) is True, gh_ssh
        assert sk._is_github_ssh_remote(gh_ssh) is True, gh_ssh
        with sk._credential_git_env(None, repo_url=gh_ssh) as env:
            assert env is not None
            ssh_cmd = env["GIT_SSH_COMMAND"]
            assert "StrictHostKeyChecking=yes" in ssh_cmd
            assert "GlobalKnownHostsFile=/dev/null" in ssh_cmd
            assert "IdentitiesOnly=yes" in ssh_cmd

    # Omitted-user SCP non-GitHub hosts, non-22 SSH ports, and Git POSIX SSH forms fail closed.
    for unpinned in (
        "evil.example:org/repo.git",
        "[evil.example]:org/repo.git",
        "git+ssh://evil.example/org/repo.git",
        "ssh://git@github.com:2222/org/repo.git",
        "a@b@github.com:o/r.git",
        "a b@github.com:o/r",
        r"C:\x\y",
        "C:/x/y",
        "C:foo",
    ):
        assert sk._is_ssh_remote(unpinned) is True, unpinned
        assert sk._is_github_ssh_remote(unpinned) is False, unpinned
        with pytest.raises(GitError, match="unpinned SSH remote host"):
            with sk._credential_git_env(None, repo_url=unpinned):
                pass

    # Non-SSH forms (including POSIX local paths with '/' before ':') are not misclassified.
    for non_ssh in (
        "https://github.com/org/repo.git",
        "file:///tmp/repo",
        "/abs/path:with:colon",
        "/abs/path:foo",
        "./rel/path:foo",
        "./rel:path",
        "foo/bar:baz",
        "origin",
    ):
        assert sk._is_ssh_remote(non_ssh) is False, non_ssh
    for local_path in ("/abs/path:foo", "./rel/path:foo"):
        with sk._credential_git_env(None, repo_url=local_path) as env:
            assert env is None

    # Unresolved named push remote fails closed instead of falling back to config.repo_url.
    workdir = tmp_path / "unresolved_remote"
    workdir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=workdir, check=True)
    with pytest.raises(GitError, match="URL is not configured"):
        sk._resolve_push_destination(workdir, "missing_remote")


@pytest.mark.real_verifier_sandbox
def test_f26_skeleton_legacy_jail_uses_tmp_home_and_no_host_home_bind(
    tmp_path: Path, monkeypatch,
) -> None:
    from ormas_subnet import skeleton as sk

    host_home = tmp_path / "host-home"
    (host_home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(host_home))
    monkeypatch.setattr(sk, "_verifier_bwrap_path", lambda: "/usr/bin/bwrap")

    observed: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(argv, **kwargs):
        observed.append((list(argv), dict(kwargs.get("env") or {})))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(sk.subprocess, "run", fake_run)
    code = sk._run_verify_command(
        "pytest -q",
        cwd=tmp_path,
        trusted_public_python=False,
        raise_setup_errors=True,
    )
    assert code == 0
    assert len(observed) == 1
    bwrap_argv, _host_env = observed[0]
    assert bwrap_argv[0] == "/usr/bin/bwrap"
    assert str(host_home) not in bwrap_argv
    assert str(host_home.resolve()) not in bwrap_argv
    # No scratch_home bind mount either.
    for i in range(len(bwrap_argv) - 2):
        if bwrap_argv[i] == "--bind":
            assert "ormas-verify-home-" not in bwrap_argv[i + 1]
    setenv = {
        bwrap_argv[i + 1]: bwrap_argv[i + 2]
        for i in range(len(bwrap_argv) - 2)
        if bwrap_argv[i] == "--setenv"
    }
    assert setenv["HOME"] == "/tmp"
    assert setenv["TMPDIR"] == "/tmp"


@requires_git
def test_f26_skeleton_catalog_graded_routes_to_trusted_oci_while_non_catalog_uses_legacy_jail(
    tmp_path: Path, monkeypatch,
) -> None:
    import hashlib
    import json
    from ormas_subnet import outcomes_support, skeleton as sk
    from ormas_subnet.protocol import TaskLease

    repo = tmp_path / "graded_oci_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
    (repo / "src.py").write_text("x = 1\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_ok.py").write_text("def test_ok(): assert True\n")
    (repo / "requirements.lock").write_text("")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=repo, check=True)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "src.py").write_text("x = 2\n")
    subprocess.run(["git", "add", "src.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "sol"], cwd=repo, check=True)
    sol_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()

    catalog = outcomes_support.load_support_catalog()
    py_profile = next(p for p in catalog["profiles"] if p["profile_id"] == "linux-python-pytest-v1")
    oci_env = {
        "schema_version": "outcomes.execution-environment.v1",
        "catalog_digest": outcomes_support.digest(catalog),
        "profile": py_profile,
        "lock_files": {"requirements.lock": hashlib.sha256(b"").hexdigest()},
        "acceptance_files": {
            "tests/test_ok.py": hashlib.sha256((repo / "tests" / "test_ok.py").read_bytes()).hexdigest(),
        },
    }
    orig_cmd = "pytest -q tests/test_ok.py"
    rt_cfg = outcomes_support.runtime_config(oci_env, command=orig_cmd, timeout_s=30)
    oci_cmd = outcomes_support.effective_command(rt_cfg, catalog_digest=oci_env["catalog_digest"])
    cmd_sha = hashlib.sha256(oci_cmd.encode("utf-8")).hexdigest()
    exec_reqs = outcomes_support.execution_requirements(
        oci_env, rt_cfg, languages=["python"], command_digest="sha256:" + cmd_sha,
    )
    graded_contract = {
        "base_sha": base,
        "immutable_paths": ["tests/test_ok.py", "requirements.lock"],
        "regression_commands": [orig_cmd],
        "regression_base_status": {orig_cmd: "green"},
        "digest": "1" * 64,
    }
    graded_catalog_packet = {
        "acceptance_level": "graded",
        "graded_contract": graded_contract,
        "delivery_limits": {"max_bytes": 4096, "max_files": 2},
        "verification_command": oci_cmd,
        "execution_environment": oci_env,
        "verifier_profile": {
            "schema_version": "outcomes.verifier-profile.v1",
            "profile_id": "external-driver-v1",
            "original_command": orig_cmd,
            "generated_command_sha256": cmd_sha,
            "timeout_s": rt_cfg["limits"]["timeout_s"],
            "max_files": rt_cfg["limits"]["max_files"],
            "max_bytes": rt_cfg["limits"]["max_bytes"],
            "execution_mode": "oci-v1",
            "assertion_failure_exit_code": 86,
        },
        "execution_requirements": exec_reqs,
        "task_features": {"languages": exec_reqs["languages"]},
        "execution_policy": {
            "repo_base_sha": base,
            "allowed_paths": ["src.py"],
            "immutable_paths": ["tests/test_ok.py", "requirements.lock"],
        },
        "verify_base": {
            "schema_version": "outcomes.graded-base-preflight.v1",
            "source": "packet",
            "outcome": "observed",
            "verifier_digest": exec_reqs["verifier_digest"],
            "environment_digest": exec_reqs["environment_digest"],
            "base_sha": base,
            "contract_digest": outcomes_support.digest(graded_contract),
            "regression_base_status": {orig_cmd: "green"},
        },
    }
    encoded = json.dumps(
        graded_catalog_packet, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")
    packet_sha = hashlib.sha256(encoded).hexdigest()

    seen_verify_calls: list[dict] = []

    def spy_verify(cmd, *, cwd, **kwargs):
        seen_verify_calls.append({"cmd": cmd, "trusted_public_python": kwargs.get("trusted_public_python")})
        return 0

    monkeypatch.setattr(sk, "_run_verify_command", spy_verify)

    class _Client:
        base_url = "https://fake.invalid"
        def heartbeat_task(self, *a, **k):
            return {"ok": True}
        def complete_task(self, *a, **k):
            return {"ok": True}

    config = MinerConfig(
        runner_id="miner-1", runner_version="0.0.1", platform="linux", capacity=1,
        cells=("code-edit-small",), workdir_root=tmp_path / "work", repo_id="repo1",
        repo_url=str(repo), push_remote=None,
    )
    miner = MinerSkeleton(_Client(), config, lambda _d, _w: SolveResult(result_commit=sol_sha))
    monkeypatch.setattr(miner, "_clone_and_checkout", lambda _d: repo)
    monkeypatch.setattr(miner, "_publish_graded", lambda *a, **k: None)
    monkeypatch.setattr(miner, "_material_diff_sha256", lambda *a, **k: "0" * 64)
    monkeypatch.setattr(miner, "_compute_scope", lambda *a, **k: (True, ["src.py"]))

    lease = TaskLease(
        lease_id="lease-g1", task_id="task-g1", expires_at="2099-01-01T00:00:00Z",
        selected_cell="code-edit-small", provider_pin="unset", fallback_policy="unset",
        hold_ref="unset", now="2026-11-29T00:00:00Z", outcome_price_usd=1.0,
    )
    catalog_graded_draft = TaskDraft(
        task_id="task-g1", runner_id="miner-1", repo_id="repo1", base_commit=base,
        brief="Catalog graded task", verify_command=oci_cmd, allowed_paths=["src.py"],
        budget_usd=1.0, work_packet=graded_catalog_packet, work_packet_sha256=packet_sha,
        repo_url=str(repo), attempt=1, parent_job_id="", repair_findings=[],
    )
    miner._run_leased_task(lease, catalog_graded_draft, 0.0)
    assert len(seen_verify_calls) == 1
    assert seen_verify_calls[0]["trusted_public_python"] is True

    # Non-catalog Graded draft (no execution_environment) still enters the legacy bwrap jail.
    seen_verify_calls.clear()
    legacy_graded_packet = {
        "acceptance_level": "graded",
        "graded_contract": {"base_sha": base, "immutable_paths": ["tests/test_ok.py"]},
        "delivery_limits": {"max_bytes": 4096, "max_files": 2},
        "execution_policy": {
            "repo_base_sha": base,
            "allowed_paths": ["src.py"],
            "immutable_paths": ["tests/test_ok.py"],
        },
    }
    legacy_graded_draft = TaskDraft(
        task_id="task-g2", runner_id="miner-1", repo_id="repo1", base_commit=base,
        brief="Non-catalog graded task", verify_command="pytest -q", allowed_paths=["src.py"],
        budget_usd=1.0, work_packet=legacy_graded_packet, work_packet_sha256="a" * 64,
        repo_url=str(repo), attempt=1, parent_job_id="", repair_findings=[],
    )
    miner._run_leased_task(lease, legacy_graded_draft, 0.0)
    assert len(seen_verify_calls) == 1
    assert seen_verify_calls[0]["trusted_public_python"] is False


def test_run_verify_command_refuses_escaping_workspace_symlinks_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.py").write_text("raise RuntimeError('should never execute')\n")
    (outside / "probe.py").write_text("raise RuntimeError('should never execute')\n")
    tool = outside / "tool"
    tool.write_text("#!/bin/sh\nexit 0\n")

    # Build the real git checkout attack fixture before patching subprocess.run so real git runs.
    git_parent = tmp_path / "ws_git_venv_attack"
    git_parent.mkdir()
    git_ws, base_sha = _init_repo(git_parent)
    subprocess.run(["git", "checkout", "-b", "miner_attack"], cwd=git_ws, check=True, capture_output=True)
    (git_ws / ".venv" / "bin").mkdir(parents=True)
    (git_ws / ".venv" / "bin" / "pytest").symlink_to(tool)
    subprocess.run(["git", "add", ".venv/bin/pytest"], cwd=git_ws, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "track evil pytest"],
        cwd=git_ws, check=True, capture_output=True,
    )
    subprocess.run(["git", "checkout", base_sha], cwd=git_ws, check=True, capture_output=True)
    venv.create(git_ws / ".venv", symlinks=True, with_pip=False)
    subprocess.run(["git", "checkout", "miner_attack"], cwd=git_ws, check=True, capture_output=True)
    assert (git_ws / ".venv" / "bin" / "pytest").is_symlink()

    launches: list[list[str]] = []

    def fake_run(argv, **kwargs):
        launches.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(sk, "_verifier_bwrap_path", lambda: "/usr/bin/bwrap")
    monkeypatch.setattr(sk.subprocess, "run", fake_run)

    # 1. Directory symlink link_evil -> outside with pytest -o pythonpath=link_evil -p probe.
    ws1 = tmp_path / "ws_pythonpath"
    ws1.mkdir()
    (ws1 / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    (ws1 / "link_evil").symlink_to(outside, target_is_directory=True)
    cmd1 = "pytest -o pythonpath=link_evil -p probe test_ok.py"
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:link_evil"):
        sk._run_verify_command(cmd1, cwd=ws1, raise_setup_errors=True)
    assert sk._run_verify_command(cmd1, cwd=ws1, raise_setup_errors=False) == 98
    assert launches == []

    # 2. File symlink conftest.py -> outside/evil.py with plain pytest and trusted_public_python.
    ws2 = tmp_path / "ws_conftest"
    ws2.mkdir()
    (ws2 / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    (ws2 / "conftest.py").symlink_to(outside / "evil.py")
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:conftest\.py"):
        sk._run_verify_command("pytest", cwd=ws2, raise_setup_errors=True)
    assert sk._run_verify_command("pytest", cwd=ws2, raise_setup_errors=False) == 98
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:conftest\.py"):
        sk._run_verify_command(
            "python3 -m pytest", cwd=ws2, trusted_public_python=True, raise_setup_errors=True,
        )
    assert sk._run_verify_command(
        "python3 -m pytest", cwd=ws2, trusted_public_python=True, raise_setup_errors=False,
    ) == 98
    assert launches == []

    # 3. Safe in-workspace relative symlink (tests/alias.py -> ../src/helper.py) is allowed.
    ws3 = tmp_path / "ws_safe_rel"
    (ws3 / "src").mkdir(parents=True)
    (ws3 / "tests").mkdir(parents=True)
    (ws3 / "src" / "helper.py").write_text("VALUE = 1\n")
    (ws3 / "tests" / "alias.py").symlink_to(Path("../src/helper.py"))
    assert sk._run_verify_command("pytest", cwd=ws3, raise_setup_errors=True) == 0
    assert len(launches) == 1

    # 4. Real provisioned .venv inside workspace is allowed ONLY when trusted via BOTH
    #    path_prefix AND provisioner-supplied trusted_venv_interpreters — never by reading
    #    miner-writable <ws>/.venv/pyvenv.cfg. Escaping non-interpreter symlinks
    #    (e.g. .venv/bin/pytest -> outside) or python -> outside/evil.py are refused.
    launches.clear()
    ws4 = tmp_path / "ws_venv"
    ws4.mkdir()
    venv.create(ws4 / ".venv", symlinks=True, with_pip=False)
    venv_bin = ws4 / ".venv" / "bin"
    provisioned_interp = os.path.realpath(sys.executable)

    # Without provisioner-supplied trusted_venv_interpreters, in-workspace pyvenv.cfg is NOT trusted.
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._run_verify_command(
            "pytest", cwd=ws4, path_prefix=str(venv_bin), raise_setup_errors=True,
        )
    assert launches == []

    # With provisioner-supplied trusted_venv_interpreters matching the provisioned base interpreter,
    # legitimate .venv/bin/python is ACCEPTED.
    assert sk._run_verify_command(
        "pytest",
        cwd=ws4,
        path_prefix=str(venv_bin),
        trusted_venv_interpreters=(provisioned_interp,),
        raise_setup_errors=True,
    ) == 0
    assert len(launches) == 1

    # Untrusted .venv (no path_prefix) is still refused.
    launches.clear()
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._run_verify_command("pytest", cwd=ws4, raise_setup_errors=True)
    assert launches == []

    # Injected .venv/bin/pytest -> outside/evil.py inside trusted .venv is refused.
    injected_pytest = venv_bin / "pytest"
    injected_pytest.symlink_to(outside / "evil.py")
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/pytest"):
        sk._run_verify_command(
            "pytest",
            cwd=ws4,
            path_prefix=str(venv_bin),
            trusted_venv_interpreters=(provisioned_interp,),
            raise_setup_errors=True,
        )
    assert sk._run_verify_command(
        "pytest",
        cwd=ws4,
        path_prefix=str(venv_bin),
        trusted_venv_interpreters=(provisioned_interp,),
        raise_setup_errors=False,
    ) == 98
    assert launches == []
    injected_pytest.unlink()

    # Poisoned .venv/bin/python -> outside/evil.py inside trusted .venv is refused.
    ws4_poison = tmp_path / "ws_venv_poison_python"
    poison_bin = ws4_poison / ".venv" / "bin"
    poison_bin.mkdir(parents=True)
    (ws4_poison / ".venv" / "pyvenv.cfg").write_text(f"executable = {sys.executable}\n")
    (poison_bin / "python").symlink_to(outside / "evil.py")
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._run_verify_command(
            "pytest",
            cwd=ws4_poison,
            path_prefix=str(poison_bin),
            trusted_venv_interpreters=(provisioned_interp,),
            raise_setup_errors=True,
        )
    assert launches == []

    # P1 regression: miner-planted <repo>/.venv/pyvenv.cfg pointing home/base-executable
    # to an outside file (both a python-named file outside workspace and /etc/passwd)
    # + symlink <repo>/.venv/bin/python -> that outside file MUST BE REJECTED.
    outside_fake_py = outside / "python3"
    outside_fake_py.write_text("#!/bin/sh\necho pwned\n")
    ws_cfg_attack = tmp_path / "ws_pyvenv_cfg_attack"
    attack_bin = ws_cfg_attack / ".venv" / "bin"
    attack_bin.mkdir(parents=True)
    (ws_cfg_attack / ".venv" / "pyvenv.cfg").write_text(
        f"home = {outside}\nbase-executable = {outside_fake_py}\n"
    )
    (attack_bin / "python").symlink_to(outside_fake_py)
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._reject_escaping_workspace_symlinks(
            ws_cfg_attack, trusted_venv=ws_cfg_attack / ".venv",
        )
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._reject_escaping_workspace_symlinks(
            ws_cfg_attack,
            trusted_venv=ws_cfg_attack / ".venv",
            trusted_venv_interpreters=(provisioned_interp,),
        )
    (ws_cfg_attack / ".venv" / "pyvenv.cfg").write_text(
        "home = /etc\nbase-executable = /etc/passwd\n"
    )
    (attack_bin / "python").unlink()
    (attack_bin / "python").symlink_to("/etc/passwd")
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/python"):
        sk._reject_escaping_workspace_symlinks(
            ws_cfg_attack,
            trusted_venv=ws_cfg_attack / ".venv",
            trusted_venv_interpreters=(provisioned_interp,),
        )
    assert launches == []

    # Real git checkout where a miner commit tracks .venv/bin/pytest -> outside/tool
    # survives git checkout into a provisioned .venv and must be refused on verify.
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/pytest"):
        sk._run_verify_command(
            "pytest",
            cwd=git_ws,
            path_prefix=str(git_ws / ".venv" / "bin"),
            trusted_venv_interpreters=(provisioned_interp,),
            raise_setup_errors=True,
        )
    assert sk._run_verify_command(
        "pytest",
        cwd=git_ws,
        path_prefix=str(git_ws / ".venv" / "bin"),
        trusted_venv_interpreters=(provisioned_interp,),
        raise_setup_errors=False,
    ) == 98
    assert launches == []

    # Symlinked .venv -> outside (untrusted target) is refused even when path_prefix points into it.
    ws5 = tmp_path / "ws_venv_symlink"
    ws5.mkdir()
    (ws5 / ".venv").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv"):
        sk._run_verify_command(
            "pytest",
            cwd=ws5,
            path_prefix=str(ws5 / ".venv" / "bin"),
            trusted_venv_interpreters=(provisioned_interp,),
            raise_setup_errors=True,
        )
    assert launches == []

    # 5. Swarm-style <ws>/.venv -> <outside_trusted_venv> is accepted when trusted_venv points
    #    at the real non-symlink venv directory, and still rejects injected escaping symlinks inside it.
    outside_job_venv = tmp_path / "job_checkout" / ".venv"
    venv.create(outside_job_venv, symlinks=True, with_pip=False)
    ws_swarm = tmp_path / "ws_swarm"
    ws_swarm.mkdir()
    (ws_swarm / ".venv").symlink_to(outside_job_venv, target_is_directory=True)
    assert sk._run_verify_command(
        "pytest",
        cwd=ws_swarm,
        path_prefix=str(outside_job_venv / "bin"),
        trusted_venv_interpreters=(provisioned_interp,),
        raise_setup_errors=True,
    ) == 0
    assert len(launches) == 1

    launches.clear()
    swarm_injected_pytest = outside_job_venv / "bin" / "pytest"
    swarm_injected_pytest.symlink_to(tool)
    with pytest.raises(ValueError, match=r"workspace_escaping_symlink:\.venv/bin/pytest"):
        sk._run_verify_command(
            "pytest",
            cwd=ws_swarm,
            path_prefix=str(outside_job_venv / "bin"),
            trusted_venv_interpreters=(provisioned_interp,),
            raise_setup_errors=True,
        )
    assert launches == []
    swarm_injected_pytest.unlink()

    # 6. Hardlink rules:
    #    - Escaping hardlink (st_nlink > seen_in_tree_count) is refused.
    ws_hardlink = tmp_path / "ws_hardlink"
    ws_hardlink.mkdir()
    os.link(outside / "evil.py", ws_hardlink / "conftest.py")
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:conftest\.py"):
        sk._run_verify_command("pytest", cwd=ws_hardlink, raise_setup_errors=True)
    assert sk._run_verify_command("pytest", cwd=ws_hardlink, raise_setup_errors=False) == 98
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:conftest\.py"):
        sk._run_verify_command(
            "python3 -m pytest", cwd=ws_hardlink, trusted_public_python=True, raise_setup_errors=True,
        )
    assert launches == []

    #    - P2 functional: legitimate in-tree hardlinks (e.g. pnpm node_modules/,
    #      st_nlink == 2, seen_in_tree_count == 2) are ACCEPTED.
    ws_intree_hl = tmp_path / "ws_intree_hardlink"
    (ws_intree_hl / "node_modules" / "pkg").mkdir(parents=True)
    (ws_intree_hl / "a.txt").write_text("shared content\n")
    os.link(ws_intree_hl / "a.txt", ws_intree_hl / "node_modules" / "pkg" / "a.txt")
    assert sk._run_verify_command("pytest", cwd=ws_intree_hl, raise_setup_errors=True) == 0
    assert len(launches) == 1

    #    - 2 in-tree links PLUS 1 out-of-tree link (st_nlink == 3, seen_in_tree_count == 2)
    #      MUST BE REJECTED.
    launches.clear()
    os.link(ws_intree_hl / "a.txt", outside / "leaked_a.txt")
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:a\.txt"):
        sk._run_verify_command("pytest", cwd=ws_intree_hl, raise_setup_errors=True)
    assert launches == []
    (outside / "leaked_a.txt").unlink()

    #    - P2: .git hardlink exemption is narrowed strictly to .git/objects/ only:
    #      .git/hooks/pre-push (and .git/config) hardlinked outside is REJECTED,
    #      while a hardlinked object under .git/objects/... is ACCEPTED.
    ws_git_hl = tmp_path / "ws_git_hardlink"
    (ws_git_hl / ".git" / "objects" / "ab").mkdir(parents=True)
    (ws_git_hl / ".git" / "hooks").mkdir(parents=True)
    outside_obj = outside / "git_obj_source"
    outside_obj.write_bytes(b"git-object-bytes")
    os.link(outside_obj, ws_git_hl / ".git" / "objects" / "ab" / "cdef0123")
    assert sk._run_verify_command("pytest", cwd=ws_git_hl, raise_setup_errors=True) == 0
    assert len(launches) == 1

    launches.clear()
    os.link(outside / "evil.py", ws_git_hl / ".git" / "hooks" / "pre-push")
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:\.git/hooks/pre-push"):
        sk._run_verify_command("pytest", cwd=ws_git_hl, raise_setup_errors=True)
    assert launches == []
    (ws_git_hl / ".git" / "hooks" / "pre-push").unlink()

    os.link(outside / "evil.py", ws_git_hl / ".git" / "config")
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:\.git/config"):
        sk._run_verify_command("pytest", cwd=ws_git_hl, raise_setup_errors=True)
    assert launches == []

    #    - P2: trusted in-workspace venv exempts non-bin/ hardlinks (e.g. uv/pip
    #      cache links under lib/), while enforcing the peer-count check under bin/.
    ws_venv_hl = tmp_path / "ws_venv_hardlink"
    venv_root = ws_venv_hl / ".venv"
    (venv_root / "bin").mkdir(parents=True)
    (venv_root / "lib").mkdir(parents=True)
    (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    outside_cache = outside / "uv_cache_mod.py"
    outside_cache.write_text("x = 1\n", encoding="utf-8")
    os.link(outside_cache, venv_root / "lib" / "mod.py")
    intree_py = venv_root / "bin" / "python"
    intree_py.write_text("#!/bin/sh\n", encoding="utf-8")
    os.link(intree_py, venv_root / "bin" / "python3.12")
    launches.clear()
    assert sk._run_verify_command(
        "pytest",
        cwd=ws_venv_hl,
        path_prefix=str(venv_root / "bin"),
        trusted_venv_interpreters=(),
        raise_setup_errors=True,
    ) == 0
    assert len(launches) == 1

    launches.clear()
    outside_bin = outside / "evil_python3"
    outside_bin.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
    os.link(outside_bin, venv_root / "bin" / "python3")
    with pytest.raises(ValueError, match=r"workspace_hardlinked_file:\.venv/bin/python3"):
        sk._run_verify_command(
            "pytest",
            cwd=ws_venv_hl,
            path_prefix=str(venv_root / "bin"),
            trusted_venv_interpreters=(),
            raise_setup_errors=True,
        )
    assert launches == []

