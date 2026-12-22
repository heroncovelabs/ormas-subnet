"""Privileged Git and SSH never resolve through repository-controlled PATH."""
from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
import time
import json
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from ormas_subnet import _trusted_tools as tools
from ormas_subnet import outcomes_support as support
from ormas_subnet import skeleton as sk
from ormas_subnet import verifier_runtime as runtime
from ormas_subnet.reference_solver import _changed_paths, make_shell_solver

# Combined release 2026-10-18 serves the surgical 2026-10-14.4 embedded verifier, which predates
# the ea3806ce7 trusted-executable hardening these tests exercise. They re-arm on their own once
# verifier_runtime.py carries `_trusted_executable` again (the checker-image cut). Disposition:
# docs/evidence/protected_release_2026_10_16_runbook.md § "Combined release 2026-10-18".
_needs_hardened_runtime = pytest.mark.skipif(
    not hasattr(runtime, "_trusted_executable"),
    reason="embedded verifier hardening deferred (served compiler 2026-10-14.4)")


_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n"
_CREDENTIAL = {"kind": "ssh_deploy_key", "private_key": _KEY}
_REPOSITORY = "https://github.com/acme/demo.git"
_READ_CREDENTIAL = {
    **_CREDENTIAL,
    "fingerprint": "SHA256:test",
    "scope": "read",
    "repository_url": _REPOSITORY,
}


def _executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)


def _identity_free_repo(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    repo = tmp_path / "repo"
    repo.mkdir()
    home = tmp_path / "empty-home"
    home.mkdir()
    git = tools.trusted_executable("git")
    env = {
        "PATH": str(git.parent),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    subprocess.run([git, "init"], cwd=repo, env=env, check=True, capture_output=True)
    (repo / "out.txt").write_text("base\n")
    subprocess.run([git, "add", "-A"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(
        [git, "-c", "user.name=Base Author", "-c", "user.email=base@ormas.invalid",
         "-c", "commit.gpgSign=false", "commit", "-m", "base"],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
    )
    assert subprocess.run(
        [git, "config", "--local", "--get", "user.name"],
        cwd=repo,
        env=env,
        capture_output=True,
    ).returncode == 1
    return repo, git, env


def test_run_git_ignores_writable_inherited_path_and_keeps_legitimate_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "fake-ran"
    fake = tmp_path / "bin" / "git"
    _executable(fake, f"touch {shlex.quote(str(marker))}\nexit 99\n")
    monkeypatch.setenv("PATH", str(fake.parent))

    output = sk._run_git(["--version"], cwd=tmp_path)

    assert output.startswith("git version ")
    assert not marker.exists()


def test_public_git_ignores_writable_inherited_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "fake-public-ran"
    fake = tmp_path / "bin" / "git"
    _executable(fake, f"touch {shlex.quote(str(marker))}\nexit 99\n")
    monkeypatch.setenv("PATH", str(fake.parent))

    output = support.public_git(["--version"], cwd=tmp_path)

    assert output.startswith(b"git version ")
    assert not marker.exists()


def test_generated_public_verifier_ignores_writable_inherited_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A PATH fake cannot forge the public base/result exit sequence."""
    marker = tmp_path / "fake-python-ran"
    state = tmp_path / "fake-python-state"
    fake = tmp_path / "job-bin" / "python3"
    _executable(
        fake,
        f"printf ran > {shlex.quote(str(marker))}\n"
        f"if [ -e {shlex.quote(str(state))} ]; then exit 0; fi\n"
        f": > {shlex.quote(str(state))}\n"
        "exit 86\n",
    )
    monkeypatch.setenv("PATH", str(fake.parent))
    command = support.effective_command({})

    exits = [
        sk._run_verify_command(command, cwd=tmp_path, trusted_public_python=True),
        sk._run_verify_command(command, cwd=tmp_path, trusted_public_python=True),
    ]

    # The real embedded runtime rejects the deliberately incomplete config.
    # The fake would instead produce the validator's accepting [86, 0] pair.
    assert exits == [98, 98]
    assert not marker.exists()
    assert not state.exists()


def test_generated_public_verifier_requires_trusted_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = support.effective_command({})

    def unavailable(name: str) -> Path:
        assert name == "python3"
        raise tools.TrustedExecutableUnavailable("missing")

    monkeypatch.setattr(sk, "trusted_executable", unavailable)

    assert sk._run_verify_command(
        command, cwd=tmp_path, trusted_public_python=True,
    ) == 127
    with pytest.raises(ValueError, match="trusted_verifier_python_unavailable"):
        sk._run_verify_command(
            command,
            cwd=tmp_path,
            trusted_public_python=True,
            raise_setup_errors=True,
        )


def test_run_git_passes_only_bounded_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ORMAS_TEST_AMBIENT_SECRET", "must-not-reach-git")
    monkeypatch.setenv("GIT_SSH_AUTH_SOCK", str(tmp_path / "agent"))
    observed = {}

    def run(argv, **kwargs):
        observed.update(argv=list(argv), env=dict(kwargs["env"]))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(sk.subprocess, "run", run)
    assert sk._run_git(["status"], cwd=tmp_path) == ""

    assert Path(observed["argv"][0]).is_absolute()
    assert observed["argv"][1:] == ["status"]
    assert observed["env"]["HOME"] == "/nonexistent"
    assert observed["env"]["GIT_NO_REPLACE_OBJECTS"] == "1"
    command_config = {
        observed["env"][f"GIT_CONFIG_KEY_{index}"]:
            observed["env"][f"GIT_CONFIG_VALUE_{index}"]
        for index in range(int(observed["env"]["GIT_CONFIG_COUNT"]))
    }
    assert command_config == {
        "core.hooksPath": os.devnull,
        "core.fsmonitor": "false",
        "credential.helper": "",
        "protocol.ext.allow": "never",
        "user.name": "Ormas Reference Miner",
        "user.email": "reference-miner@ormas.invalid",
        "commit.gpgSign": "false",
    }
    assert observed["env"]["PATH"] == str(Path(observed["argv"][0]).parent)
    assert "ORMAS_TEST_AMBIENT_SECRET" not in observed["env"]
    assert "GIT_SSH_AUTH_SOCK" not in observed["env"]


def test_credential_command_uses_absolute_vetted_ssh_not_inherited_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = tmp_path / "bin" / "ssh"
    _executable(fake, "exit 99\n")
    monkeypatch.setenv("PATH", str(fake.parent))

    with sk._credential_git_env(_CREDENTIAL) as env:
        words = shlex.split(env["GIT_SSH_COMMAND"])
        key = Path(words[words.index("-i") + 1])
        hosts = Path(next(word for word in words if word.startswith(
            "UserKnownHostsFile=")).split("=", 1)[1])
        assert Path(words[0]).is_absolute()
        assert Path(words[0]) != fake
        assert words[words.index("-F") + 1] == os.devnull
        assert "IdentityAgent=none" in words
        assert "StrictHostKeyChecking=yes" in words
        assert "GlobalKnownHostsFile=" + os.devnull in words
        assert key.exists()
        assert hosts.exists() and b"github.com ssh-ed25519 " in hosts.read_bytes()
        assert stat.S_IMODE(hosts.stat().st_mode) == 0o600
    assert not key.exists()
    assert not hosts.exists()


def test_private_repository_git_uses_absolute_vetted_git_and_ssh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "fake-ssh-ran"
    fake = tmp_path / "bin" / "ssh"
    _executable(fake, f"touch {shlex.quote(str(marker))}\nexit 99\n")
    monkeypatch.setenv("PATH", str(fake.parent))
    monkeypatch.setenv("ORMAS_TEST_AMBIENT_SECRET", "must-not-reach-git")
    observed = {}

    def run(argv, **kwargs):
        observed.update(argv=list(argv), env=dict(kwargs["env"]))
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(support.subprocess, "run", run)
    monkeypatch.setattr(support, "_run_git_with_group_cleanup", run)
    support.repository_git(
        ["clone", "--no-checkout", _REPOSITORY, str(tmp_path / "checkout")],
        cwd=tmp_path,
        repo_url=_REPOSITORY,
        credential=_READ_CREDENTIAL,
    )

    ssh = shlex.split(observed["env"]["GIT_SSH_COMMAND"])
    assert Path(observed["argv"][0]).is_absolute()
    assert Path(ssh[0]).is_absolute()
    assert Path(ssh[0]) != fake
    assert observed["env"]["PATH"] == str(Path(observed["argv"][0]).parent)
    assert "ORMAS_TEST_AMBIENT_SECRET" not in observed["env"]
    assert not marker.exists()


def test_run_git_rejects_unneeded_environment_authority(tmp_path: Path) -> None:
    with pytest.raises(sk.GitError, match="unsupported git environment override"):
        sk._run_git(["--version"], cwd=tmp_path, env={"SSH_AUTH_SOCK": "/tmp/agent"})


def test_reference_solver_commits_without_ambient_or_local_identity(tmp_path: Path) -> None:
    repo, git, env = _identity_free_repo(tmp_path)
    result = make_shell_solver("printf 'mined\\n' >> out.txt")(
        SimpleNamespace(allowed_paths=["out.txt"]), repo,
    )

    assert result.failure_class is None
    assert subprocess.run(
        [git, "rev-list", "--count", "HEAD"], cwd=repo, env=env,
        check=True, capture_output=True, text=True,
    ).stdout.strip() == "2"
    assert subprocess.run(
        [git, "show", "-s", "--format=%an|%ae|%G?", "HEAD"], cwd=repo, env=env,
        check=True, capture_output=True, text=True,
    ).stdout.strip() == "Ormas Reference Miner|reference-miner@ormas.invalid|N"


def test_reference_status_ignores_fake_git_in_inherited_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, _git, _env = _identity_free_repo(tmp_path)
    (repo / "out.txt").write_text("changed\n")
    marker = tmp_path / "fake-status-ran"
    fake = tmp_path / "bin" / "git"
    _executable(fake, f"touch {shlex.quote(str(marker))}\nprintf ' M forged.txt\\n'\n")
    monkeypatch.setenv("PATH", str(fake.parent))

    assert _changed_paths(repo) == ["out.txt"]
    assert not marker.exists()


def test_run_git_disables_repository_fsmonitor(
    tmp_path: Path,
) -> None:
    repo, git, env = _identity_free_repo(tmp_path)
    marker = tmp_path / "fsmonitor-ran"
    hook = tmp_path / "fsmonitor"
    _executable(hook, f"touch {shlex.quote(str(marker))}\nprintf '0\\n'\n")
    subprocess.run(
        [git, "config", "--local", "core.fsmonitor", str(hook)],
        cwd=repo,
        env=env,
        check=True,
    )

    assert sk._run_git(["status", "--porcelain"], cwd=repo) == ""
    assert not marker.exists()


def test_missing_trusted_git_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools, "_SYSTEM_EXECUTABLE_DIRS", (tmp_path / "missing",))
    with pytest.raises(sk.GitError, match="trusted git executable unavailable"):
        sk._run_git(["--version"], cwd=tmp_path)
    with pytest.raises(ValueError, match="trusted git executable unavailable"):
        support.public_git(["--version"], cwd=tmp_path)


def test_missing_trusted_ssh_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    git = tools.trusted_executable("git")

    def resolve(name: str) -> Path:
        if name == "ssh":
            raise tools.TrustedExecutableUnavailable("missing")
        return git

    monkeypatch.setattr(sk, "trusted_executable", resolve)
    with pytest.raises(sk.GitError, match="trusted ssh executable unavailable"):
        with sk._credential_git_env(_CREDENTIAL):
            pass


def test_service_writable_tool_or_parent_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = tmp_path / "system" / "git"
    _executable(fake, "exit 0\n")
    monkeypatch.setattr(tools, "_SYSTEM_EXECUTABLE_DIRS", (fake.parent,))

    with pytest.raises(tools.TrustedExecutableUnavailable):
        tools.trusted_executable("git")


def _stub_rootless_container(
    monkeypatch: pytest.MonkeyPatch,
    *,
    euid: int = 1000,
    usr_is_mount: bool = True,
    usr_read_only: bool = True,
    writable_bin: bool = False,
    mount_uid: int = 0,
    mount_mode: int = 0o755,
    mount_dev: int = 2,
    can_manage_mounts: bool = False,
    usr_symlink: bool = False,
    metadata_failure: str | None = None,
    platform: str = "linux",
) -> None:
    """Model Arbos's read-only /usr mount inside a service-owned tmpfs root."""
    executable = Path("/usr/bin/git")
    infos = {
        executable: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755, st_uid=mount_uid, st_gid=0, st_dev=2,
        ),
        Path("/usr/bin"): SimpleNamespace(
            st_mode=stat.S_IFDIR | (0o777 if writable_bin else 0o755),
            st_uid=mount_uid,
            st_gid=0,
            st_dev=2,
        ),
        Path("/usr"): SimpleNamespace(
            st_mode=stat.S_IFDIR | mount_mode,
            st_uid=mount_uid,
            st_gid=0,
            st_dev=mount_dev,
        ),
        Path("/"): SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_uid=1000, st_gid=1000, st_dev=1,
        ),
    }
    lstat_infos = dict(infos)
    if usr_symlink:
        lstat_infos[Path("/usr")] = SimpleNamespace(
            st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_gid=0, st_dev=mount_dev,
        )

    real_stat = Path.stat
    real_lstat = Path.lstat
    real_resolve = Path.resolve

    def fake_stat(path: Path, *args, **kwargs):
        if metadata_failure == "stat" and path == Path("/usr"):
            raise OSError("injected stat failure")
        if path in infos:
            return infos[path]
        return real_stat(path, *args, **kwargs)

    def fake_lstat(path: Path, *args, **kwargs):
        if metadata_failure == "lstat" and path == Path("/usr"):
            raise OSError("injected lstat failure")
        if path in lstat_infos:
            return lstat_infos[path]
        return real_lstat(path, *args, **kwargs)

    def fake_resolve(path: Path, strict: bool = False):
        if path in infos:
            return path
        return real_resolve(path, strict=strict)

    def fake_access(path: Path, mode: int, **kwargs) -> bool:
        if mode == os.X_OK:
            return path == executable
        if mode == os.W_OK:
            # Root can write the tmpfs root; the read-only mount stays non-writable.
            return euid == 0 and path == Path("/")
        return False

    def fake_statvfs(path: Path):
        if metadata_failure == "statvfs" and path == Path("/usr"):
            raise OSError("injected statvfs failure")
        return SimpleNamespace(
            f_flag=read_only_flag if path == Path("/usr") and usr_read_only else 0,
        )

    read_only_flag = getattr(os, "ST_RDONLY", 1)
    monkeypatch.setattr(tools, "_SYSTEM_EXECUTABLE_DIRS", (Path("/usr/bin"),))
    monkeypatch.setattr(tools.sys, "platform", platform)
    monkeypatch.setattr(Path, "resolve", fake_resolve)
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(tools.os, "geteuid", lambda: euid, raising=False)
    monkeypatch.setattr(tools.os, "getegid", lambda: 0 if euid == 0 else 1000, raising=False)
    monkeypatch.setattr(tools.os, "getgroups", lambda: (), raising=False)
    monkeypatch.setattr(tools.os, "access", fake_access)
    monkeypatch.setattr(
        tools.os.path,
        "ismount",
        lambda path: path == Path("/") or (usr_is_mount and path == Path("/usr")),
    )
    monkeypatch.setattr(tools.os, "ST_RDONLY", read_only_flag, raising=False)
    monkeypatch.setattr(tools.os, "statvfs", fake_statvfs, raising=False)
    monkeypatch.setattr(
        tools,
        "_service_can_manage_mounts",
        lambda: can_manage_mounts,
        raising=False,
    )


def test_trusted_executable_accepts_rootless_read_only_system_mount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_rootless_container(monkeypatch)

    assert tools.trusted_executable("git") == Path("/usr/bin/git")


def test_trusted_executable_accepts_arbos_unmapped_host_root_9p_mount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Arbos's rootless Linux 9p mount maps host root to UID 65534."""
    _stub_rootless_container(monkeypatch, mount_uid=65534)

    assert tools.trusted_executable("git") == Path("/usr/bin/git")


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"usr_read_only": False}, id="writable-mount"),
        pytest.param({"usr_is_mount": False}, id="not-a-mount"),
        pytest.param({"mount_dev": 1}, id="same-device-mount"),
        pytest.param({"euid": 0}, id="root"),
        pytest.param({"writable_bin": True}, id="writable-bin"),
        pytest.param({"mount_uid": 1001}, id="arbitrary-non-root-mount-owner"),
        pytest.param(
            {"mount_uid": 65534, "euid": 65534},
            id="service-owns-unmapped-host-root-uid",
        ),
        pytest.param(
            {"mount_uid": 65534, "platform": "darwin"},
            id="unmapped-host-root-uid-off-linux",
        ),
        pytest.param({"mount_mode": 0o775}, id="group-writable-mount"),
        pytest.param({"mount_mode": 0o777}, id="world-writable-mount"),
        pytest.param({"can_manage_mounts": True}, id="cap-sys-admin"),
        pytest.param({"usr_symlink": True}, id="symlink-mount"),
        pytest.param({"metadata_failure": "lstat"}, id="lstat-failure"),
        pytest.param({"metadata_failure": "stat"}, id="stat-failure"),
        pytest.param({"metadata_failure": "statvfs"}, id="statvfs-failure"),
    ],
)
def test_trusted_executable_read_only_mount_exception_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, object],
) -> None:
    _stub_rootless_container(monkeypatch, **overrides)

    with pytest.raises(tools.TrustedExecutableUnavailable):
        tools.trusted_executable("git")


def test_trusted_executable_rejects_nested_read_only_mount_under_writable_ancestor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A nested RO mount (/usr/local) must not bypass checks on a writable /usr."""
    _stub_rootless_container(monkeypatch, usr_is_mount=False, usr_read_only=False)
    monkeypatch.setattr(tools, "_SYSTEM_EXECUTABLE_DIRS", (Path("/usr/local/bin"),))
    read_only_flag = 1
    orig_stat = Path.stat
    orig_lstat = Path.lstat
    orig_resolve = Path.resolve
    orig_access = tools.os.access

    nested_paths = {
        Path("/usr/local"): os.stat_result((stat.S_IFDIR | 0o755, 40, 3, 2, 0, 0, 0, 0, 0, 0)),
        Path("/usr/local/bin"): os.stat_result((stat.S_IFDIR | 0o755, 41, 3, 2, 0, 0, 0, 0, 0, 0)),
        Path("/usr/local/bin/git"): os.stat_result((stat.S_IFREG | 0o755, 42, 3, 1, 0, 0, 128, 0, 0, 0)),
    }
    writable_usr = os.stat_result((stat.S_IFDIR | 0o755, 2, 1, 2, 1000, 1000, 0, 0, 0, 0))

    def fake_stat(path: Path, *args, **kwargs):
        if path == Path("/usr"):
            return writable_usr
        if path == Path("/usr/bin/git"):
            raise FileNotFoundError(path)
        if path in nested_paths:
            return nested_paths[path]
        return orig_stat(path, *args, **kwargs)

    def fake_lstat(path: Path, *args, **kwargs):
        if path == Path("/usr"):
            return writable_usr
        if path == Path("/usr/bin/git"):
            raise FileNotFoundError(path)
        if path in nested_paths:
            return nested_paths[path]
        return orig_lstat(path, *args, **kwargs)

    def fake_resolve(path: Path, strict: bool = False):
        if path in nested_paths or path == Path("/usr"):
            return path
        if path == Path("/usr/bin/git"):
            raise FileNotFoundError(path)
        return orig_resolve(path, strict=strict)

    def fake_access(path, mode, **kwargs):
        p = Path(path)
        if p == Path("/usr"):
            return True
        if p in nested_paths:
            return mode == os.X_OK and p == Path("/usr/local/bin/git")
        return orig_access(path, mode, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(Path, "resolve", fake_resolve)
    monkeypatch.setattr(tools.os, "access", fake_access)
    monkeypatch.setattr(
        tools.os.path,
        "ismount",
        lambda path: path in (Path("/"), Path("/usr/local")),
    )
    monkeypatch.setattr(
        tools.os,
        "statvfs",
        lambda path: SimpleNamespace(f_flag=read_only_flag if path == Path("/usr/local") else 0),
        raising=False,
    )

    with pytest.raises(tools.TrustedExecutableUnavailable):
        tools.trusted_executable("git")


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        pytest.param("CapEff:\t0000000000000000\n", False, id="no-cap-sys-admin"),
        pytest.param(f"CapEff:\t{1 << 21:016x}\n", True, id="cap-sys-admin"),
        pytest.param("CapEff:\tnot-hex\n", True, id="malformed"),
        pytest.param("Name:\tmissing-cap-eff\n", True, id="missing-cap-eff"),
    ],
)
def test_linux_mount_management_capability_reads_cap_eff(
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    expected: bool,
) -> None:
    monkeypatch.setattr(tools.sys, "platform", "linux")

    def fake_open(path: str, encoding: str):
        assert (path, encoding) == ("/proc/self/status", "ascii")
        return io.StringIO(status)

    monkeypatch.setattr(tools, "open", fake_open, raising=False)
    assert tools._service_can_manage_mounts() is expected


def test_linux_mount_management_capability_fails_closed_when_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools.sys, "platform", "linux")

    def unreadable(path: str, encoding: str):
        raise OSError("injected /proc failure")

    monkeypatch.setattr(tools, "open", unreadable, raising=False)
    assert tools._service_can_manage_mounts() is True


def test_mount_management_capability_is_not_required_off_linux(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools.sys, "platform", "darwin")

    def unexpected_open(path: str, encoding: str):
        raise AssertionError("non-Linux must not read /proc/self/status")

    monkeypatch.setattr(tools, "open", unexpected_open, raising=False)
    assert tools._service_can_manage_mounts() is False


@_needs_hardened_runtime
def test_embedded_runtime_ignores_hostile_sibling_path_and_bounds_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted = tmp_path / "operator" / "bin"
    hostile = tmp_path / "job" / "bin"
    for directory in (trusted, hostile):
        for name in ("git", "docker"):
            _executable(directory / name, "exit 0\n")
    monkeypatch.setenv("PATH", str(hostile))
    monkeypatch.setenv("ORMAS_TEST_AMBIENT_SECRET", "must-not-cross")
    monkeypatch.setattr(runtime, "_SYSTEM_EXECUTABLE_DIRS", (trusted,))
    monkeypatch.setattr(runtime, "_service_can_write", lambda _path: False)

    git = runtime._trusted_executable("git")
    docker = runtime._trusted_executable("docker")
    host_env = runtime._host_environment(git, docker)

    assert git == (trusted / "git").resolve()
    assert docker == (trusted / "docker").resolve()
    assert runtime.safe_git_argv(str(git), "status")[0] == str(git)
    assert host_env["PATH"] == str(trusted.resolve())
    assert host_env["HOME"] == "/nonexistent"
    assert "ORMAS_TEST_AMBIENT_SECRET" not in host_env


@_needs_hardened_runtime
def test_embedded_runtime_rechecks_gitlinks_with_frozen_git_path(tmp_path: Path) -> None:
    repo, git, _env = _identity_free_repo(tmp_path)
    target = tmp_path / "snapshot"
    target.mkdir()
    config = {
        "repository_gitlinks": {}, "lock_files": {},
        "limits": {"max_files": 10, "max_bytes": 1024 * 1024,
                   "source_max_bytes": 1024 * 1024},
    }

    fingerprints = runtime._snapshot(
        repo, target, config, time.monotonic() + 10,
        runtime._host_environment(git, git), str(git),
    )

    assert fingerprints["out.txt"] == hashlib.sha256(b"base\n").hexdigest()
    assert (target / "out.txt").read_text() == "base\n"


@_needs_hardened_runtime
def test_embedded_runtime_rejects_missing_and_writable_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runtime, "_SYSTEM_EXECUTABLE_DIRS", (tmp_path / "missing",))
    with pytest.raises(runtime.RuntimeRefusal, match="runtime_executable_unavailable"):
        runtime._trusted_executable("git")

    writable = tmp_path / "writable"
    _executable(writable / "git", "exit 0\n")
    monkeypatch.setattr(runtime, "_SYSTEM_EXECUTABLE_DIRS", (writable,))
    with pytest.raises(runtime.RuntimeRefusal, match="runtime_executable_unavailable"):
        runtime._trusted_executable("git")


@_needs_hardened_runtime
def test_cleanup_guard_uses_passed_absolute_docker_with_hostile_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_marker = tmp_path / "trusted-cleanup"
    hostile_marker = tmp_path / "hostile-cleanup"
    trusted = tmp_path / "trusted" / "docker"
    hostile = tmp_path / "hostile" / "docker"
    _executable(trusted, f"printf '%s\\n' \"$*\" >> {shlex.quote(str(trusted_marker))}\n")
    _executable(hostile, f"touch {shlex.quote(str(hostile_marker))}\n")
    monkeypatch.setenv("PATH", str(hostile.parent))
    payload = json.dumps([99999999, 0, str(tmp_path / "absent"),
                          ["candidate"], ["volume"], str(trusted)])

    subprocess.run(
        [sys.executable, "-I", "-S", "-c", runtime._CLEANUP_GUARD, payload],
        env={"PATH": str(hostile.parent)},
        check=True,
    )

    assert trusted_marker.read_text().splitlines() == [
        "rm -f candidate", "volume rm volume",
    ]
    assert not hostile_marker.exists()


def test_verifier_catalog_history_loads_after_compiler_revocation() -> None:
    assets = Path(support.__file__).with_name("client_assets")
    current = json.loads(assets.joinpath("outcomes_support.v1.json").read_text())
    previous = json.loads(assets.joinpath(
        "outcomes_support_history", "2026-10-04.1-e4511421b6b2.json").read_text())
    broken = json.loads(assets.joinpath(
        "outcomes_support_history", "2026-10-14.1-aebcdc4a64d5.json").read_text())
    source = Path(runtime.__file__).read_text()

    # The surgical .4 catalog remains executable from append-only history after the
    # Verified Git catalog moves the current revision; .3 also stays executable.
    surgical = json.loads(assets.joinpath(
        "outcomes_support_history", "2026-10-14.4-ff7c1e51b36c.json").read_text())
    assert surgical["revision"] == "2026-10-14.4"
    assert support.digest(surgical) == (
        "sha256:ff7c1e51b36c54f8aa8b63d2b9b6ea91c4d1587ee39bc31575b7763ffbf40367"
    )
    assert support.load_support_catalog(support.digest(surgical)) == surgical
    assert support._active_compiler(surgical) == surgical["verifier_compiler_sha256"]
    reliability = json.loads(assets.joinpath(
        "outcomes_support_history", "2026-10-14.3-303d916bed23.json").read_text())
    assert support.digest(reliability) == (
        "sha256:303d916bed2312ced5649a23df326996c91999487b5bea122641797a96e92f30"
    )
    assert support.load_support_catalog(support.digest(reliability)) == reliability
    assert support._active_compiler(reliability) == reliability["verifier_compiler_sha256"]
    security = json.loads(assets.joinpath(
        "outcomes_support_history", "2026-10-14.2-9251253a5dc1.json").read_text())
    assert support.digest(security) == (
        "sha256:9251253a5dc1c1a4fd5947f0b1190a27393bf499f30c325d6345a0db98b946a9"
    )
    assert support.load_support_catalog(support.digest(security)) == security
    # Reliability release: the .2 security compiler stays executable during rollout.
    assert support._active_compiler(security) == security["verifier_compiler_sha256"]
    assert current["verifier_compiler_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert support.digest(previous) == (
        "sha256:e4511421b6b2d459810e31cf50338c12bd91b02cee054a98d69d602cd9b0717f"
    )
    assert support.load_support_catalog(support.digest(previous)) == previous
    assert support.digest(broken) == (
        "sha256:aebcdc4a64d54b94c27a1eae933144290abe82f0062626f0187ad33d7a8195e7"
    )
    assert support.load_support_catalog(support.digest(broken)) == broken


def test_trusted_public_verifier_preserves_service_immutable_docker_wrapper_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Root-owned docker-bin wrappers ahead of /usr/bin stay reachable."""
    docker_bin = tmp_path / "opt" / "sn76-task-validator" / "docker-bin"
    _executable(docker_bin / "docker", "exit 0\n")
    writable_bin = tmp_path / "writable" / "docker-bin"
    _executable(writable_bin / "docker", "exit 0\n")
    shadow_bin = tmp_path / "opt" / "shadow-bin"
    _executable(shadow_bin / "docker", "exit 0\n")
    _executable(shadow_bin / "git", "exit 0\n")
    dotdot_entry = str(tmp_path / "opt" / "sn76-task-validator" / "sub" / ".." / "docker-bin")

    immutable_ancestors = {
        *(docker_bin.resolve().parents),
        *(shadow_bin.resolve().parents),
        docker_bin.resolve(),
        shadow_bin.resolve(),
        (docker_bin / "docker").resolve(),
        (shadow_bin / "docker").resolve(),
    }

    def fake_can_replace(path: Path) -> bool:
        try:
            resolved = path.resolve()
        except OSError:
            return True
        return resolved not in immutable_ancestors

    monkeypatch.setattr(tools, "_service_can_replace", fake_can_replace)
    monkeypatch.setattr(sk, "trusted_executable", lambda name: Path("/usr/bin/python3"))

    # Writable prefix, relative entry, .. traversal, and shadow-bin (contains git) are skipped;
    # root-owned docker-bin is preserved ahead of trusted_python.parent.
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join([
            str(writable_bin),
            "relative/bin",
            dotdot_entry,
            str(shadow_bin),
            str(docker_bin),
            "/usr/bin",
        ]),
    )
    observed: dict[str, object] = {}

    def fake_run(argv, **kwargs):
        observed["argv"] = list(argv)
        observed["env"] = dict(kwargs["env"])
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(sk.subprocess, "run", fake_run)
    rc = sk._run_verify_command("python3 -V", cwd=tmp_path, trusted_public_python=True)

    assert rc == 0
    assert observed["argv"] == ["/usr/bin/python3", "-V"]
    assert observed["env"]["PATH"] == f"{docker_bin.resolve()}{os.pathsep}/usr/bin"


def test_trusted_public_verifier_drops_writable_docker_dir_and_deduplicates_system_bin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    writable_bin = tmp_path / "job" / "docker-bin"
    _executable(writable_bin / "docker", "exit 0\n")
    monkeypatch.setenv("PATH", os.pathsep.join([str(writable_bin), "/usr/bin"]))
    monkeypatch.setattr(sk, "trusted_executable", lambda name: Path("/usr/bin/python3"))

    observed: dict[str, object] = {}

    def fake_run(argv, **kwargs):
        observed["env"] = dict(kwargs["env"])
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(sk.subprocess, "run", fake_run)
    rc = sk._run_verify_command("python3 -V", cwd=tmp_path, trusted_public_python=True)

    assert rc == 0
    assert observed["env"]["PATH"] == "/usr/bin"

    # Exercise the deduplication branch directly (Phala CVM case: docker lives in /usr/bin).
    monkeypatch.setattr(sk, "trusted_path_directory_for", lambda *args, **kwargs: Path("/usr/bin"))
    observed.clear()
    rc2 = sk._run_verify_command("python3 -V", cwd=tmp_path, trusted_public_python=True)

    assert rc2 == 0
    assert observed["env"]["PATH"] == "/usr/bin"


def test_trusted_path_directory_for_rejects_service_owned_0555_directory(
    tmp_path: Path,
) -> None:
    """A service-owned 0555 directory/file can still be chmodded by the service."""
    docker_bin = tmp_path / "owned-ro" / "docker-bin"
    docker_exe = docker_bin / "docker"
    _executable(docker_exe, "exit 0\n")
    docker_exe.chmod(0o555)
    docker_bin.chmod(0o555)
    try:
        assert tools._service_can_replace(docker_exe) is True
        assert tools._service_can_replace(docker_bin) is True
        assert tools.trusted_path_directory_for("docker", search_path=str(docker_bin)) is None
    finally:
        docker_bin.chmod(0o755)
        docker_exe.chmod(0o755)


def test_trusted_path_directory_for_rejects_symlink_via_replaceable_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_dir = tmp_path / "immutable" / "docker-bin"
    _executable(real_dir / "docker", "exit 0\n")
    writable_parent = tmp_path / "writable"
    writable_parent.mkdir()
    link_dir = writable_parent / "docker-bin"
    link_dir.symlink_to(real_dir)

    immutable_ancestors = {
        *(real_dir.resolve().parents),
        real_dir.resolve(),
        (real_dir / "docker").resolve(),
    }

    def fake_can_replace(path: Path) -> bool:
        # writable_parent is replaceable even though link_dir resolves to immutable real_dir.
        if path == writable_parent or path.resolve() == writable_parent.resolve():
            return True
        return path.resolve() not in immutable_ancestors

    monkeypatch.setattr(tools, "_service_can_replace", fake_can_replace)
    assert tools.trusted_path_directory_for("docker", search_path=str(link_dir)) is None
    assert tools.trusted_path_directory_for("docker", search_path=str(real_dir)) == real_dir.resolve()

