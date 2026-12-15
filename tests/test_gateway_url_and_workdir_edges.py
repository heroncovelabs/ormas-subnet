"""Edge cases for gateway URL validation and workdir identity/isolation boundaries."""
from __future__ import annotations

from pathlib import Path

import pytest

from ormas_subnet._gateway_url import require_secure_gateway_url
from ormas_subnet._workdir import contained_workdir, require_safe_component
from ormas_subnet.skeleton import MinerConfig, MinerSkeleton


# ---------------------------------------------------------------------------
# Gateway URL validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("url", "expected"), [
    ("https://gateway.example/", "https://gateway.example"),
    ("https://gateway.example/base///", "https://gateway.example/base"),
    ("https://gateway.example:443", "https://gateway.example:443"),
    ("http://localhost", "http://localhost"),
    ("http://localhost:8000/", "http://localhost:8000"),
    ("http://127.0.0.1/api", "http://127.0.0.1/api"),
    ("http://[::1]/", "http://[::1]"),
])
def test_accepted_gateway_urls_are_normalized_without_trailing_slash(url, expected):
    assert require_secure_gateway_url(url) == expected


@pytest.mark.parametrize("url", [
    "ftp://gateway.example",
    "ws://localhost:8000",
    "wss://gateway.example",
    "gopher://gateway.example",
    "gateway.example",
    "//gateway.example",
    "javascript:alert(1)",
])
def test_non_http_schemes_are_refused(url):
    with pytest.raises(ValueError, match="gateway must be an HTTP or HTTPS URL"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("url", [
    "https://:pass@gateway.example",
    "https://user:@gateway.example",
    "http://user@localhost:8000",
    "http://user:pass@127.0.0.1",
    "https://user%40x:pass@gateway.example",
])
def test_credentialed_urls_are_refused_even_for_secure_or_loopback_origins(url):
    with pytest.raises(ValueError, match="without credentials"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("url", [
    "http://0.0.0.0:8000",
    "http://127.0.0.2:8000",
    "http://127.1",
    "http://[::2]:8000",
    "http://[::ffff:127.0.0.1]",
    "http://localhost.localdomain",
    "http://sub.localhost",
    "http://10.0.0.1",
])
def test_plain_http_is_limited_to_exact_loopback_names(url):
    with pytest.raises(ValueError, match="HTTP is allowed only for loopback hosts"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("url", [
    "https://0.0.0.0",
    "https://10.0.0.1:8443",
    "https://localhost:8443",
    "https://[::1]:8443",
])
def test_https_is_accepted_for_any_well_formed_host(url):
    assert require_secure_gateway_url(url) == url


@pytest.mark.parametrize("url", [
    "https://",
    "https://:443",
    "https:///path",
    "https://gateway.example:abc",
    "https://gateway.example:-1",
    "https://gateway.example:65536",
    "https://[::1",
    "https://::1]",
    "http://[localhost]:8000",
])
def test_malformed_host_or_port_is_refused(url):
    with pytest.raises(ValueError, match="gateway"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("url", [
    "https://gateway.example\t",
    "https://gate\x00way.example",
    "https://gateway.example\x7f",
    "https://gateway.example/\r\nHost: evil",
    "https://gateway.example ",
    "https://gateway.example\\path",
])
def test_whitespace_control_and_backslash_characters_are_refused(url):
    with pytest.raises(ValueError, match="gateway"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("value", [None, 0, b"https://gateway.example", Path("https:/x")])
def test_non_string_gateway_values_are_refused(value):
    with pytest.raises(ValueError, match="gateway"):
        require_secure_gateway_url(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(("url", "expected"), [
    ("local://localnet-demo", "local://localnet-demo"),
    ("local://localnet-demo/", "local://localnet-demo"),
])
def test_local_sentinel_is_accepted_only_when_local_transport_is_allowed(url, expected):
    assert require_secure_gateway_url(url, allow_local_transport=True) == expected
    with pytest.raises(ValueError, match="gateway"):
        require_secure_gateway_url(url)


@pytest.mark.parametrize("url", [
    "local://",
    "local://demo/path",
    "local://user@demo",
    "local://user:pass@demo",
    "local://demo?token=bad",
    "local://demo#fragment",
])
def test_malformed_local_sentinels_are_refused_even_when_allowed(url):
    with pytest.raises(ValueError, match="gateway"):
        require_secure_gateway_url(url, allow_local_transport=True)


def test_allowing_local_transport_does_not_relax_remote_http_rule():
    with pytest.raises(ValueError, match="HTTPS"):
        require_secure_gateway_url("http://gateway.example", allow_local_transport=True)


# ---------------------------------------------------------------------------
# Workdir identity and isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, 1, b"task", Path("task"), ["task"]])
def test_non_string_components_are_refused(value):
    with pytest.raises(ValueError, match="invalid task_id"):
        require_safe_component(value, field_name="task_id")


@pytest.mark.parametrize("value", [
    "-leading-dash",
    "trailing-dot.",
    ".hidden",
    "a/b",
    "a\\b",
    "a b",
    "tâsk",
    "task\n",
    "x" * 129,
])
def test_unsafe_component_shapes_are_refused(value):
    with pytest.raises(ValueError, match="invalid assignment_id"):
        require_safe_component(value, field_name="assignment_id")


@pytest.mark.parametrize("value", ["a", "a" * 128, "asgn_0123456789ab", "A.b-c_d"])
def test_safe_component_is_returned_verbatim(value):
    assert require_safe_component(value, field_name="task_id") == value


def test_contained_workdir_is_a_direct_child_of_root(tmp_path: Path) -> None:
    child = contained_workdir(tmp_path, "task-safe", field_name="task_id")
    assert child == tmp_path / "task-safe"
    assert child.parent == tmp_path
    assert not child.exists()


@pytest.mark.parametrize("value", ["..", "../outside", "/abs", "a/../b"])
def test_contained_workdir_refuses_traversal(tmp_path: Path, value: str) -> None:
    with pytest.raises(ValueError, match="invalid task_id"):
        contained_workdir(tmp_path, value, field_name="task_id")


def test_contained_workdir_refuses_dangling_symlink_leaf(tmp_path: Path) -> None:
    (tmp_path / "task-safe").symlink_to(tmp_path / "missing", target_is_directory=True)
    with pytest.raises(ValueError, match="task_id workdir is a symlink"):
        contained_workdir(tmp_path, "task-safe", field_name="task_id")


def test_contained_workdir_refuses_file_symlink_leaf(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_text("present")
    (tmp_path / "asgn_valid").symlink_to(target)
    with pytest.raises(ValueError, match="assignment_id workdir is a symlink"):
        contained_workdir(tmp_path, "asgn_valid", field_name="assignment_id")
    assert target.read_text() == "present"


def _miner(root: Path) -> MinerSkeleton:
    config = MinerConfig(
        runner_id="runr_test",
        runner_version="test",
        platform="test",
        capacity=1,
        cells=("task:lang/python",),
        workdir_root=root,
        repo_id="repo_test",
        repo_url="https://example.invalid/repo.git",
    )
    return MinerSkeleton(object(), config, lambda _draft, _workdir: None)  # type: ignore[arg-type]


def test_fresh_workdir_creates_missing_root_without_creating_leaf(tmp_path: Path) -> None:
    root = tmp_path / "nested" / "work"
    workdir = _miner(root)._fresh_workdir("task-safe")
    assert workdir == root / "task-safe"
    assert root.is_dir()
    assert not workdir.exists()


def test_fresh_workdir_removes_leftover_for_same_task_only(tmp_path: Path) -> None:
    root = tmp_path / "work"
    leftover = root / "task-a"
    leftover.mkdir(parents=True)
    (leftover / "stale").write_text("stale")
    sibling = root / "task-ab"
    sibling.mkdir()
    (sibling / "keep").write_text("present")

    workdir = _miner(root)._fresh_workdir("task-a")

    assert workdir == leftover
    assert not leftover.exists()
    assert (sibling / "keep").read_text() == "present"


def test_distinct_task_ids_map_to_distinct_isolated_workdirs(tmp_path: Path) -> None:
    root = tmp_path / "work"
    miner = _miner(root)
    first = miner._fresh_workdir("task-one")
    first.mkdir()
    (first / "out.txt").write_text("one")

    second = miner._fresh_workdir("task-two")

    assert first != second
    assert first.parent == second.parent == root
    assert (first / "out.txt").read_text() == "one"
    assert not second.exists()


@pytest.mark.parametrize("task_id", ["..", "../work", "/tmp/outside", "work/../victim"])
def test_fresh_workdir_traversal_leaves_root_and_siblings_intact(
    tmp_path: Path, task_id: str
) -> None:
    root = tmp_path / "work"
    root.mkdir()
    (root / "keep").write_text("present")
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("present")

    with pytest.raises(ValueError, match="invalid task_id"):
        _miner(root)._fresh_workdir(task_id)

    assert (root / "keep").read_text() == "present"
    assert (victim / "keep").read_text() == "present"
