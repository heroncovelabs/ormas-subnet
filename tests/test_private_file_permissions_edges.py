"""Edge cases for the private-file write and read helpers."""
from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from ormas_subnet._private_file import read_private_text
from ormas_subnet.protected_env import write_private


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.name.startswith(".sealed-"))


@pytest.fixture
def permissive_umask():
    previous = os.umask(0o000)
    try:
        yield
    finally:
        os.umask(previous)


def test_new_file_is_0600_even_with_permissive_umask(
    tmp_path: Path, permissive_umask: None,
) -> None:
    path = tmp_path / "out"
    write_private(path, "synthetic", force=False)
    assert _mode(path) == 0o600
    assert read_private_text(path, label="test") == "synthetic"
    assert _leftovers(tmp_path) == []


def test_force_replacement_resets_exposed_mode_to_0600(tmp_path: Path) -> None:
    path = tmp_path / "out"
    path.write_text("old")
    path.chmod(0o644)
    write_private(path, "new", force=True)
    assert _mode(path) == 0o600
    assert read_private_text(path, label="test") == "new"


def test_force_replacement_swaps_inode_instead_of_writing_in_place(tmp_path: Path) -> None:
    path = tmp_path / "out"
    path.write_text("old")
    path.chmod(0o600)
    alias = tmp_path / "alias"
    os.link(path, alias)
    write_private(path, "new", force=True)
    assert path.read_text() == "new"
    assert alias.read_text() == "old"
    assert not os.path.samefile(path, alias)
    assert _leftovers(tmp_path) == []


def test_existing_file_is_refused_without_force(tmp_path: Path) -> None:
    path = tmp_path / "out"
    path.write_text("old")
    with pytest.raises(ValueError, match="output exists"):
        write_private(path, "new", force=False)
    assert path.read_text() == "old"
    assert _leftovers(tmp_path) == []


@pytest.mark.parametrize("dangling", [False, True])
def test_symlink_is_refused_without_force(tmp_path: Path, dangling: bool) -> None:
    target = tmp_path / "target"
    if not dangling:
        target.write_text("victim")
    link = tmp_path / "out"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="output exists"):
        write_private(link, "new", force=False)
    assert link.is_symlink()
    assert target.exists() is not dangling
    if not dangling:
        assert target.read_text() == "victim"
    assert _leftovers(tmp_path) == []


def test_force_replaces_symlink_without_following_it(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("victim")
    target.chmod(0o644)
    link = tmp_path / "out"
    link.symlink_to(target)
    write_private(link, "new", force=True)
    assert not link.is_symlink()
    assert _mode(link) == 0o600
    assert read_private_text(link, label="test") == "new"
    assert target.read_text() == "victim"
    assert _mode(target) == 0o644


def test_missing_parent_directory_is_not_created(tmp_path: Path) -> None:
    path = tmp_path / "missing" / "out"
    with pytest.raises(ValueError, match="cannot write private output file"):
        write_private(path, "synthetic", force=False)
    assert not path.parent.exists()


def test_failed_write_keeps_original_and_removes_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "out"
    path.write_text("old")

    def failing_fsync(fd: int) -> None:
        raise OSError("synthetic fsync failure")

    monkeypatch.setattr("ormas_subnet.protected_env.os.fsync", failing_fsync)
    with pytest.raises(ValueError, match="cannot write private output file"):
        write_private(path, "new", force=True)
    assert path.read_text() == "old"
    assert _leftovers(tmp_path) == []


def test_relative_path_is_anchored_at_dir_fd(tmp_path: Path) -> None:
    nested = tmp_path / "nested"
    nested.mkdir()
    write_private(nested / "out", "synthetic", force=False)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert read_private_text("nested/out", label="test", dir_fd=fd) == "synthetic"
    finally:
        os.close(fd)


def test_symlinked_parent_is_rejected_relative_to_dir_fd(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    write_private(real / "out", "synthetic", force=False)
    (tmp_path / "linked").symlink_to(real, target_is_directory=True)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(ValueError, match="private regular file"):
            read_private_text("linked/out", label="test", dir_fd=fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize("path", [os.sep, ""])
def test_path_without_final_component_is_rejected(path: str) -> None:
    with pytest.raises(ValueError, match="private regular file"):
        read_private_text(path, label="test")


@pytest.mark.parametrize("max_bytes", [0, -1, True, 1.5])
def test_invalid_max_bytes_fails_closed(tmp_path: Path, max_bytes: object) -> None:
    path = tmp_path / "out"
    write_private(path, "synthetic", force=False)
    with pytest.raises(ValueError, match="private regular file"):
        read_private_text(path, label="test", max_bytes=max_bytes)  # type: ignore[arg-type]


def test_size_limit_is_inclusive(tmp_path: Path) -> None:
    path = tmp_path / "out"
    write_private(path, "x" * 16, force=False)
    assert read_private_text(path, label="test", max_bytes=16) == "x" * 16
    with pytest.raises(ValueError, match="private regular file"):
        read_private_text(path, label="test", max_bytes=15)
