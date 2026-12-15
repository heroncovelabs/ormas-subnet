"""The read-only recovery journal summary never mutates and never raises."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from ormas_subnet._recovery import PublicRecovery, summarize_recovery_journal


def _snapshot(root: Path) -> dict:
    """Capture names, modes and bytes under root without following symlinks."""
    state = {}
    for path in sorted(root.rglob("*")):
        metadata = os.lstat(path)
        content = path.read_bytes() if path.is_file() and not path.is_symlink() else None
        state[str(path.relative_to(root))] = (metadata.st_mode, metadata.st_mtime_ns, content)
    return state


def _summarize_without_mutation(root: Path, directory: Path) -> dict:
    before = _snapshot(root)
    summary = summarize_recovery_journal(directory)
    assert _snapshot(root) == before
    assert json.loads(json.dumps(summary)) == summary
    return summary


def _store_with_journal(root: Path) -> PublicRecovery:
    store = PublicRecovery(root, "https://gateway.example.invalid", "miner-public")
    lease = SimpleNamespace(lease_id="lease-public", task_id="task-public")
    draft = SimpleNamespace(
        task_id="task-public",
        base_commit="a" * 40,
        work_packet={},
        work_packet_sha256="b" * 64,
        repo_url="https://github.com/acme/demo.git",
    )
    store.begin(lease, draft)
    return store


def test_valid_journal_reports_state_task_and_lease(tmp_path: Path) -> None:
    store = _store_with_journal(tmp_path)

    summary = _summarize_without_mutation(tmp_path, store.root)

    assert summary["status"] == "ok"
    assert summary["safe"] is True
    assert summary["journal_exists"] is True
    assert summary["state"] == "claimed"
    assert summary["task_id"] == "task-public"
    assert summary["lease_id"] == "lease-public"
    assert summary["detail"] is None


def test_empty_directory_reports_no_journal(tmp_path: Path) -> None:
    summary = _summarize_without_mutation(tmp_path, tmp_path)

    assert summary["status"] == "no_journal"
    assert summary["safe"] is True
    assert summary["journal_exists"] is False
    assert summary["state"] is None


def test_missing_directory_is_not_created(tmp_path: Path) -> None:
    missing = tmp_path / "absent" / "recovery"

    summary = _summarize_without_mutation(tmp_path, missing)

    assert summary["status"] == "missing_directory"
    assert summary["safe"] is False
    assert summary["journal_exists"] is False
    assert not missing.exists()
    assert not missing.parent.exists()


def test_symlink_directory_is_refused(tmp_path: Path) -> None:
    store = _store_with_journal(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(store.root, target_is_directory=True)

    summary = _summarize_without_mutation(tmp_path, link)

    assert summary["status"] == "symlink_directory"
    assert summary["safe"] is False
    assert summary["task_id"] is None


def test_symlink_journal_is_refused(tmp_path: Path) -> None:
    store = _store_with_journal(tmp_path / "real")
    directory = tmp_path / "recovery"
    directory.mkdir()
    (directory / "pending.json").symlink_to(store.path)

    summary = _summarize_without_mutation(tmp_path, directory)

    assert summary["status"] == "symlink_journal"
    assert summary["safe"] is False
    assert summary["journal_exists"] is True
    assert summary["task_id"] is None


def test_malformed_json_is_reported(tmp_path: Path) -> None:
    (tmp_path / "pending.json").write_text("{not valid json", encoding="utf-8")

    summary = _summarize_without_mutation(tmp_path, tmp_path)

    assert summary["status"] == "malformed_json"
    assert summary["safe"] is False
    assert summary["journal_exists"] is True


@pytest.mark.parametrize("payload", [[1, 2], "record", 7, None])
def test_non_object_payload_is_reported(tmp_path: Path, payload) -> None:
    (tmp_path / "pending.json").write_text(json.dumps(payload), encoding="utf-8")

    summary = _summarize_without_mutation(tmp_path, tmp_path)

    assert summary["status"] == "unexpected_type"
    assert summary["safe"] is False
    assert summary["state"] is None


def test_tampered_record_fails_checksum(tmp_path: Path) -> None:
    store = _store_with_journal(tmp_path)
    envelope = json.loads(store.path.read_bytes())
    envelope["record"]["task_id"] = "task-other"
    store.path.write_text(json.dumps(envelope), encoding="utf-8")

    summary = _summarize_without_mutation(tmp_path, store.root)

    assert summary["status"] == "checksum_mismatch"
    assert summary["safe"] is False
    assert summary["task_id"] is None
