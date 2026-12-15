"""protected-env --cell-bounds accepts only space-separated alias=amount entries."""
from __future__ import annotations

import json

import pytest

from ormas_subnet import miner_cli as cli

TOKEN = "ormr_bounds_token_canary"
SECRET = "bounds_secret_canary"
DIGEST = "sha256:" + "a" * 64


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ORMAS_MINER_TOKEN", raising=False)
    path = tmp_path / ".ormas-miner" / "credentials.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"gateway": cli.DEFAULT_GATEWAY, "token": TOKEN}))
    path.chmod(0o600)


@pytest.fixture
def env_args(tmp_path):
    worker = tmp_path / "worker.json"
    worker.write_text(json.dumps({"PROVIDER_KEY": "worker-canary"}))
    worker.chmod(0o600)
    return [
        "protected-env", "--api-url", cli.DEFAULT_GATEWAY,
        "--miner-id", "my-miner", "--runtime", "production",
        "--cell-bounds", "my-cell=25.00", "--approved-by", "miner-operator",
        "--task-cells", "task:code", "--bind-project-id", "proj_test",
        "--worker-image", "example/worker@" + DIGEST, "--worker-env-file", str(worker),
        "--out", str(tmp_path / "miner.env"),
    ]


def _call(args):
    try:
        return cli.main(args)
    except SystemExit as exc:
        return exc.code


def _fields(tmp_path):
    return dict(line.split("=", 1) for line in (tmp_path / "miner.env").read_text().splitlines())


@pytest.mark.parametrize("bounds", [
    "my-cell=25.00", "c=1", "my-cell=0.5", "my-cell=25.00 other-cell=10.50", "a=1.00  b=2\tc=3.1",
], ids=["single", "integer", "one-decimal", "multi", "mixed-whitespace"])
def test_valid_bounds_written_verbatim(env_args, tmp_path, capsys, bounds):
    env_args[env_args.index("--cell-bounds") + 1] = bounds
    assert _call(env_args) == 0
    assert _fields(tmp_path)["ORMAS_CELL_BOUNDS"] == bounds
    assert TOKEN not in str(capsys.readouterr())


@pytest.mark.parametrize("bounds", [
    "{my-cell: 25.00}", "my-cell=25.00,other-cell=10.50", "my-cell=25,00", "my-cell=0",
    "my-cell=0.00", "my-cell=-5.00", "my-cell=25.001", "my-cell", "my-cell 25.00", "=25.00",
    "my-cell=", "my-cell=25.", "my-cell=.5", "my-cell=1e3", "a=1.00 b=2.000", " ",
], ids=["json", "comma-separated", "decimal-comma", "zero", "zero-decimals", "negative",
        "three-decimals", "missing-equals", "space-not-equals", "missing-alias", "missing-amount",
        "trailing-dot", "leading-dot", "exponent", "one-bad-of-many", "blank"])
def test_invalid_bounds_refused_with_example(env_args, tmp_path, capsys, bounds):
    env_args[env_args.index("--cell-bounds") + 1] = bounds
    assert _call(env_args) == 1
    err = capsys.readouterr().err
    assert "ORMAS_CELL_BOUNDS" in err
    assert "my-cell=25.00" in err
    assert not (tmp_path / "miner.env").exists()


def test_refusal_does_not_echo_value_or_secrets(env_args, tmp_path, capsys):
    env_args[env_args.index("--cell-bounds") + 1] = f"{SECRET}=1.000 {TOKEN}"
    assert _call(env_args) == 1
    output = capsys.readouterr()
    assert "ORMAS_CELL_BOUNDS" in output.err
    assert all(secret not in output.out + output.err for secret in (SECRET, TOKEN))
    assert not (tmp_path / "miner.env").exists()


def test_authorization_file_skips_bounds_format(env_args, tmp_path):
    path = tmp_path / "authorization.json"
    path.write_text(json.dumps({"approved_by": "miner-operator", "bounds": {"cell": 1.0}}))
    path.chmod(0o600)
    for flag in ("--cell-bounds", "--approved-by"):
        index = env_args.index(flag)
        del env_args[index:index + 2]
    env_args.extend(["--authorization-file", str(path)])
    assert _call(env_args) == 0
    assert _fields(tmp_path)["ORMAS_CELL_BOUNDS"] == ""


def test_help_states_format_and_example(capsys):
    assert _call(["protected-env", "--help"]) == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "space-separated alias=amount" in help_text
    assert "my-cell=25.00" in help_text
