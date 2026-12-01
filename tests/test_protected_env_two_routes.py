"""Public sealed-env codec for one privacy class with two provider routes."""
from __future__ import annotations

import copy
import json

import pytest

from ormas_subnet import miner_cli as cli
from ormas_subnet import protected_env

SCHEMA = "ormas.protected-inference-relay-policy.v2"
SALT = "5" * 64
SAYGM = "saygm-two-route-public-test-key"
ENGY = "engy-two-route-public-test-key"
ROUTES = [
    {"provider": "saygm-frontier", "models": ["claude-opus-5-5", "gpt-6.1-sol"]},
    {"provider": "engy", "models": ["deepseek-v4.1-flash", "kimi-k3.1-pro"]},
]
SINGLE_ROUTE_FIXTURE = (
    '{"binding_salt":"' + SALT + '","models":["claude-opus-5-5","gpt-6.1-sol"],'
    '"privacy_class":"frontier_gateway","provider":"saygm-frontier",'
    '"schema":"ormas.protected-inference-relay-policy.v1"}'
)
SINGLE_ROUTE_DIGEST = "3946d8068caea0410f03b151832fd2f31d8f0537709bbe9eebb682a4d10adb1d"
MULTI_ROUTE_DIGEST = "ee2f3822d622c3eba2989791bf8629436f3cc3a6aeab3e76de6b172f5a3f1462"


def document():
    return {
        "schema": SCHEMA, "privacy_class": "frontier_gateway",
        "routes": copy.deepcopy(ROUTES), "binding_salt": SALT,
    }


def test_public_codec_round_trips_multi_route():
    supplied = document()
    supplied["routes"].reverse()
    supplied["routes"][0]["models"].reverse()
    canonical, digest = protected_env.read_relay_policy(json.dumps(supplied))
    expected = document()
    expected["routes"].sort(key=lambda route: route["provider"])
    assert json.loads(canonical) == expected
    assert protected_env.read_relay_policy(canonical) == (canonical, digest)
    assert digest == MULTI_ROUTE_DIGEST != SINGLE_ROUTE_DIGEST


def test_public_codec_preserves_the_single_route_baseline_vector():
    assert protected_env.read_relay_policy(SINGLE_ROUTE_FIXTURE) == (
        SINGLE_ROUTE_FIXTURE, SINGLE_ROUTE_DIGEST,
    )


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(privacy_class="zero_retention"),
    lambda d: d["routes"].append({"provider": "engy", "models": ["glm-5.2"]}),
    lambda d: d["routes"][0]["models"].append("kimi-k3.1-pro"),
    lambda d: d["routes"][0].update(models=[]),
    lambda d: d["routes"][0].update(provider="unknown-provider"),
    lambda d: d["routes"][1].update(provider="engy-zdr", models=["kimi-k3.1-pro"]),
    lambda d: d.update(routes=d["routes"][:1]),
    lambda d: d.update(routes=[]),
    lambda d: d["routes"][0]["models"].append("claude-opus-5-5"),
    lambda d: d["routes"][1].update(models=["engy/kimi-k3.1-pro"]),
], ids=[
    "mixed-privacy", "duplicate-provider", "model-in-two-routes", "empty-route",
    "unknown-provider", "other-pair", "one-route", "no-routes", "duplicate-model",
    "noncanonical-engy-id",
])
def test_public_codec_refuses_invalid_multi_route_policies(mutation):
    value = document()
    mutation(value)
    with pytest.raises(ValueError):
        protected_env.read_relay_policy(json.dumps(value))


def test_public_cli_reads_multi_route_policy_and_seals_each_route_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    credentials = tmp_path / ".ormas-miner" / "credentials.json"
    credentials.parent.mkdir()
    credentials.write_text(json.dumps({"gateway": cli.DEFAULT_GATEWAY, "token": "ormr_test"}))
    credentials.chmod(0o600)
    worker = tmp_path / "worker.json"
    worker.write_text(json.dumps({"GROKBUILD_WORKER_MODEL": "example-worker-cell"}))
    worker.chmod(0o600)
    policy = tmp_path / "two-routes.json"
    policy.write_text(json.dumps(document()))
    policy.chmod(0o600)
    saygm_key = tmp_path / "saygm.key"
    saygm_key.write_text(SAYGM + "\n")
    saygm_key.chmod(0o600)
    engy_key = tmp_path / "engy.key"
    engy_key.write_text(ENGY + "\n")
    engy_key.chmod(0o600)
    out = tmp_path / "miner.env"
    args = [
        "protected-env", "--api-url", cli.DEFAULT_GATEWAY, "--miner-id", "example-miner",
        "--runtime", "production", "--cell-bounds", "c=1.00", "--approved-by", "op",
        "--task-cells", "task:code", "--bind-project-id", "proj_test",
        "--worker-image", "example/worker@sha256:" + "a" * 64,
        "--worker-env-file", str(worker), "--out", str(out),
        "--relay-policy-file", str(policy),
        "--provider-key-file", "SAYGM_API_KEY=" + str(saygm_key),
        "--provider-key-file", "ENGY_API_KEY=" + str(engy_key),
    ]
    assert cli.main(args) == 0
    fields = dict(line.split("=", 1) for line in out.read_text().splitlines())
    sealed = fields["ORMAS_PROTECTED_RELAY_POLICY_JSON"]
    assert protected_env.read_relay_policy(sealed)[0] == sealed
    assert fields["SAYGM_API_KEY"] == SAYGM and fields["ENGY_API_KEY"] == ENGY
    output = capsys.readouterr()
    assert SAYGM not in output.out + output.err and ENGY not in output.out + output.err
    assert all(model not in output.out + output.err for route in ROUTES for model in route["models"])


def test_new_worker_provider_map_is_launcher_owned():
    with pytest.raises(ValueError):
        protected_env.parse_worker_env(
            json.dumps({"ORMAS_INFERENCE_PROVIDER_MAP": "worker-controlled"}), relay_mode=True,
        )
