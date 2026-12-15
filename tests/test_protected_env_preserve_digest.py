"""extract_relay_policy_from_env keeps a sealed policy's approved digest across env edits."""
from __future__ import annotations

import json

import pytest

from ormas_subnet import protected_env

KEY = "ORMAS_PROTECTED_RELAY_POLICY_JSON"
SALT = "5" * 64
ROUTES = [
    {"provider": "saygm-frontier", "models": ["claude-opus-5-5", "gpt-6.1-sol"]},
    {"provider": "engy", "models": ["deepseek-v4.1-flash", "kimi-k3.1-pro"]},
]
SINGLE_ROUTE_DIGEST = "3946d8068caea0410f03b151832fd2f31d8f0537709bbe9eebb682a4d10adb1d"
MULTI_ROUTE_DIGEST = "ee2f3822d622c3eba2989791bf8629436f3cc3a6aeab3e76de6b172f5a3f1462"


def env_text(policy_text: str) -> str:
    return "".join(f"{key}={policy_text if key == KEY else 'x'}\n"
                   for key in protected_env.SPLIT_ALLOWED_ENVS)


def test_extracts_single_route_policy_and_digest():
    canonical, digest = protected_env.relay_policy("saygm-frontier", ["gpt-6.1-sol", "claude-opus-5-5"], SALT)
    assert digest == SINGLE_ROUTE_DIGEST
    assert protected_env.extract_relay_policy_from_env(env_text(canonical)) == (canonical, digest)


def test_extracts_multi_route_policy_and_digest():
    canonical, digest = protected_env.relay_routes_policy(json.loads(json.dumps(ROUTES)), SALT)
    assert digest == MULTI_ROUTE_DIGEST
    assert protected_env.extract_relay_policy_from_env(env_text(canonical)) == (canonical, digest)


@pytest.mark.parametrize("make", [
    lambda: protected_env.relay_policy("engy-zdr", ["glm-5.3", "kimi-k3.1-pro"]),
    lambda: protected_env.relay_routes_policy(json.loads(json.dumps(ROUTES))),
], ids=["single-route", "multi-route"])
def test_digest_and_salt_are_stable_across_round_trips(make):
    canonical, digest = make()
    salt = json.loads(canonical)["binding_salt"]
    extracted = protected_env.extract_relay_policy_from_env(env_text(canonical))
    for _ in range(3):
        assert extracted == (canonical, digest)
        assert json.loads(extracted[0])["binding_salt"] == salt
        extracted = protected_env.extract_relay_policy_from_env(env_text(extracted[0]))


def test_noncanonical_sealed_policy_is_recanonicalized_without_moving_digest():
    canonical, digest = protected_env.relay_routes_policy(json.loads(json.dumps(ROUTES)), SALT)
    reordered = json.loads(canonical)
    reordered["routes"].reverse()
    reordered["routes"][0]["models"].reverse()
    sealed = json.dumps(reordered, separators=(",", ":"))
    assert sealed != canonical
    assert protected_env.extract_relay_policy_from_env(env_text(sealed)) == (canonical, digest)


def test_ignores_other_keys_and_lines():
    canonical, digest = protected_env.relay_policy("saygm-frontier", ["claude-opus-5-5", "gpt-6.1-sol"], SALT)
    text = f"# comment\n\nOTHER_{KEY}=nope\n{KEY}={canonical}\nSAYGM_API_KEY=secret\n"
    assert protected_env.extract_relay_policy_from_env(text) == (canonical, digest)


@pytest.mark.parametrize("text", [
    "",
    "ORMAS_API_URL=https://example.invalid\n",
    f"{KEY}=\n",
    f"{KEY}\n",
    f"OTHER_{KEY}={{}}\n",
], ids=["empty-env", "missing", "empty-value", "no-separator", "prefixed-key"])
def test_missing_or_empty_policy_is_refused(text):
    with pytest.raises(ValueError, match="missing"):
        protected_env.extract_relay_policy_from_env(text)


def test_duplicate_policy_entry_is_refused():
    canonical, _ = protected_env.relay_policy("saygm-frontier", ["claude-opus-5-5"], SALT)
    with pytest.raises(ValueError, match="duplicate"):
        protected_env.extract_relay_policy_from_env(env_text(canonical) + f"{KEY}={canonical}\n")


@pytest.mark.parametrize("value", [
    "not-json",
    "[]",
    '{"schema":"ormas.protected-inference-relay-policy.v1"}',
    json.dumps({"schema": "ormas.protected-inference-relay-policy.v1", "provider": "saygm-frontier",
                "privacy_class": "frontier_gateway", "models": ["claude-opus-5-5"],
                "binding_salt": "short"}),
    json.dumps({"schema": "ormas.protected-inference-relay-policy.v2", "privacy_class": "frontier_gateway",
                "routes": ROUTES[:1], "binding_salt": SALT}),
], ids=["not-json", "not-object", "missing-fields", "bad-salt", "one-route"])
def test_malformed_policy_is_refused(value):
    with pytest.raises(ValueError):
        protected_env.extract_relay_policy_from_env(env_text(value))
