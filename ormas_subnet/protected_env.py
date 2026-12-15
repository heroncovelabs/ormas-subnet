"""Standalone split sealed-env codecs. No monorepo imports or secret diagnostics."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import tempfile
from pathlib import Path

from ._private_file import read_private_text

# Ordered duplicate of protected/miner/compose_hash.py, checked by PW-5 parity tests.
# The CLI must also work from a wheel without the deployment recipe attached.
SPLIT_ALLOWED_ENVS = (
    "ORMAS_API_URL", "ORMAS_RUNNER_TOKEN", "ORMAS_MINER_ID", "ORMAS_RUNTIME",
    "ORMAS_AUTHORIZATION_JSON", "ORMAS_CELL_BOUNDS", "ORMAS_APPROVED_BY",
    "ORMAS_TASK_CELLS", "ORMAS_BIND_PROJECT_ID",
    "MINER_WORKER_IMAGE", "MINER_WORKER_ENV_JSON", "MINER_WORKER_REGISTRY_AUTH",
    "ORMAS_PROTECTED_RELAY_POLICY_JSON", "SAYGM_API_KEY", "ENGY_API_KEY",
)
# Shell-only relay inputs (empty = CONNECT mode). Duplicates of
# tensorbox_spec/privacy/inference_relay.RelayPolicy, checked by parity tests.
RELAY_POLICY_SCHEMA = "ormas.protected-inference-relay-policy.v1"
RELAY_ROUTES_POLICY_SCHEMA = "ormas.protected-inference-relay-policy.v2"
_RELAY_DIGEST_DOMAIN = b"ormas.protected-inference-relay-policy.v1\x00"
_RELAY_ROUTES_DIGEST_DOMAIN = b"ormas.protected-inference-relay-policy.v2\x00"
_MULTI_ROUTE_PROVIDERS = frozenset({"saygm-frontier", "engy"})
RELAY_PRESETS = {
    "saygm-frontier": "saygm-frontier", "engy-frontier": "engy", "engy-zdr": "engy-zdr",
}
RELAY_KINDS = {
    "saygm-frontier": ("frontier_gateway", "SAYGM_API_KEY"),
    "engy": ("frontier_gateway", "ENGY_API_KEY"),
    "engy-zdr": ("zero_retention", "ENGY_API_KEY"),
}
# Wire-neutral metadata, mirroring the private adapters' endpoint-name allowlists.
# No endpoint field is serialized; unknown policy kinds/adapter labels are not admitted.
RELAY_ENDPOINTS = {
    "saygm-frontier": frozenset({"chat_completions", "messages", "responses"}),
    "engy": frozenset({"chat_completions", "messages"}),
    "engy-zdr": frozenset({"chat_completions"}),
}
# EngyAdapter's approved frontier ids, not a default worker model ladder or ZDR claim.
_ENGY_MODELS = frozenset({
    "deepseek-v4.1-flash", "deepseek-v4-flash-0731", "qwen3.8-27b",
    "glm-5.3-flash", "glm-5.2", "glm-5.3", "kimi-k3", "kimi-k3.1-pro",
    "ergo-1.0", "deepseek-v4.1-flash-1214",
})
# Separate ZDR approval identity; only the authorized/probed ids.
_ENGY_ZDR_MODELS = frozenset({
    "kimi-k3.1-pro", "glm-5.3", "deepseek-v4.1-flash", "qwen3.8-27b",
    "deepseek-v4.1-flash-1214",
})
_FRONTIER_MODEL = re.compile(r"[a-z0-9][a-z0-9.\-]*")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CREDENTIAL = re.compile(r"[\x21-\x7e]+")
_RELAY_BLOCKED_PARTS = frozenset((
    "KEY", "KEYS", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "CREDENTIAL",
    "CREDENTIALS", "AUTH", "AUTHORIZATION", "BEARER", "COOKIE", "SESSION",
    "BASE", "URL", "URI", "ENDPOINT", "HOST", "PROXY", "ORG", "ORGANIZATION", "PROJECT",
))
_ENV_KEY = re.compile(r"[A-Z][A-Z0-9_]*")
_PROXY_KEYS = frozenset(("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"))
WORKER_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# Registration wire contract: runner_api._CHOSEN_MINER_ID_RE.
MINER_ID = re.compile(r"[a-z0-9][a-z0-9-]{2,39}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def json_object(text):
    try:
        result = json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Invalid JSON object") from None
    if not isinstance(result, dict):
        raise ValueError("Expected a JSON object")
    return result


def parse_worker_env(text, *, relay_mode: bool = False) -> dict[str, str]:
    """Same admission rules as worker_contract.parse_worker_env; values never echoed."""
    environment = json_object(text)
    for key, value in environment.items():
        if not _ENV_KEY.fullmatch(key):
            raise ValueError("Invalid worker environment key")
        if key in _PROXY_KEYS or key.startswith(("ORMAS_", "MINER_WORKER_")):
            raise ValueError("Reserved worker environment key")
        if relay_mode and _RELAY_BLOCKED_PARTS.intersection(key.split("_")):
            raise ValueError("Provider credential or routing key in relay mode")
        if not isinstance(value, str):
            raise ValueError("Worker environment values must be strings")
        if "\x00" in value:
            raise ValueError("Worker environment value contains NUL")
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ValueError("Worker environment value is not UTF-8") from None
    return environment


def relay_policy(provider: str, models, salt: str | None = None) -> tuple[str, str]:
    """(canonical policy JSON, policy digest) for a slot's private relay policy.

    The JSON carries the private model ids and binding salt and goes to the
    shell only; the digest is what the operator approves on the slot.
    """
    if provider not in RELAY_KINDS:
        raise ValueError("relay: unsupported relay policy kind")
    models = list(models)
    if (not models or len(set(models)) != len(models)
            or any(not isinstance(m, str) or not _FRONTIER_MODEL.fullmatch(m) for m in models)):
        raise ValueError("relay: model ids must be distinct plain ids")
    if provider == "engy" and any(model not in _ENGY_MODELS for model in models):
        raise ValueError("relay: model ids must be approved Engy canonical ids")
    if provider == "engy-zdr" and any(model not in _ENGY_ZDR_MODELS for model in models):
        raise ValueError("relay: model ids must be approved Engy ZDR canonical ids")
    salt = secrets.token_hex(32) if salt is None else salt
    if not isinstance(salt, str) or not _HEX64.fullmatch(salt):
        raise ValueError("relay: invalid binding salt")
    canonical = json.dumps({
        "schema": RELAY_POLICY_SCHEMA, "provider": provider,
        "privacy_class": RELAY_KINDS[provider][0], "models": sorted(models), "binding_salt": salt,
    }, sort_keys=True, separators=(",", ":"))
    return canonical, hashlib.sha256(_RELAY_DIGEST_DOMAIN + canonical.encode("utf-8")).hexdigest()


def relay_routes_policy(routes, salt: str | None = None) -> tuple[str, str]:
    """Canonical two-route frontier policy; providers, not launch models, are allowlisted."""
    if not isinstance(routes, list) or len(routes) != 2:
        raise ValueError("relay: invalid relay routes")
    normalized = []
    for route in routes:
        if not isinstance(route, dict) or set(route) != {"provider", "models"}:
            raise ValueError("relay: invalid relay route")
        provider, models = route["provider"], route["models"]
        if (not isinstance(provider, str) or provider not in _MULTI_ROUTE_PROVIDERS
                or not isinstance(models, list) or not models):
            raise ValueError("relay: invalid relay route")
        if any(not isinstance(model, str) or not _FRONTIER_MODEL.fullmatch(model) for model in models):
            raise ValueError("relay: model ids must be distinct plain ids")
        if len(set(models)) != len(models):
            raise ValueError("relay: model ids must be distinct plain ids")
        if provider == "engy" and any(model not in _ENGY_MODELS for model in models):
            raise ValueError("relay: model ids must be approved Engy canonical ids")
        normalized.append({"provider": provider, "models": sorted(models)})
    if {route["provider"] for route in normalized} != _MULTI_ROUTE_PROVIDERS:
        raise ValueError("relay: routes must contain exactly saygm-frontier and engy")
    models = [model for route in normalized for model in route["models"]]
    if len(set(models)) != len(models):
        raise ValueError("relay: a model id cannot appear in two routes")
    salt = secrets.token_hex(32) if salt is None else salt
    if not isinstance(salt, str) or not _HEX64.fullmatch(salt):
        raise ValueError("relay: invalid binding salt")
    canonical = json.dumps({
        "schema": RELAY_ROUTES_POLICY_SCHEMA, "privacy_class": "frontier_gateway",
        "routes": sorted(normalized, key=lambda route: route["provider"]), "binding_salt": salt,
    }, sort_keys=True, separators=(",", ":"))
    return canonical, hashlib.sha256(
        _RELAY_ROUTES_DIGEST_DOMAIN + canonical.encode("utf-8")).hexdigest()


def read_relay_policy(text: str) -> tuple[str, str]:
    """Re-canonicalize either saved policy shape without moving its approved digest."""
    data = json_object(text)
    if set(data) == {"schema", "privacy_class", "routes", "binding_salt"}:
        if data["schema"] != RELAY_ROUTES_POLICY_SCHEMA or data["privacy_class"] != "frontier_gateway":
            raise ValueError("relay: invalid relay policy file")
        return relay_routes_policy(data["routes"], data["binding_salt"])
    if set(data) != {"schema", "provider", "privacy_class", "models", "binding_salt"} or (
            data["schema"] != RELAY_POLICY_SCHEMA or data["provider"] not in RELAY_KINDS
            or data["privacy_class"] != RELAY_KINDS[data["provider"]][0]
            or not isinstance(data["models"], list)):
        raise ValueError("relay: invalid relay policy file")
    return relay_policy(data["provider"], data["models"], data["binding_salt"])


def extract_relay_policy_from_env(env_text: str) -> tuple[str, str]:
    """Saved (canonical policy JSON, digest) from a split env, keeping its binding salt."""
    key = "ORMAS_PROTECTED_RELAY_POLICY_JSON"
    values = [line.split("=", 1)[1] for line in env_text.splitlines()
              if line.startswith(key + "=")]
    if len(values) > 1:
        raise ValueError(f"{key}: duplicate entry in env file")
    if not values or not values[0]:
        raise ValueError(f"{key}: missing from env file")
    return read_relay_policy(values[0])


def relay_credential(key: str, value: str) -> str:
    sealed_text(key, value)
    if not _CREDENTIAL.fullmatch(value):
        raise ValueError(f"{key}: invalid provider credential")
    return value


def sealed_text(key: str, value: str) -> str:
    """Phala free-text rule; JSON syntax quotes are handled by sealed_json."""
    if any(char in value for char in "$#'\"\r\n\x00"):
        raise ValueError(f"{key}: contains a forbidden character")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise ValueError(f"{key}: must be UTF-8") from None
    return value


def sealed_json(key: str, value: dict) -> str:
    def check(node):
        if isinstance(node, str):
            sealed_text(key, node)
        elif isinstance(node, dict):
            for name, child in node.items():
                sealed_text(key, name)
                check(child)
        elif isinstance(node, list):
            for child in node:
                check(child)
    try:
        check(value)
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        raise ValueError(f"{key}: invalid sealed JSON string contents") from None


def read_input(path: str, key: str) -> str:
    return read_private_text(path, label=f"{key}: input file", max_bytes=1024 * 1024)


def provider_host(value: str) -> str:
    """Same DNS-name domain as the shell allowlist, not URLs or address literals."""
    sealed_text("declared-providers", value)
    try:
        host = value.lower().removesuffix(".").encode("idna").decode("ascii")
        if not host or len(host) > 253 or any(
                char not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for char in host):
            raise ValueError
        for label in host.split("."):
            if not label or label.startswith("-") or label.endswith("-"):
                raise ValueError
            if label.startswith("xn--") and (
                    label.encode("ascii").decode("idna").encode("idna").decode("ascii") != label):
                raise ValueError
        try:
            socket.inet_aton(host)
        except OSError:
            return host
    except (UnicodeError, ValueError):
        pass
    raise ValueError("declared-providers: expected a provider DNS host")


def write_private(path: Path, text: str, *, force: bool) -> None:
    """Atomic private replacement; no-force publishes with an exclusive link."""
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".sealed-", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            os.replace(temporary, path)  # replace a symlink, never follow it
        else:
            os.link(temporary, path)  # EEXIST is a refusal, even after a race
    except FileExistsError:
        raise ValueError("output exists; use --force to overwrite") from None
    except OSError:
        raise ValueError("cannot write private output file") from None
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
