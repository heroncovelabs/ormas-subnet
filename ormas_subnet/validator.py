"""Reference validator daemon — poll assignments, independently re-verify, sign, post.

Reference validator. Same untrusted-perimeter shape as ``skeleton.py``'s
miner loop (``docs/design/miner_delivers_outcomes_decision_2026_09_10.md`` decision
8: a validator inherits the miner's own repository-access model) — it clones the
same ``repo_url``, runs the same ``verify_command`` the miner ran, and reaches its
own accept/reject conclusion from git ground truth, never from the miner's
self-report. See ``docs/design/validator_acceptance_v2_2026_09_10.md`` §4.2-§4.3.

``canonical_evidence_fields``/``evidence_digest_hex`` below are a COPY of
``tensorbox_spec.customer_api.outcomes_validators``'s functions of the same name —
this package must never import ``tensorbox_spec`` (``tests/test_import_graph.py``),
so the digest math is duplicated, not shared. Keep the two byte-identical (same
field set, same sorted-key/compact-separator JSON, same sha256-hex encoding) or a
correct decision will fail to verify against the gateway's recomputed digest.

Ed25519 here is the dev-subnet reference signature scheme. SN76's production
target is sr25519 (Substrate/Bittensor keys) — swap the signing primitive there,
not this loop's shape.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import math
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote

from ._gateway_url import require_secure_gateway_url
from ._workdir import contained_workdir, require_safe_component
from .public_acceptance import SUPPORTED_ACCEPTANCE_CONTRACTS, validate_acceptance_contract
from .skeleton import (
    DEFAULT_POLL_INTERVAL_S,
    GitError,
    _app_read_expired,
    _credential_git_env,
    _refreshed_app_read,
    _path_covered_by_allowed,
    _nul_git_paths,
    _run_git,
    _run_verify_command,
)
from .verification_context import evidence_root

__all__ = [
    "VALIDATOR_PROTOCOL_V1",
    "canonical_evidence_fields",
    "evidence_digest_hex",
    "make_ed25519_signer",
    "SignFn",
    "OrmasValidatorClient",
    "ValidatorConfig",
    "ValidatorDaemon",
    "SLOT_PROOF_SCHEMA",
    "build_slot_proof",
    "measure_concurrent_slots",
]

VALIDATOR_PROTOCOL_V1 = "ormas-validator-v1"
VERIFY_TIMEOUT_MARGIN_S = 35

# Decision digest_hex (UTF-8) or domain-separated re-key bytes -> signature_hex.
SignFn = Callable[[str | bytes], str]
REKEY_SIGNATURE_DOMAIN = b"ormas-validator-rekey-v1"


def require_assignment_id(assignment_id: Any) -> str:
    """Accept generated and legacy assignment ids only as safe path components."""
    return require_safe_component(assignment_id, field_name="assignment_id")


def _assignment_path_segment(assignment_id: Any) -> str:
    return quote(require_assignment_id(assignment_id), safe="")


def _assignment_id_or_none(assignment_id: Any) -> str | None:
    try:
        return require_assignment_id(assignment_id)
    except ValueError:
        return None

# ── slot proof (U3a) ─────────────────────────────────────────────────────────
# A checker with more than one review slot proves, at boot, that this process can
# hold that many reviews resident at once, and signs the measurement with its
# decision key. The gateway verifies the signature against the registered key
# (``outcomes_validators.verify_checker_slot_proof``, a byte-identical COPY of the
# message rule below) before an operator may approve more than one slot.
SLOT_PROOF_SCHEMA = "ormas.checker-slot-proof.v2"
SLOT_PROOF_DOMAIN = b"ormas-checker-slot-proof:v2\x00"
# One verifier container is capped at 1 GiB plus tmpfs/shm; the clone and git sit
# beside it. The gateway refuses a proof under 1024 MiB per slot.
DEFAULT_SLOT_MEMORY_MIB = 1536
_PAGE = 4096


def slot_proof_message(proof: Mapping[str, Any]) -> bytes:
    body = {k: v for k, v in proof.items() if k != "signature"}
    return SLOT_PROOF_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def build_slot_proof(
    *, subject_id: str, pubkey_hex: str, measured: int, per_slot_memory_mib: int,
    cpu_count: int, measured_at: str, sign_fn: SignFn,
) -> dict[str, Any]:
    proof: dict[str, Any] = {
        "schema_version": SLOT_PROOF_SCHEMA,
        "subject_id": subject_id,
        "pubkey_hex": pubkey_hex,
        "measured_concurrent_assignments": measured,
        "per_slot_memory_mib": per_slot_memory_mib,
        "cpu_count": cpu_count,
        "measured_at": measured_at,
    }
    proof["signature"] = sign_fn(slot_proof_message(proof))
    return proof


def _usable_cpus() -> int:
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except AttributeError:  # macOS has no affinity call
        return max(1, os.cpu_count() or 1)


def _slot_probe_child(index: int, memory_bytes: int, ready: Any, release: Any, timeout_s: float) -> None:
    """Spawn target: touch one slot's memory, report resident, hold until released."""
    buffer = bytearray(memory_bytes)
    pages = (memory_bytes + _PAGE - 1) // _PAGE
    buffer[::_PAGE] = b"\x01" * pages  # calloc'd zero pages are not resident until written
    ready.put(index)
    release.wait(timeout_s)
    del buffer


def measure_concurrent_slots(
    slots: int, *, per_slot_memory_mib: int = DEFAULT_SLOT_MEMORY_MIB, timeout_s: float = 120.0,
    target: Callable[..., None] | None = None,
) -> tuple[int, int]:
    """``(measured, cpu_count)``: how many of ``slots`` review processes were resident at once.

    Each probe is a separate spawned process, as a review child is, holding one
    slot's memory until released. Only probes that reported resident AND are still
    alive when the parent stops waiting count: they held their memory at the same
    moment. A probe that reported and then died (for example under the CVM's memory
    limit) is not counted. The result is capped by usable CPUs, since each verifier
    container runs on one.
    """
    import multiprocessing
    import queue as queue_module

    if type(slots) is not int or slots < 1:
        raise ValueError("slots must be a positive integer")
    cpu_count = _usable_cpus()
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Queue()
    release = ctx.Event()
    memory_bytes = per_slot_memory_mib * 1024 * 1024
    procs = [ctx.Process(target=target or _slot_probe_child,
                         args=(i, memory_bytes, ready, release, timeout_s),
                         name=f"ormas-validator-slot-probe-{i}", daemon=True)
             for i in range(slots)]
    reported: set[int] = set()
    resident = 0
    try:
        for proc in procs:
            proc.start()
        deadline = time.monotonic() + timeout_s
        while len(reported) < slots:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                index = ready.get(timeout=min(remaining, 0.25))
            except queue_module.Empty:
                if not any(proc.is_alive() for proc in procs):
                    break
                continue
            if type(index) is int and 0 <= index < slots:
                reported.add(index)
        # One snapshot while nobody is released: these probes hold memory together.
        resident = sum(1 for index in reported if procs[index].is_alive())
    finally:
        release.set()
        for proc in procs:
            proc.join(5)
            if proc.is_alive():
                proc.kill()
                proc.join(5)
        ready.close()
    return min(resident, cpu_count), cpu_count


# ── execution contract ────────────────────────────────────────────────────────
# COPY of ``tensorbox_spec.customer_api.outcomes_validators``'s shape check
# (see module docstring — this package never imports tensorbox_spec). Keep the
# two byte-identical: same key set, same schema_version literal, same
# 64-lowercase-hex digest rule, same "nonempty dict" requirement per field.
EXECUTION_CONTRACT_SCHEMA_VERSION = "outcomes.validation-contract.v2"
_EXECUTION_CONTRACT_PACKET_FIELDS = (
    "execution_environment", "execution_requirements", "verifier_profile", "verify_base",
)
_EXECUTION_CONTRACT_KEYS = frozenset(
    {"schema_version", "work_packet_sha256", *_EXECUTION_CONTRACT_PACKET_FIELDS},
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_execution_contract_shape(contract: Any) -> None:
    """Fail closed on anything that isn't exactly the frozen contract shape —

    see the gateway twin for the rationale (never silently drop a malformed
    or partial contract from signed evidence).
    """
    if not isinstance(contract, dict):
        raise ValueError("execution_contract must be a dict")
    if set(contract.keys()) != _EXECUTION_CONTRACT_KEYS:
        raise ValueError("execution_contract has an unexpected key set")
    if contract.get("schema_version") != EXECUTION_CONTRACT_SCHEMA_VERSION:
        raise ValueError("execution_contract schema_version mismatch")
    sha = contract.get("work_packet_sha256")
    if not isinstance(sha, str) or _SHA256_HEX_RE.fullmatch(sha) is None:
        raise ValueError("execution_contract work_packet_sha256 must be 64 lowercase hex chars")
    for field in _EXECUTION_CONTRACT_PACKET_FIELDS:
        value = contract.get(field)
        if not isinstance(value, dict) or not value:
            raise ValueError(f"execution_contract.{field} must be a nonempty dict")


def canonical_evidence_fields(
    *,
    job_id: str,
    miner_id: str,
    base_commit: str,
    result_commit: str,
    repo_url: str | None,
    verify_command: str,
    allowed_paths: list[str],
    immutable_paths: list[str],
    toolchain: dict | None = None,
    execution_contract: dict | None = None,
    acceptance_contract: dict | None = None,
) -> dict[str, Any]:
    """The §4.2 evidence fields a validator signs over. Must byte-match the

    gateway's copy of this function (see module docstring) — never add a field
    here without updating both. This must byte-match
    ``tensorbox_spec/customer_api/outcomes_validators.canonical_evidence_fields``
    on the gateway, which adds the same trailing optional key.
    """
    fields: dict[str, Any] = {
        "job_id": job_id,
        "miner_id": miner_id,
        "base_commit": base_commit,
        "result_commit": result_commit,
        "repo_url": repo_url or "",
        "verify_command": verify_command,
        "allowed_paths": list(allowed_paths),
        "immutable_paths": list(immutable_paths),
    }
    if isinstance(toolchain, dict) and toolchain:
        fields["toolchain"] = toolchain
    if execution_contract is not None:
        _validate_execution_contract_shape(execution_contract)
        fields["execution_contract"] = copy.deepcopy(execution_contract)
    if acceptance_contract is not None:
        fields["acceptance_contract"] = validate_acceptance_contract(acceptance_contract)
    return fields


class ToolchainUnavailable(RuntimeError):
    """Declared interpreter missing or venv/pip provision failed."""


def _public_execution_packet_from_assignment(assignment: Mapping[str, Any]) -> dict[str, Any]:
    contract = assignment.get("execution_contract")
    if contract is None:
        raise ValueError("execution_contract required")
    _validate_execution_contract_shape(contract)
    packet = {name: contract[name] for name in _EXECUTION_CONTRACT_PACKET_FIELDS}
    packet.update(
        verification_command=assignment.get("verify_command"),
        task_features={"languages": contract["execution_requirements"].get("languages")},
        execution_policy={"repo_base_sha": assignment["base_commit"],
                          "allowed_paths": assignment["allowed_paths"],
                          "immutable_paths": assignment["immutable_paths"]},
    )
    if assignment.get("toolchain") is not None:
        packet["toolchain"] = assignment["toolchain"]
    return packet


def validate_assignment_execution(assignment: Mapping[str, Any]) -> bool:
    """Reconstruct the public execution projection before Git or execution.

    The full private packet is intentionally absent from assignments. Its hash
    is signed alongside these exact fields; the compiler validates the execution
    projection without needing task text, prices or miner model choices.
    """
    contract = assignment.get("execution_contract")
    if contract is None:
        return False
    _validate_execution_contract_shape(contract)
    from .outcomes_support import validate_public_execution_packet

    for name in ("base_commit", "result_commit"):
        if not isinstance(assignment.get(name), str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", assignment[name]):
            raise ValueError("public_assignment_commit_required")
    for name in ("allowed_paths", "immutable_paths"):
        paths = assignment.get(name)
        if not isinstance(paths, list) or not paths or any(
            not isinstance(path, str) or path.startswith(("/", "~")) or "\\" in path
            or any(part in ("", ".", "..", ".git") for part in path.rstrip("/").split("/"))
            for path in paths
        ):
            raise ValueError("public_assignment_scope_required")
    packet = _public_execution_packet_from_assignment(assignment)
    validate_public_execution_packet(packet)
    return True


_TOOLCHAIN_REQ_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*"
    r"(\[[A-Za-z0-9._,-]+\])?"
    r"((==|!=|<=|>=|<|>|~=|===)[A-Za-z0-9.*+!-]+"
    r"(,(==|!=|<=|>=|<|>|~=|===)[A-Za-z0-9.*+!-]+)*)?$"
)


def _editable_install_path_ok(path: str) -> bool:
    """Relative in-repo path; optional trailing extras. No URL, abs, or ``..`` segment."""
    if not path or path.startswith("/") or "\\" in path or ":" in path:
        return False
    if any(ch.isspace() for ch in path):
        return False
    base = path
    if path.endswith("]") and "[" in path:
        base = path[: path.rfind("[")]
        if not base:
            return False
    return ".." not in base.split("/")


def validate_toolchain_shape(toolchain: Mapping[str, Any]) -> None:
    """These rules must match ``tensorbox_spec.outcomes_prep.validate_toolchain_v1`` on the gateway."""
    if set(toolchain.keys()) != {"kind", "python", "pip_install", "lock_paths"}:
        raise ToolchainUnavailable("malformed toolchain")
    if toolchain.get("kind") != "python":
        raise ToolchainUnavailable("malformed toolchain")
    python = toolchain.get("python")
    if not isinstance(python, str) or re.fullmatch(r"^3\.\d{1,2}$", python) is None:
        raise ToolchainUnavailable("malformed toolchain")
    pip_install = toolchain.get("pip_install")
    if not isinstance(pip_install, list) or not pip_install:
        raise ToolchainUnavailable("malformed toolchain")
    i = 0
    while i < len(pip_install):
        token = pip_install[i]
        if not isinstance(token, str) or not token:
            raise ToolchainUnavailable("malformed toolchain")
        if token == "-e":
            if i + 1 >= len(pip_install):
                raise ToolchainUnavailable("malformed toolchain")
            path = pip_install[i + 1]
            if not isinstance(path, str) or not _editable_install_path_ok(path):
                raise ToolchainUnavailable("malformed toolchain")
            i += 2
            continue
        if token.startswith("-"):
            raise ToolchainUnavailable("malformed toolchain")
        if _TOOLCHAIN_REQ_RE.fullmatch(token) is None:
            raise ToolchainUnavailable("malformed toolchain")
        i += 1
    lock_paths = toolchain.get("lock_paths")
    if not isinstance(lock_paths, list):
        raise ToolchainUnavailable("malformed toolchain")
    for path in lock_paths:
        if not isinstance(path, str) or not path:
            raise ToolchainUnavailable("malformed toolchain")
        if path.startswith("/") or "\\" in path or ".." in path.split("/"):
            raise ToolchainUnavailable("malformed toolchain")


class _ProvisionedToolchainPrefix(str):
    """``<workdir>/.venv/bin`` path carrying provisioner-selected base interpreter realpaths."""

    trusted_interpreters: tuple[str, ...]

    def __new__(
        cls,
        path: str,
        trusted_interpreters: Iterable[str] = (),
    ) -> "_ProvisionedToolchainPrefix":
        obj = super().__new__(cls, path)
        obj.trusted_interpreters = tuple(trusted_interpreters)
        return obj


def provision_toolchain(toolchain: Mapping[str, Any] | None, workdir: Path) -> str | None:
    """Return ``<workdir>/.venv/bin`` to prepend to PATH, or None if no python toolchain."""
    if not isinstance(toolchain, Mapping) or toolchain.get("kind") != "python":
        return None
    validate_toolchain_shape(toolchain)
    interpreter = shutil.which(f"python{toolchain['python']}")
    if interpreter is None:
        raise ToolchainUnavailable(f"python{toolchain['python']} not on PATH")
    venv = workdir / ".venv"
    if venv.exists() or venv.is_symlink():
        if venv.is_dir() and not venv.is_symlink():
            shutil.rmtree(venv)
        else:
            venv.unlink()
    bounded_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workdir),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    created = subprocess.run(
        [interpreter, "-m", "venv", str(venv)],
        cwd=workdir,
        env=bounded_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if created.returncode != 0:
        raise ToolchainUnavailable("python -m venv failed")
    trusted_interpreters: list[str] = []
    for candidate in (interpreter, venv / "bin" / "python"):
        cand_real = os.path.realpath(str(candidate))
        if cand_real and os.path.isfile(cand_real) and cand_real not in trusted_interpreters:
            trusted_interpreters.append(cand_real)
    pip_install = toolchain.get("pip_install")
    if isinstance(pip_install, list) and pip_install:
        venv_bin = str(venv / "bin")
        pip_env = {
            "PATH": venv_bin + os.pathsep + bounded_env["PATH"],
            "HOME": bounded_env["HOME"],
            "LANG": bounded_env["LANG"],
        }
        installed = subprocess.run(
            [str(venv / "bin" / "python"), "-m", "pip", "--no-input",
             "--disable-pip-version-check", "install", *pip_install],
            cwd=workdir,
            env=pip_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if installed.returncode != 0:
            raise ToolchainUnavailable("pip install failed")
    return _ProvisionedToolchainPrefix(str(venv / "bin"), trusted_interpreters)


def evidence_digest_hex(fields: Mapping[str, Any]) -> str:
    blob = json.dumps(dict(fields), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def make_ed25519_signer(private_key_hex: str) -> tuple[SignFn, str]:
    """Build a ``(sign_fn, pubkey_hex)`` pair from a raw 32-byte Ed25519 private

    key, hex-encoded. ``sign_fn(digest_hex)`` signs the digest's UTF-8 bytes —
    the exact convention the gateway verifies against
    (``outcomes_validators.verify_ed25519_signature``). Bytes are signed directly
    for the domain-separated re-key proof; decision encoding stays unchanged.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    pubkey_hex = key.public_key().public_bytes_raw().hex()

    def sign_fn(message: str | bytes) -> str:
        raw = message.encode("utf-8") if isinstance(message, str) else message
        return key.sign(raw).hex()

    return sign_fn, pubkey_hex


class OrmasValidatorClient:
    """Thin HTTP client for the gateway's ``/api/validator/v1`` routes.

    Same injectable-transport shape as ``client.OrmasMinerClient`` (any object
    with ``.post``/``.get`` returning ``.status_code``/``.json()``/
    ``.raise_for_status()``) so tests never touch a real network.
    """

    def __init__(self, base_url: str, token: str, *, http_client: Any | None = None) -> None:
        self.base_url = require_secure_gateway_url(
            base_url, allow_local_transport=http_client is not None,
        )
        self.token = token
        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            import httpx  # optional dep — only needed on the real HTTP path

            self._client = httpx.Client(
                base_url=self.base_url,
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=60.0,
                follow_redirects=False,
                trust_env=False,
                # Retain idle channels through the 15s poll without changing pool caps.
                limits=httpx.Limits(
                    max_connections=100, max_keepalive_connections=20, keepalive_expiry=30.0,
                ),
            )
            self._owns_client = True

    def register(
        self, *, pubkey_hex: str, task_cells: list[str] | None = None,
        current_sign_fn: SignFn | None = None, slots: int | None = None,
        slot_proof: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Register; on a re-key refusal, prove the retained CURRENT key once.

        ``current_sign_fn`` signs raw bytes, not the decision digest encoding.
        With no retained signer, surface the refusal rather than try the new key.
        """
        body: dict[str, Any] = {
            "schema_version": VALIDATOR_PROTOCOL_V1,
            "pubkey_hex": pubkey_hex,
            "acceptance_contracts": list(SUPPORTED_ACCEPTANCE_CONTRACTS),
        }
        if task_cells is not None:
            # Only a checker that can attest advertises the Protected cell.
            body["task_cells"] = list(task_cells)
        if slots is not None:
            # The review count this process runs; the gateway reserves no more (U3a).
            body["slots"] = slots
        if slot_proof is not None:
            body["slot_proof"] = dict(slot_proof)
        resp = self._client.post("/api/validator/v1/registrations", json=body)
        if resp.status_code == 409 and current_sign_fn is not None:
            error = resp.json().get("error")
            if (isinstance(error, Mapping) and error.get("type") == "conflict_error"
                    and error.get("message") == "validator_rekey_proof_required"):
                challenge = self.request_rekey_challenge()
                nonce, new_key = bytes.fromhex(challenge["nonce_hex"]), bytes.fromhex(pubkey_hex)
                if len(nonce) != 32 or len(new_key) != 32:
                    raise ValueError("invalid validator re-key nonce or key")
                body["rekey_proof"] = {
                    "challenge_id": challenge["challenge_id"],
                    "signature": current_sign_fn(REKEY_SIGNATURE_DOMAIN + nonce + new_key),
                }
                resp = self._client.post("/api/validator/v1/registrations", json=body)
        resp.raise_for_status()
        return resp.json()

    def request_rekey_challenge(self) -> dict[str, Any]:
        resp = self._client.post(
            "/api/validator/v1/rekey-challenge", json={"schema_version": VALIDATOR_PROTOCOL_V1})
        resp.raise_for_status()
        return resp.json()

    def request_attestation_challenge(self, assignment_id: str) -> dict[str, Any]:
        """One-use nonce plus the ``job_id``/``attempt`` binding for a Protected assignment."""
        segment = _assignment_path_segment(assignment_id)
        resp = self._client.post(
            f"/api/validator/v1/assignments/{segment}/attestation-challenge",
            json={"schema_version": VALIDATOR_PROTOCOL_V1},
        )
        resp.raise_for_status()
        return resp.json()

    def release_sealed_credential(
        self, assignment_id: str, *, challenge_nonce: str, evidence: Mapping[str, Any],
        enclave_pubkey: str,
    ) -> dict[str, Any]:
        """The read token sealed to the attested enclave key."""
        segment = _assignment_path_segment(assignment_id)
        resp = self._client.post(
            f"/api/validator/v1/assignments/{segment}/repo-credential",
            json={
                "schema_version": VALIDATOR_PROTOCOL_V1,
                "challenge_nonce": challenge_nonce,
                "evidence": dict(evidence),
                "enclave_pubkey": enclave_pubkey,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def list_assignments(self) -> list[dict[str, Any]]:
        resp = self._client.get("/api/validator/v1/assignments")
        resp.raise_for_status()
        payload = resp.json()
        assignments = payload.get("assignments") if isinstance(payload, Mapping) else None
        return list(assignments) if isinstance(assignments, list) else []

    def read_repository_credential(self, assignment_id: str) -> dict[str, Any]:
        """``{repo_credential}`` for this checker's current assignment."""
        segment = _assignment_path_segment(assignment_id)
        resp = self._client.post(
            f"/api/validator/v1/assignments/{segment}/repo-credential",
            json={"schema_version": VALIDATOR_PROTOCOL_V1},
        )
        resp.raise_for_status()
        return resp.json()

    def get_assignment_artifact(self, assignment_id: str) -> bytes:
        """Download raw ``application/vnd.ormas.public-artifact.v1`` bytes for an assignment."""
        segment = _assignment_path_segment(assignment_id)
        resp = self._client.get(f"/api/validator/v1/assignments/{segment}/artifact")
        resp.raise_for_status()
        content = getattr(resp, "content", None)
        if not isinstance(content, (bytes, bytearray)):
            raise ValueError("public_artifact_body_invalid")
        return bytes(content)

    def post_decision(self, assignment_id: str, *, decision: str, signature_hex: str) -> dict[str, Any]:
        segment = _assignment_path_segment(assignment_id)
        resp = self._client.post(
            f"/api/validator/v1/assignments/{segment}/decisions",
            json={
                "schema_version": VALIDATOR_PROTOCOL_V1,
                "decision": decision,
                "signature_hex": signature_hex,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "OrmasValidatorClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass
class ValidatorConfig:
    """Where the daemon clones assignments to review. One workdir per assignment."""

    workdir_root: Path


@dataclass
class _ReviewFlight:
    """One in-flight child review. The signer stays on the parent daemon."""

    proc: Any
    recv: Any
    assignment: Mapping[str, Any]
    digest: str
    artifact_path: Path | None = None


_DELIVERY_MODE_GITHUB_BRANCH = "github_branch"
_DELIVERY_MODE_GATEWAY_ARTIFACT = "gateway_artifact"
_GATEWAY_ARTIFACT_PATH_KEY = "_ormas_gateway_artifact_path"
_GATEWAY_ARTIFACT_DIR = ".ormas-artifacts"
_SHA1_HEX_RE = re.compile(r"^[0-9a-f]{40}$")


def _validate_gateway_artifact_metadata(assignment: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate optional ``gateway_artifact`` metadata; returns None for ``github_branch``."""
    mode = assignment.get("delivery_mode")
    if mode is None or mode == _DELIVERY_MODE_GITHUB_BRANCH:
        return None
    if mode != _DELIVERY_MODE_GATEWAY_ARTIFACT:
        raise ValueError("invalid_delivery_mode")
    if assignment.get("service_level") == "protected" or _is_graded_assignment(assignment):
        raise ValueError("gateway_artifact_unsupported")
    contract = assignment.get("execution_contract")
    if not isinstance(contract, Mapping):
        raise ValueError("gateway_artifact_unsupported")
    reqs = contract.get("execution_requirements")
    if (
        not isinstance(reqs, Mapping)
        or reqs.get("repository_visibility") != "public"
        or "publication" not in reqs
    ):
        raise ValueError("gateway_artifact_unsupported")
    if assignment.get("repo_credential") is not None:
        raise ValueError("public repository credential forbidden")
    artifact_sha256 = assignment.get("artifact_sha256")
    tree_sha = assignment.get("artifact_tree_sha")
    commit_timestamp = assignment.get("artifact_commit_timestamp")
    if not isinstance(artifact_sha256, str) or _SHA256_HEX_RE.fullmatch(artifact_sha256) is None:
        raise ValueError("public_artifact_digest_invalid")
    if not isinstance(tree_sha, str) or _SHA1_HEX_RE.fullmatch(tree_sha) is None:
        raise ValueError("public_artifact_tree_invalid")
    if type(commit_timestamp) is not int or commit_timestamp < 0:
        raise ValueError("public_artifact_binding_mismatch")
    from .outcomes_support import public_artifact_candidate_commit_sha

    expected_commit = public_artifact_candidate_commit_sha(
        job_id=str(assignment.get("job_id") or ""),
        commit_timestamp=commit_timestamp,
        base_commit=str(assignment.get("base_commit") or ""),
        tree_sha=tree_sha,
    )
    if expected_commit != assignment.get("result_commit"):
        raise ValueError("public_artifact_binding_mismatch")
    return {
        "artifact_sha256": artifact_sha256,
        "artifact_tree_sha": tree_sha,
        "artifact_commit_timestamp": commit_timestamp,
    }


def _unlink_artifact_file(path: Path | None) -> None:
    if path is None:
        return
    try:
        if not path.is_symlink():
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _stage_gateway_artifact(
    daemon: ValidatorDaemon,
    assignment: Mapping[str, Any],
    meta: Mapping[str, Any],
) -> Path:
    """Download, verify SHA-256, and stage a gateway artifact in a private temp file."""
    aid = require_assignment_id(assignment.get("assignment_id"))
    raw = daemon.client.get_assignment_artifact(aid)
    max_bytes = assignment["execution_contract"]["execution_requirements"]["limits"]["max_bytes"]
    if len(raw) <= 8 or len(raw) > max_bytes + 1_048_576 + 8:
        raise ValueError("public_artifact_length_invalid")
    if hashlib.sha256(raw).hexdigest() != meta["artifact_sha256"]:
        raise ValueError("public_artifact_hash_mismatch")
    staging_dir = daemon.config.workdir_root / _GATEWAY_ARTIFACT_DIR
    staging_dir.mkdir(parents=True, exist_ok=True)
    path = staging_dir / f"{aid}.{uuid.uuid4().hex}.artifact"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
    except BaseException:
        _unlink_artifact_file(path)
        raise
    return path


def _take_gateway_artifact_path(assignment: dict[str, Any], *, workdir_root: Path) -> Path | None:
    raw = assignment.pop(_GATEWAY_ARTIFACT_PATH_KEY, None)
    if not isinstance(raw, str) or not raw:
        return None
    staging_root = (workdir_root / _GATEWAY_ARTIFACT_DIR).resolve()
    candidate = Path(raw)
    if candidate.is_symlink():
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if resolved.parent != staging_root or not resolved.is_file():
        return None
    return resolved


def _with_usable_read_credential(client: Any, assignment: Mapping[str, Any]) -> Mapping[str, Any]:
    """The assignment with its expired App read token replaced for this checker.

    Only an expired App token is refreshed, through the checker's own assignment.
    Without a client (a review child) the expired token is kept and the read
    refuses it. A refused refresh raises ``GitError``.
    """
    if not _app_read_expired(assignment.get("repo_credential")) or client is None:
        return assignment
    fresh = _refreshed_app_read(
        lambda: client.read_repository_credential(assignment["assignment_id"]))
    return {**assignment, "repo_credential": fresh}


def _child_sign_refused(digest_hex: str) -> str:
    raise RuntimeError("validator signing key must not enter a review child")


# Key under which the parent hands a Protected review child its assignment's
# sealed-then-opened read token. Never part of the signed evidence fields.
_PROTECTED_TOKEN_KEY = "_ormas_protected_read_token"


def _take_protected_read_token(assignment: dict[str, Any]) -> Any:
    """Pop the parent's token handoff from a child payload; None when absent or malformed."""
    from .protected_attestation import ProtectedReadToken

    raw = assignment.pop(_PROTECTED_TOKEN_KEY, None)
    if (not isinstance(raw, dict) or not isinstance(raw.get("token"), str)
            or not isinstance(raw.get("expires_at"), str)):
        return None
    return ProtectedReadToken(token=raw["token"], expires_at=raw["expires_at"])


def _is_graded_assignment(assignment: Mapping[str, Any]) -> bool:
    # The gateway projects Graded evidence at top level, not in a work packet.
    return (any(key.startswith('graded_') and value is not None for key, value in assignment.items())
            or assignment.get('acceptance_level') == 'graded')


def review_assignment(workdir_root: str, assignment: Mapping[str, Any]) -> str | None:
    """Picklable child entry: clone and decide. No client and no signing key.

    ``_clone`` reads ``config.workdir_root`` only. ``_decide`` uses the assignment
    and the workdir, not the client or the signer. A Protected child gets the read
    token its parent opened by attestation; it cannot attest itself.
    """
    if _is_graded_assignment(assignment):
        return None  # Gateway-operated Graded acceptance, never a public decision.
    payload = dict(assignment)
    token = _take_protected_read_token(payload)
    root_path = Path(workdir_root)
    artifact_path = _take_gateway_artifact_path(payload, workdir_root=root_path)
    assignment = payload
    reviewer = ValidatorDaemon(
        client=None,  # type: ignore[arg-type]
        config=ValidatorConfig(workdir_root=root_path),
        sign_fn=_child_sign_refused,
    )
    if token is not None:
        reviewer._protected_tokens[str(assignment.get("assignment_id"))] = token
    if artifact_path is not None:
        reviewer._gateway_artifact_paths[str(assignment.get("assignment_id"))] = artifact_path
    try:
        workdir = reviewer._clone_with_retry(assignment)
        if workdir is None:
            return "error"
        return reviewer._decide(assignment, workdir)
    finally:
        reviewer._gateway_artifact_paths.pop(str(assignment.get("assignment_id")), None)
        _unlink_artifact_file(artifact_path)
        reviewer._release_workdir(assignment)


def _child_process_main(
    send_conn: Any,
    workdir_root: str,
    assignment: dict[str, Any],
    review_fn: Callable[[str, Mapping[str, Any]], str],
) -> None:
    """Spawn target. A missing result means the parent posts nothing."""
    try:
        try:
            decision = review_fn(workdir_root, assignment)
        except GitError:
            decision = "error"
        if isinstance(decision, str):
            send_conn.send(decision)
    finally:
        send_conn.close()


def _release_process(proc: Any) -> None:
    if proc.is_alive():
        return
    close = getattr(proc, "close", None)
    if close is not None:
        close()


def _finish_flight(flight: _ReviewFlight, poll_interval_s: float) -> None:
    flight.proc.join(poll_interval_s)
    try:
        flight.recv.close()
    except OSError:
        pass
    _release_process(flight.proc)
    _unlink_artifact_file(flight.artifact_path)


_STILL_RUNNING = object()


@dataclass
class _PendingPost:
    """A finished review whose post has not succeeded. Signed once, in the parent."""

    assignment: Mapping[str, Any]
    digest: str
    decision: str
    signature_hex: str


def _http_status(exc: BaseException) -> int | None:
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    return status if isinstance(status, int) else None


def _is_gateway_call_error(exc: BaseException) -> bool:
    """HTTP status or transport failure from the validator client. Not ``OSError``."""
    try:
        import httpx
    except ImportError:
        return False
    return isinstance(exc, (httpx.HTTPStatusError, httpx.TransportError))


def _log_gateway_failure(action: str, exc: BaseException) -> None:
    """Class and one line, plus the HTTP status when the response has one.

    No assignment body and no credential.
    """
    text = str(exc)
    detail = text.splitlines()[0] if text else ""
    status = _http_status(exc)
    if status is not None and str(status) not in detail:
        detail = f"{detail} HTTP {status}".strip()
    logging.getLogger(__name__).warning("%s failed: %s: %s", action, type(exc).__name__, detail)


def _child_result(flight: _ReviewFlight, poll_interval_s: float) -> Any:
    """Decision string, None if the child died without one, or still running."""
    if flight.recv.poll():
        try:
            message = flight.recv.recv()
        except (EOFError, OSError):
            return None
        return message if isinstance(message, str) else None
    if not flight.proc.is_alive():
        flight.proc.join(poll_interval_s)
        if flight.recv.poll():
            try:
                message = flight.recv.recv()
            except (EOFError, OSError):
                return None
            return message if isinstance(message, str) else None
        return None
    return _STILL_RUNNING


def _remember_post(
    daemon: ValidatorDaemon,
    pending: dict[Any, _PendingPost],
    assignment: Mapping[str, Any],
    digest: str,
    decision: str,
) -> None:
    aid = assignment["assignment_id"]
    if aid in pending:
        return
    pending[aid] = _PendingPost(
        assignment=assignment,
        digest=digest,
        decision=decision,
        signature_hex=daemon.sign_fn(digest),
    )


def _is_late_decision_conflict(exc: BaseException) -> bool:
    """True for an HTTP 409 from ``post_decision`` after the assignment settled."""
    try:
        import httpx
    except ImportError:
        return False
    return isinstance(exc, httpx.HTTPStatusError) and _http_status(exc) == 409


def _retry_pending_posts(
    daemon: ValidatorDaemon,
    pending: dict[Any, _PendingPost],
    posted: set[Any],
) -> bool:
    """Retry stored signatures. A failure stays pending and does not raise.

    A 409 ``HTTPStatusError`` is a benign late decision: log it (action, exception
    class, HTTP status; no assignment body or credential), drop that assignment
    from ``pending``, record it in ``posted``, release its read token, and do
    not post it again. Any other exception stays pending.
    """
    progressed = False
    for aid, item in list(pending.items()):
        try:
            daemon.client.post_decision(
                aid, decision=item.decision, signature_hex=item.signature_hex,
            )
        except Exception as exc:
            _log_gateway_failure("post_decision", exc)
            if not _is_late_decision_conflict(exc):
                continue
            # Settled upstream. One post for this assignment; never retry it.
        posted.add(aid)
        del pending[aid]
        daemon._protected_tokens.pop(str(aid), None)
        progressed = True
    return progressed


def _reap_reviews(
    daemon: ValidatorDaemon,
    in_flight: dict[Any, _ReviewFlight],
    pending: dict[Any, _PendingPost],
    crashed: set[Any],
    deferred: set[Any],
    poll_interval_s: float,
) -> bool:
    """Collect finished children. A dead child is not posted and not restarted here."""
    done: list[Any] = []
    for aid, flight in in_flight.items():
        decision = _child_result(flight, poll_interval_s)
        if decision is _STILL_RUNNING:
            continue
        if isinstance(decision, str):
            _remember_post(daemon, pending, flight.assignment, flight.digest, decision)
        else:
            crashed.add(aid)
            deferred.add(aid)
        _finish_flight(flight, poll_interval_s)
        done.append(aid)
    for aid in done:
        del in_flight[aid]
    return bool(done)


def _dispatch_reviews(
    daemon: ValidatorDaemon,
    ctx: Any,
    in_flight: dict[Any, _ReviewFlight],
    pending: dict[Any, _PendingPost],
    posted: set[Any],
    crashed: set[Any],
    deferred: set[Any],
    assignments: list[Any],
    slots: int,
) -> int:
    """Start reviews while a slot is free. Never-attempted rows go first."""
    fresh: list[Any] = []
    again: list[Any] = []
    seen: set[str] = set()
    for assignment in assignments:
        if not isinstance(assignment, Mapping):
            continue
        aid = _assignment_id_or_none(assignment.get("assignment_id"))
        if aid is None or aid in seen:
            continue
        seen.add(aid)
        if assignment.get("attestation_required"):
            continue  # a stub: attested by _attest_stubs, reviewed once its evidence is listed
        if aid in in_flight or aid in posted or aid in pending or aid in deferred:
            continue
        if aid in crashed:
            again.append(assignment)
        else:
            fresh.append(assignment)
    started = 0
    for assignment in [*fresh, *again]:
        if len(in_flight) >= slots:
            break
        aid = assignment["assignment_id"]
        # Earlier rows in this same response may have become pending or started.
        # Never overwrite a live handle or create two children for one identity.
        if aid in in_flight or aid in posted or aid in pending or aid in deferred:
            continue
        kind, digest = daemon._preface(assignment)
        if kind == "skip" or digest is None:
            continue
        if kind == "error":
            _remember_post(daemon, pending, assignment, digest, "error")
            started += 1
            continue
        # The child has no client or bearer; hand it a usable read credential.
        try:
            readable = _with_usable_read_credential(daemon.client, assignment)
        except GitError:
            continue  # nothing posted; a later poll may try this assignment again
        payload = copy.deepcopy(dict(readable))
        if readable.get("service_level") == "protected":
            # Review children hold no client and cannot attest: the parent opens
            # this assignment's sealed token and hands over only that token.
            token = _parent_protected_token(daemon, str(aid))
            if token is None:
                continue  # nothing posted; the next poll attests again
            payload[_PROTECTED_TOKEN_KEY] = {"token": token.token, "expires_at": token.expires_at}
        artifact_path: Path | None = None
        gateway_meta = _validate_gateway_artifact_metadata(readable)
        if gateway_meta is not None:
            try:
                artifact_path = _stage_gateway_artifact(daemon, readable, gateway_meta)
            except Exception as exc:
                if _is_gateway_call_error(exc):
                    _log_gateway_failure("get_assignment_artifact", exc)
                    continue
                if isinstance(exc, (ValueError, OSError)):
                    daemon._review_error(readable, exc, action="artifact download")
                    _remember_post(daemon, pending, assignment, digest, "error")
                    started += 1
                    continue
                raise
            payload[_GATEWAY_ARTIFACT_PATH_KEY] = str(artifact_path)
        recv_conn, send_conn = ctx.Pipe(duplex=False)
        # Look up the entry here so a test can substitute a picklable fake.
        # The signing key is not an argument.
        proc = ctx.Process(
            target=_child_process_main,
            args=(send_conn, str(daemon.config.workdir_root), payload, review_assignment),
            name=f"ormas-validator-{aid}",
            daemon=True,
        )
        try:
            proc.start()
        except Exception:
            send_conn.close()
            recv_conn.close()
            _unlink_artifact_file(artifact_path)
            raise
        send_conn.close()
        in_flight[aid] = _ReviewFlight(
            proc=proc, recv=recv_conn, assignment=assignment, digest=digest,
            artifact_path=artifact_path,
        )
        started += 1
    return started


def _parent_protected_token(daemon: ValidatorDaemon, assignment_id: str) -> Any:
    if daemon.protected is None:
        return None
    if daemon._token_valid(assignment_id):
        return daemon._protected_tokens[assignment_id]
    try:
        return daemon._attest(assignment_id)
    except GitError:
        return None


def _release_stale_tokens(daemon: ValidatorDaemon, assignments: list[Any],
                          in_flight: dict[Any, _ReviewFlight], pending: dict[Any, _PendingPost]) -> None:
    """Free the slot a held token reserves once it expires or its assignment is terminal.

    Call only with a successful listing: a listed assignment (stub or evidence) is
    still ours; one that left the listing was decided, timed out or reassigned. An
    in-flight review or an unposted decision keeps its token.
    """
    listed = {str(row.get("assignment_id")) for row in assignments}
    keep = listed | {str(k) for k in in_flight} | {str(k) for k in pending}
    for aid in list(daemon._protected_tokens):
        if aid not in keep or (aid not in in_flight and not daemon._token_valid(aid)):
            daemon._protected_tokens.pop(aid, None)


def _attest_stubs(daemon: ValidatorDaemon, assignments: list[Any], in_flight: dict[Any, _ReviewFlight],
                  slots: int) -> bool:
    """Phase one for Protected stubs, as in ``run_once``, while review slots are free.

    A stub with a live token waits for its evidence listing; a refused stub never
    blocks the rows after it. Both retry on the next poll.
    """
    if daemon.protected is None:
        return False
    attested = False
    busy = {str(k) for k in in_flight}
    held = sum(1 for aid in daemon._protected_tokens if aid not in busy)
    for row in assignments:
        if _is_graded_assignment(row):
            continue
        if not row.get("attestation_required"):
            continue
        assignment_id = _assignment_id_or_none(row.get("assignment_id"))
        if assignment_id is None:
            continue
        if daemon._token_valid(assignment_id):
            continue
        if len(in_flight) + held >= slots:
            break
        try:
            daemon._attest(assignment_id)
        except GitError:
            continue
        held += 1
        attested = True
    return attested


def _admitted_assignments(daemon: ValidatorDaemon, assignments: list[Any]) -> list[Any]:
    """Rows this checker may act on, for both the single-slot and parallel paths."""
    if daemon.protected is None:
        # Only an attesting checker can act on a Protected stub.
        return [a for a in assignments
                if isinstance(a, Mapping) and not a.get("attestation_required")]
    # A checker holding Protected release authority must never process
    # work from a less isolated service cell. Keep that key and bearer
    # confined to assignments the gateway explicitly labels Protected.
    return [a for a in assignments
            if isinstance(a, Mapping) and a.get("service_level") == "protected"]


def _fill_slots(
    daemon: ValidatorDaemon,
    ctx: Any,
    in_flight: dict[Any, _ReviewFlight],
    pending: dict[Any, _PendingPost],
    posted: set[Any],
    crashed: set[Any],
    deferred: set[Any],
    slots: int,
) -> int:
    """List, then start work. A list failure leaves current children alone."""
    if len(in_flight) >= slots:
        return 0
    try:
        assignments = daemon.client.list_assignments()
    except Exception as exc:
        _log_gateway_failure("list_assignments", exc)
        assignments = []
    else:
        _release_stale_tokens(daemon, assignments, in_flight, pending)
    # The same admission gate as run_once, before any attestation or dispatch.
    assignments = _admitted_assignments(daemon, assignments)
    attested = _attest_stubs(daemon, assignments, in_flight, slots)
    started = _dispatch_reviews(
        daemon, ctx, in_flight, pending, posted, crashed, deferred, assignments, slots,
    )
    # Crashes from this poll wait until this list call has returned.
    deferred.clear()
    return started + int(attested)


def _stop_reviews(in_flight: dict[Any, _ReviewFlight], poll_interval_s: float) -> None:
    for flight in in_flight.values():
        if flight.proc.is_alive():
            flight.proc.terminate()
        flight.proc.join(poll_interval_s)
        if flight.proc.is_alive():
            flight.proc.kill()
            flight.proc.join(poll_interval_s)
        try:
            flight.recv.close()
        except OSError:
            pass
        _release_process(flight.proc)
        _unlink_artifact_file(flight.artifact_path)
    in_flight.clear()


class ValidatorDaemon:
    """Poll -> clone -> re-verify base(non-zero)+result(zero) -> scope check -> sign -> post.

    The verifier is credential-free and reuses ``skeleton._run_verify_command``
    (bounded env, no shell, no ambient secrets) — the same sandboxing a miner's
    own verify run gets, per decision 8 (validator on the same perimeter).
    """

    def __init__(
        self, client: OrmasValidatorClient, config: ValidatorConfig, sign_fn: SignFn,
        *, protected: Any | None = None,
    ) -> None:
        self.client = client
        self.config = config
        self.sign_fn = sign_fn
        # A ProtectedAssignmentAttestor when this checker runs in the attested CVM.
        self.protected = protected
        self._protected_tokens: dict[str, Any] = {}
        self._gateway_artifact_paths: dict[str, Path] = {}

    def register(self, *, pubkey_hex: str, current_sign_fn: SignFn | None = None,
                 slots: int | None = None, slot_proof: Mapping[str, Any] | None = None) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"pubkey_hex": pubkey_hex}
        if current_sign_fn is not None:
            kwargs["current_sign_fn"] = current_sign_fn
        if slots is not None:
            kwargs["slots"] = slots
        if slot_proof is not None:
            kwargs["slot_proof"] = slot_proof
        if self.protected is not None:
            from .protected_attestation import PROTECTED_SERVICE_CELL
            kwargs["task_cells"] = [PROTECTED_SERVICE_CELL]
        return self.client.register(**kwargs)

    def _attest(self, assignment_id: str) -> Any:
        """Open one sealed read token for this assignment; raises ``GitError`` when refused."""
        from .protected_attestation import ProtectedAttestationError
        assignment_id = require_assignment_id(assignment_id)
        if self.protected is None:
            raise GitError("protected attestation unavailable")
        try:
            token = self.protected.fetch_read_token(assignment_id)
        except ProtectedAttestationError as exc:
            logging.getLogger(__name__).warning("protected attestation refused: %s", exc.reason)
            raise GitError("protected attestation refused") from None
        self._protected_tokens[assignment_id] = token
        return token

    def _token_valid(self, assignment_id: str) -> bool:
        from datetime import datetime, timezone

        valid_assignment_id = _assignment_id_or_none(assignment_id)
        if valid_assignment_id is None:
            return False
        assignment_id = valid_assignment_id
        token = self._protected_tokens.get(assignment_id)
        try:
            return token is not None and datetime.fromisoformat(
                token.expires_at.replace("Z", "+00:00")) > datetime.now(timezone.utc)
        except (TypeError, ValueError, AttributeError):
            return False

    def _release_workdir(self, assignment: Mapping[str, Any]) -> None:
        """The post retries only a signed decision; every re-review clones anew."""
        aid = assignment.get("assignment_id")
        if not isinstance(aid, str) or not re.fullmatch(r"asgn_[A-Za-z0-9_-]+", aid):
            return
        root = self.config.workdir_root
        workdir = root / aid
        if root.is_symlink() or workdir.is_symlink():
            return
        shutil.rmtree(workdir, ignore_errors=True)

    def _protected_clone(self, assignment: Mapping[str, Any], workdir: Path) -> None:
        from .outcomes_support import protected_repository_git
        assignment_id = require_assignment_id(assignment.get("assignment_id"))
        if self._token_valid(assignment_id):
            token = self._protected_tokens[assignment_id]
        else:
            token = self._attest(assignment_id)
        repo_url = assignment.get("repo_url")
        protected_repository_git(
            ["clone", "--no-checkout", repo_url, str(workdir)], cwd=workdir.parent,
            repo_url=repo_url, token=token.token, expires_at=token.expires_at)

    def _clone(self, assignment: Mapping[str, Any]) -> Path:
        workdir = contained_workdir(
            self.config.workdir_root,
            assignment.get("assignment_id"),
            field_name="assignment_id",
        )
        if workdir.exists():
            # Leftover half-created workdir from a failed attempt — replace it.
            shutil.rmtree(workdir)
        workdir.parent.mkdir(parents=True, exist_ok=True)
        try:
            if assignment.get("service_level") == "protected":
                # The token arrives only sealed to this CVM's key, never on the assignment.
                self._protected_clone(assignment, workdir)
                return workdir
            if validate_assignment_execution(assignment):
                from .outcomes_support import (
                    materialize_public_artifact_commit,
                    public_git,
                    repository_git,
                    validate_repository_credential,
                )
                gateway_meta = _validate_gateway_artifact_metadata(assignment)
                visibility = assignment['execution_contract']['execution_requirements']['repository_visibility']
                repo_url, credential = assignment.get('repo_url'), assignment.get('repo_credential')
                if visibility == 'private' and _app_read_expired(credential):
                    credential = _with_usable_read_credential(
                        self.client, assignment)["repo_credential"]
                validate_repository_credential(visibility, repo_url, credential)
                args = ['clone', '--no-checkout', repo_url, str(workdir)]
                if visibility == 'private':
                    repository_git(args, cwd=workdir.parent, repo_url=repo_url, credential=credential)
                else:
                    public_git(args, cwd=workdir.parent)
                if gateway_meta is not None:
                    aid = require_assignment_id(assignment.get("assignment_id"))
                    staged_path = getattr(self, "_gateway_artifact_paths", {}).get(aid)
                    if staged_path is not None:
                        artifact_bytes = staged_path.read_bytes()
                    elif self.client is not None:
                        artifact_bytes = self.client.get_assignment_artifact(aid)
                    else:
                        raise GitError("gateway artifact unavailable")
                    materialize_public_artifact_commit(
                        packet=_public_execution_packet_from_assignment(assignment),
                        workdir=workdir,
                        artifact_bytes=artifact_bytes,
                        expected_artifact_sha256=gateway_meta["artifact_sha256"],
                        expected_tree_sha=gateway_meta["artifact_tree_sha"],
                        expected_result_commit=str(assignment["result_commit"]),
                        job_id=str(assignment["job_id"]),
                        commit_timestamp=gateway_meta["artifact_commit_timestamp"],
                    )
                return workdir
            # The read credential is served by the gateway per assignment and exists on disk only for this clone; later checkout/diff need no credential.
            repo_url = str(assignment["repo_url"])
            with _credential_git_env(assignment.get("repo_credential"), repo_url=repo_url) as env:
                _run_git(["clone", repo_url, str(workdir)], cwd=workdir.parent, env=env)
        except Exception as exc:
            if not isinstance(exc, (GitError, ValueError, OSError, subprocess.SubprocessError)) and not _is_gateway_call_error(exc):
                raise
            shutil.rmtree(workdir, ignore_errors=True)  # drop git's partial clone
            raise GitError('repository clone failed') from exc
        return workdir

    def _review_error(
        self, assignment: Mapping[str, Any], error: BaseException | str, *, action: str = "review",
    ) -> str:
        cause = error
        while isinstance(cause, BaseException) and cause.__cause__ is not None:
            cause = cause.__cause__
        # A verifier timeout can carry partial output from the client's code.
        stderr = None if isinstance(cause, subprocess.TimeoutExpired) else getattr(cause, "stderr", None)
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        detail = str(cause) + (f": {stderr}" if stderr else "")
        credential = assignment.get("repo_credential")
        if isinstance(credential, Mapping):
            for field in ("token", "private_key"):
                value = credential.get(field)
                if isinstance(value, str) and value:
                    detail = detail.replace(value, "[redacted]")
        protected_id = _assignment_id_or_none(assignment.get("assignment_id"))
        token = self._protected_tokens.get(protected_id) if protected_id is not None else None
        if token is not None:
            detail = detail.replace(token.token, "[redacted]")
        kind = type(cause).__name__ if isinstance(cause, BaseException) else "verification"
        logging.getLogger(__name__).warning(
            "%s failed for assignment %s: %s: %s",
            action, _assignment_id_or_none(assignment.get("assignment_id")) or "-", kind,
            " ".join(detail.splitlines()),
        )
        return "error"

    def _clone_with_retry(self, assignment: Mapping[str, Any]) -> Path | None:
        # No remaining deadline is sent. Use one default polling window (15 s),
        # capped by the assignment's timeout_s; its whole-second unit sets the pause.
        window_s = float(DEFAULT_POLL_INTERVAL_S)
        contract = assignment.get("acceptance_contract")
        policy = contract.get("policy") if isinstance(contract, Mapping) else None
        timeout_s = policy.get("timeout_s") if isinstance(policy, Mapping) else None
        if type(timeout_s) is int and timeout_s > 0:
            window_s = min(window_s, timeout_s)
        pause_s = 1.0
        attempts = math.ceil(window_s / pause_s)
        deadline = time.monotonic() + window_s
        for attempt in range(attempts):
            try:
                return self._clone(assignment)
            except GitError as exc:
                self._review_error(assignment, exc, action="repository clone")
            if attempt + 1 == attempts or time.monotonic() + pause_s >= deadline:
                break
            time.sleep(pause_s)
            if time.monotonic() >= deadline:
                break
        return None

    def _decide(self, assignment: Mapping[str, Any], workdir: Path) -> str:
        """Independent accept/reject/error — never the miner's self-report.

        ``error`` means the VALIDATOR could not complete its own review (a git
        failure); it is excluded from quorum (``outcomes_validators.resolve_quorum``)
        rather than counted against the miner.
        """
        if _assignment_id_or_none(assignment.get("assignment_id")) is None:
            return "error"
        try:
            public_execution = validate_assignment_execution(assignment)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return self._review_error(assignment, exc)
        base_commit = str(assignment["base_commit"])
        result_commit = str(assignment["result_commit"])
        verify_command = str(assignment["verify_command"])
        allowed = list(assignment.get("allowed_paths") or [])
        immutable = list(assignment.get("immutable_paths") or [])
        validation_run_id = uuid.uuid4().hex

        try:
            diff_out = _run_git(
                ["diff", "--no-ext-diff", "--no-textconv",
                 "--name-only", "--no-renames", "-z",
                 base_commit, result_commit, "--"], cwd=workdir,
            )
            changed = list(_nul_git_paths(diff_out))
        except GitError as exc:
            return self._review_error(assignment, exc)

        # Scope is authoritative before toolchain provisioning or either
        # verifier can execute repository-controlled code.
        touches_immutable = bool(immutable) and any(
            _path_covered_by_allowed(path, immutable) for path in changed
        )
        scope_ok = (not allowed) or all(
            _path_covered_by_allowed(path, allowed) for path in changed
        )
        if touches_immutable or not scope_ok:
            return "reject"

        try:
            prefix = None if public_execution else provision_toolchain(
                assignment.get("toolchain"), workdir
            )
        except (ToolchainUnavailable, ValueError, TypeError, KeyError, AttributeError) as exc:
            return self._review_error(assignment, exc)

        # Same bound on both phases. Public packets use the profile timeout
        # plus the 35s margin prepare_task_packet already applies. Legacy has
        # no owner-chosen magnitude, so None keeps the unbounded verify call.
        verify_timeout_s = None
        if public_execution:
            verify_timeout_s = (
                assignment["execution_contract"]["verifier_profile"]["timeout_s"]
                + VERIFY_TIMEOUT_MARGIN_S
            )

        try:
            _run_git(["checkout", base_commit], cwd=workdir)
        except GitError as exc:
            return self._review_error(assignment, exc)
        trusted_venv_interpreters = (
            getattr(prefix, "trusted_interpreters", None)
            if prefix is not None
            else None
        )

        def verify(phase):
            if evidence_root(verify_command) is None:
                return _run_verify_command(verify_command, cwd=workdir, path_prefix=prefix,
                                           raise_setup_errors=True,
                                           trusted_public_python=public_execution,
                                           timeout_s=verify_timeout_s,
                                           trusted_venv_interpreters=trusted_venv_interpreters)
            return _run_verify_command(verify_command, cwd=workdir, path_prefix=prefix,
                                       raise_setup_errors=True,
                                       trusted_public_python=public_execution,
                                       timeout_s=verify_timeout_s,
                                       trusted_venv_interpreters=trusted_venv_interpreters,
                                       evidence_identity={
                "job_id": assignment.get("job_id"), "role": "validator",
                "assignment_id": assignment.get("assignment_id"), "phase": phase,
                "validation_run_id": validation_run_id,
                "evidence_digest_sha256": assignment.get("evidence_digest_sha256"),
            })

        try:
            base_exit = verify("base")
        except subprocess.TimeoutExpired as exc:
            # The base commit is the client's code. A hang is a failed
            # preflight reproduction, same as a public base exit other than 86.
            return self._review_error(assignment, exc)
        except (ValueError, OSError) as exc:
            return self._review_error(assignment, exc)
        if public_execution and base_exit != 86:
            # The frozen preflight could not be reproduced. An already-green
            # or broken base is no evidence of a miner's implementation quality.
            return self._review_error(assignment, f"base verifier returned {base_exit}, expected 86")
        if evidence_root(verify_command) is not None and base_exit in (74, 127):
            return self._review_error(assignment, f"base verifier setup failed: exit {base_exit}")

        try:
            _run_git(["checkout", result_commit], cwd=workdir)
        except GitError as exc:
            return self._review_error(assignment, exc)
        try:
            result_exit = verify("result")
        except subprocess.TimeoutExpired:
            # A launched result verifier that hangs is the miner's outcome.
            return "reject"
        except (ValueError, OSError) as exc:
            return self._review_error(assignment, exc)
        if public_execution:
            # Only exit 0 accepts. Every other int, including runtime-error
            # exits, is a counted miss rather than a neutral checker error.
            return "accept" if result_exit == 0 else "reject"
        if evidence_root(verify_command) is not None and result_exit in (74, 127):
            return self._review_error(assignment, f"result verifier setup failed: exit {result_exit}")

        if base_exit == 0:
            # The fail-on-base contract is broken (the base already passes) —
            # the pass can't be attributed to this delivery. Fail closed.
            return "reject"
        if result_exit != 0:
            return "reject"
        if touches_immutable or not scope_ok:
            return "reject"
        return "accept"

    def _preface(self, assignment: Mapping[str, Any]) -> tuple[str, str | None]:
        """Parent-only gate: digest check before any clone.

        ``skip`` — no digest to sign (same as today's early return). ``error`` —
        sign and post ``error`` without a repository. ``review`` — clone and decide.
        """
        if _is_graded_assignment(assignment):
            return ('skip', None)
        if _assignment_id_or_none(assignment.get("assignment_id")) is None:
            return ("skip", None)
        expected_digest = assignment.get("evidence_digest_sha256")
        if not isinstance(expected_digest, str) or _SHA256_HEX_RE.fullmatch(expected_digest) is None:
            # There is no valid assignment identity to acknowledge. Never sign
            # an invented empty digest or access a repository for this row.
            return ("skip", None)
        try:
            fields = canonical_evidence_fields(
                job_id=str(assignment["job_id"]),
                miner_id=str(assignment["miner_id"]),
                base_commit=str(assignment["base_commit"]),
                result_commit=str(assignment["result_commit"]),
                repo_url=assignment.get("repo_url"),
                verify_command=str(assignment["verify_command"]),
                allowed_paths=list(assignment.get("allowed_paths") or []),
                immutable_paths=list(assignment.get("immutable_paths") or []),
                toolchain=(
                    assignment.get("toolchain") if isinstance(assignment.get("toolchain"), dict) else None
                ),
                execution_contract=assignment.get("execution_contract"),
                acceptance_contract=assignment.get("acceptance_contract"),
            )
            digest = evidence_digest_hex(fields)
            if digest != expected_digest:
                raise ValueError("assignment_evidence_mismatch")
            validate_assignment_execution(assignment)
            _validate_gateway_artifact_metadata(assignment)
        except (ValueError, KeyError, TypeError, AttributeError):
            return ("error", expected_digest)
        return ("review", expected_digest)

    def _sign_and_post(self, assignment: Mapping[str, Any], digest: str, decision: str) -> None:
        # An error acknowledges the original assignment identity, including a
        # malformed contract. It cannot enter the acceptance quorum, and avoids
        # retrying a deterministic invalid assignment through an empty signature.
        assignment_id = require_assignment_id(assignment.get("assignment_id"))
        signature_hex = self.sign_fn(digest)
        self.client.post_decision(
            assignment_id, decision=decision, signature_hex=signature_hex,
        )

    def run_once(self) -> bool:
        """Review one pending assignment if any. False when idle.

        An HTTP status or transport error from ``list_assignments`` or from one
        ``post_decision`` is logged and does not escape, so the single-slot serve
        loop keeps polling. A 409 is a benign late decision after settlement
        (for example ``validator_timeout``): drop that assignment's local read
        token and do not post it again in this pass.
        """
        try:
            assignments = self.client.list_assignments()
        except Exception as exc:
            if not _is_gateway_call_error(exc):
                raise
            _log_gateway_failure("list_assignments", exc)
            return False
        assignments = _admitted_assignments(self, assignments)
        if not assignments:
            return False
        attested = False
        saw_late = False
        for row in assignments:
            if not isinstance(row, Mapping):
                continue
            assignment_id = _assignment_id_or_none(row.get("assignment_id"))
            if assignment_id is None:
                continue
            if _is_graded_assignment(row):
                continue  # Decline without signing, cloning or starving Verified rows.
            if row.get("attestation_required"):
                # Phase one: attest for this stub; a later poll lists its evidence. A stub
                # already attested with a live token waits for that listing, and a refused
                # stub never blocks the rows after it; both retry on the next poll.
                if self._token_valid(assignment_id):
                    continue
                try:
                    self._attest(assignment_id)
                except GitError:
                    continue
                attested = True
                continue
            kind, digest = self._preface(row)
            if kind == "skip" or digest is None:
                # Same as before for a bad row at the head. After a late 409, sleep
                # instead of spinning on a settled row that is still listed above it.
                return not saw_late
            decision = "error"
            if kind == "review":
                try:
                    workdir = self._clone_with_retry(row)
                    if workdir is not None:
                        decision = self._decide(row, workdir)
                finally:
                    self._release_workdir(row)
            try:
                self._sign_and_post(row, digest, decision)
            except Exception as exc:
                if not _is_gateway_call_error(exc):
                    raise
                _log_gateway_failure("post_decision", exc)
                self._protected_tokens.pop(assignment_id, None)
                if _http_status(exc) == 409:
                    # Benign late decision. One post for this assignment in this pass.
                    saw_late = True
                    continue
                return False
            self._protected_tokens.pop(assignment_id, None)
            return True
        return False if saw_late else attested

    def serve(
        self,
        slots: int,
        poll_interval_s: float,
        *,
        until: Callable[[], bool] | None = None,
    ) -> None:
        """Review until stopped. One slot stays inline; more slots use child processes.

        With Protected attestation the parent attests and hands each child only its
        own assignment's read token (U3a); the signer never leaves the parent.
        A failed list or decision post in the single-slot loop does not end it.
        """
        import time

        if slots == 1:
            while True:
                if until is not None and until():
                    return
                worked = self.run_once()
                if until is not None and until():
                    return
                if not worked:
                    time.sleep(poll_interval_s)
            return
        self._serve_parallel(slots, poll_interval_s, until=until)

    def _serve_parallel(
        self,
        slots: int,
        poll_interval_s: float,
        *,
        until: Callable[[], bool] | None,
    ) -> None:
        """Up to ``slots`` reviews at once. Each review is its own process."""
        import multiprocessing
        import time

        ctx = multiprocessing.get_context("spawn")
        in_flight: dict[Any, _ReviewFlight] = {}
        pending: dict[Any, _PendingPost] = {}
        posted: set[Any] = set()
        crashed: set[Any] = set()
        deferred: set[Any] = set()
        try:
            while True:
                finished = _reap_reviews(
                    self, in_flight, pending, crashed, deferred, poll_interval_s,
                )
                posted_now = _retry_pending_posts(self, pending, posted)
                dispatched = _fill_slots(
                    self, ctx, in_flight, pending, posted, crashed, deferred, slots,
                )
                posted_now = posted_now or _retry_pending_posts(self, pending, posted)
                if until is not None and until():
                    return
                if finished or posted_now or dispatched:
                    continue
                if in_flight:
                    multiprocessing.connection.wait(
                        [flight.recv for flight in in_flight.values()],
                        timeout=poll_interval_s,
                    )
                else:
                    time.sleep(poll_interval_s)
        finally:
            _stop_reviews(in_flight, poll_interval_s)


def _load_cli_secret(*, token_env: str | None, token_path: str | None) -> str:
    """Read a service credential without following links or exposing its bytes."""
    from .client import load_token
    from ._private_file import read_private_text

    if token_path is None:
        return load_token(token_env=token_env)
    value = read_private_text(token_path, label="validator credential", strip=True)
    if not value:
        raise ValueError("validator credential must be a private regular file owned by the service user")
    return value


def _positive_slot_count(value: str) -> int:
    import argparse

    if not re.fullmatch(r"[0-9]+", value):
        raise argparse.ArgumentTypeError("--slots must be a positive integer")
    slots = int(value, 10)
    if slots < 1:
        raise argparse.ArgumentTypeError("--slots must be a positive integer")
    return slots


def _assignment_timeout_s(assignment: Mapping[str, Any]) -> Any:
    """The review timeout from ``acceptance_contract.policy.timeout_s``, if any."""
    contract = assignment.get("acceptance_contract")
    if not isinstance(contract, Mapping):
        return None
    policy = contract.get("policy")
    if not isinstance(policy, Mapping):
        return None
    return policy.get("timeout_s")


def _list_only_lines(assignments: Any) -> list[str]:
    """One stable stdout line per assignment; ``-`` marks a missing field."""
    rows = list(assignments) if isinstance(assignments, (list, tuple)) else []
    if not rows:
        return ["no assignments"]
    lines = []
    for assignment in rows:
        record = assignment if isinstance(assignment, Mapping) else {}
        assignment_id = _assignment_id_or_none(record.get("assignment_id"))
        job_id = record.get("job_id")
        timeout_s = _assignment_timeout_s(record)
        lines.append(
            f"{assignment_id if assignment_id else '-'} "
            f"job={job_id if job_id else '-'} "
            f"timeout_s={timeout_s if timeout_s else '-'}"
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    """Run the installed task-checker component of the SN76 validator."""
    import argparse

    parser = argparse.ArgumentParser(description="Ormas SN76 task validator")
    parser.add_argument("--gateway", required=True, help="Gateway base URL")
    token_args = parser.add_mutually_exclusive_group(required=True)
    token_args.add_argument("--token-env", help="Env var holding the validator bearer token")
    token_args.add_argument("--token-file", help="Private file holding the validator bearer token")
    key_args = parser.add_mutually_exclusive_group(required=True)
    key_args.add_argument("--private-key-env", help="Env var holding the hex Ed25519 decision key")
    key_args.add_argument("--private-key-file", help="Private file holding the hex Ed25519 decision key")
    current_key_args = parser.add_mutually_exclusive_group()
    current_key_args.add_argument("--current-private-key-env", help="Env var holding the old key for re-key proof")
    current_key_args.add_argument("--current-private-key-file", help="Private file holding the old key for re-key proof")
    parser.add_argument("--workdir-root", default=str(Path.cwd() / "ormas-validator-work"))
    parser.add_argument("--once", action="store_true", help="Review one assignment, exit 3 if idle")
    parser.add_argument(
        "--list-only", action="store_true",
        help="Print current assignments (id, job, review timeout) and exit without reviewing",
    )
    parser.add_argument(
        "--slots", type=_positive_slot_count, default=1,
        help="assignment reviews at once (default: 1)",
    )
    parser.add_argument(
        "--slot-memory-mib", type=_positive_slot_count, default=DEFAULT_SLOT_MEMORY_MIB,
        help="memory each review slot must hold resident in the boot slot probe (default: 1536)",
    )
    parser.add_argument("--poll-interval-s", type=float, default=15.0)
    args = parser.parse_args(argv)
    if not 0 < args.poll_interval_s < float("inf"):
        parser.error("--poll-interval-s must be finite and positive")
    try:
        args.gateway = require_secure_gateway_url(args.gateway)
    except ValueError as exc:
        parser.error(str(exc))
    token = _load_cli_secret(token_env=args.token_env, token_path=args.token_file)
    if args.token_env:
        os.environ.pop(args.token_env, None)
    private_key = _load_cli_secret(token_env=args.private_key_env, token_path=args.private_key_file)
    if args.private_key_env:
        os.environ.pop(args.private_key_env, None)
    current_sign_fn = None
    if args.current_private_key_env or args.current_private_key_file:
        current_key = _load_cli_secret(token_env=args.current_private_key_env,
                                       token_path=args.current_private_key_file)
        if args.current_private_key_env:
            os.environ.pop(args.current_private_key_env, None)
        current_sign_fn, _ = make_ed25519_signer(current_key)
    from .protected_attestation import ProtectedAssignmentAttestor, evidence_fn_from_env
    try:
        evidence_fn = evidence_fn_from_env(os.environ)
    except ValueError as exc:
        parser.error(str(exc))
    sign_fn, pubkey = make_ed25519_signer(private_key)
    client = OrmasValidatorClient(base_url=args.gateway, token=token)
    try:
        protected = (ProtectedAssignmentAttestor(
                         client, evidence_fn, signer_pubkey=bytes.fromhex(pubkey))
                     if evidence_fn is not None else None)
        # List-only never clones, reviews, posts, reads a credential, or creates
        # the review workdir; it only reports the current assignments.
        registrar = (ValidatorDaemon(client, ValidatorConfig(workdir_root=Path(args.workdir_root)),
                                     sign_fn, protected=protected)
                     if not args.list_only else None)

        def _register() -> None:
            nonlocal slots
            if registrar is not None:
                extra: dict[str, Any] = {} if args.once else {"slots": 1}
                if current_sign_fn is None:
                    ack = registrar.register(pubkey_hex=pubkey, **extra)
                else:
                    ack = registrar.register(pubkey_hex=pubkey, current_sign_fn=current_sign_fn, **extra)
                if slots > 1:
                    # Advertise one slot until the probe proves more, then the measured count.
                    from datetime import datetime, timezone
                    measured, cpu_count = measure_concurrent_slots(
                        slots, per_slot_memory_mib=args.slot_memory_mib)
                    slots = max(1, measured)
                    if measured < args.slots:
                        logging.getLogger(__name__).warning(
                            "slot probe measured %d of %d slots", measured, args.slots)
                    proof = build_slot_proof(
                        subject_id=str(ack["validator_id"]), pubkey_hex=pubkey, measured=slots,
                        per_slot_memory_mib=args.slot_memory_mib, cpu_count=cpu_count,
                        measured_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        sign_fn=sign_fn)
                    registrar.register(pubkey_hex=pubkey, slots=slots, slot_proof=proof)
            else:
                if protected is None:
                    client.register(pubkey_hex=pubkey)
                else:
                    from .protected_attestation import PROTECTED_SERVICE_CELL
                    client.register(pubkey_hex=pubkey, task_cells=[PROTECTED_SERVICE_CELL])

        slots = 1 if args.once or args.list_only else args.slots
        _register()
        if args.list_only:
            for line in _list_only_lines(client.list_assignments()):
                print(line)
            return 0
        daemon = registrar
        assert daemon is not None
        if args.once:
            return 0 if daemon.run_once() else 3
        daemon.serve(slots, args.poll_interval_s)
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
