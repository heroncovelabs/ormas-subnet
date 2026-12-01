"""Ormas miner wire protocol — the ``ormas-runner-v1`` DTOs.

This is a **copy**, not an import, of the DTOs defined in
``tensorbox_spec.mcp_server.ormas_http_client`` (the private monorepo). The two must
stay byte-compatible on field names, types, and validation because they serialize to
the same wire format accepted by the gateway's ``/api/runner/v1`` routes
(``tensorbox_spec/customer_api/runner_api.py``). ``public_subnet/tests/test_protocol_parity.py``
(in the private repo, not shipped here) asserts the two stay in sync; if you change a
field here, the private copy must change too, and vice versa.

See ``public_subnet/docs/protocol.md`` for the full wire contract and
``docs/DECISIONS.md`` for why this package
exists at all: the miner posts a firm bid for a whole task and is paid only on
accepted delivery — this module is the shape of that conversation, not the mining
logic itself.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Mapping, TypeVar

from ._workdir import require_safe_component
from .public_acceptance import validate_acceptance_contract

RUNNER_PROTOCOL_V1 = "ormas-runner-v1"
RUNNER_DEVICE_HEADER = "X-Ormas-Runner-Device"

# Miner-reported terminal state after a solve attempt. Advisory only — the
# validator's own re-run of the verify command is what determines payment
# (decision doc §8); a miner claiming "verified" is not the acceptance oracle.
VERIFICATION_STATES = frozenset(
    {
        "verified",
        "failed",
        "scope_violation",
        "setup_failure",
        "repair_refused",
        "publish_failed",
        "budget_exceeded",
        "aborted",
    }
)

__all__ = [
    "RUNNER_PROTOCOL_V1",
    "RUNNER_DEVICE_HEADER",
    "VERIFICATION_STATES",
    "RunnerRegistration",
    "RepoRegistration",
    "TaskDraft",
    "TaskLease",
    "TaskEvent",
    "TaskReceipt",
    "TaskTerminal",
]

_T = TypeVar("_T", bound="_RunnerWireDTO")

# Fields the wire protocol refuses everywhere — client-local secrets and paths
# must never cross to the gateway. Matches
# ``tensorbox_spec.mcp_server.ormas_http_client._FORBIDDEN_RUNNER_WIRE_FIELDS``.
_FORBIDDEN_RUNNER_WIRE_FIELDS = frozenset(
    {
        "provider_key",
        "repo_path",
        "raw_source",
        "raw_prompt",
        "raw_output",
        "raw_diff",
        "tenant_id",
        "client_0",
        "rao",
    }
)

def _wire_value(value: Any) -> Any:
    """Return a JSON-shaped copy of one DTO field without exposing internals."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, tuple):
        return list(value)
    return value


def require_task_id(task_id: str) -> str:
    """Reject untrusted path segments before they reach a dynamic runner URL."""
    return require_safe_component(task_id, field_name="task_id")


def snapshot_evidence(value: Any) -> Any:
    """Deep-copy evidence into plain JSON-shaped containers; fail closed on risk.

    Caller-owned mappings/lists must not ride the wire by reference. Nested keys
    in ``_FORBIDDEN_RUNNER_WIRE_FIELDS`` and non-JSON values are rejected — never
    stringified or dropped.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (str, int, float)):
        return value
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("evidence mapping keys must be strings")
            if key in _FORBIDDEN_RUNNER_WIRE_FIELDS:
                raise ValueError(f"forbidden runner V1 field: {key}")
            out[key] = snapshot_evidence(item)
        return out
    if isinstance(value, (list, tuple)):
        return [snapshot_evidence(item) for item in value]
    raise ValueError("unsupported evidence value")


class _RunnerWireDTO:
    """Shared strict serialization for the V1 miner control-plane DTOs.

    The DTOs intentionally carry sanitized task metadata only. A provider
    credential, absolute local repository path, raw source, or any
    caller-selected tenant identifier must never cross this seam.
    """

    def to_wire(self) -> dict[str, Any]:
        return {
            "schema_version": RUNNER_PROTOCOL_V1,
            **{field.name: _wire_value(getattr(self, field.name)) for field in fields(self)},
        }

    @classmethod
    def from_wire(cls: type[_T], payload: Mapping[str, Any]) -> _T:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")

        keys = set(payload)
        forbidden = sorted(keys & _FORBIDDEN_RUNNER_WIRE_FIELDS)
        if forbidden:
            raise ValueError(f"forbidden runner V1 field: {forbidden[0]}")

        expected = {field.name for field in fields(cls)}
        allowed = expected | {"schema_version"}
        unknown = sorted(keys - allowed)
        if unknown:
            raise ValueError(f"unknown runner V1 field: {unknown[0]}")

        if payload.get("schema_version") != RUNNER_PROTOCOL_V1:
            raise ValueError("schema_version must be 'ormas-runner-v1'")

        missing = sorted(expected - keys)
        if missing:
            raise ValueError(f"missing runner V1 field: {missing[0]}")

        return cls(**{field.name: payload[field.name] for field in fields(cls)})


@dataclass(frozen=True)
class RunnerRegistration(_RunnerWireDTO):
    runner_id: str
    runner_version: str
    platform: str
    capacity: int
    health: Mapping[str, Any]
    miner_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "health", MappingProxyType(dict(self.health)))

    def to_wire(self) -> dict[str, Any]:
        payload = super().to_wire()
        if self.miner_id is None:
            payload.pop("miner_id", None)
        return payload

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> RunnerRegistration:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        data = dict(payload)
        data.setdefault("miner_id", None)
        return super().from_wire(data)


@dataclass(frozen=True)
class RepoRegistration(_RunnerWireDTO):
    repo_id: str
    display_alias: str
    base_commit: str
    preflight_state: str


@dataclass(frozen=True)
class TaskDraft(_RunnerWireDTO):
    task_id: str
    runner_id: str
    repo_id: str
    base_commit: str
    brief: str
    verify_command: str
    allowed_paths: tuple[str, ...] | list[str]
    budget_usd: float | None
    work_packet: Mapping[str, Any]
    work_packet_sha256: str
    attempt: int
    parent_job_id: str
    repair_findings: tuple[Any, ...] | list[Any]
    repair_evidence: Mapping[str, Any] | None = None
    # Credential-free clone source for a miner with no local bind (https/ssh URL,
    # never a token); empty when a bound repo_id already covers it.
    repo_url: str = ""
    # Served once on the claim response over the authenticated runner channel;
    # never persisted or logged; mirrors the gateway's TaskDraft. Excluded
    # from repr so a logged draft never shows the token.
    repo_credential: Mapping[str, Any] | None = field(default=None, repr=False)
    # Frozen server-owned public acceptance policy and claim plan. Legacy jobs
    # omit this field entirely; public jobs require the qualified extension.
    acceptance_contract: Mapping[str, Any] | None = None
    # Original Graded job whose accepted offer this revision reuses; for the
    # first revision, that original job is its parent.
    graded_parent_job_id: str | None = None
    graded_round_kind: str | None = None
    # Delivery mode for Standard public tasks ("github_branch" or "gateway_artifact").
    # Omitted on the wire when None so legacy and default GitHub-branch drafts keep
    # their exact byte shape.
    delivery_mode: str | None = None

    def __post_init__(self) -> None:
        require_task_id(self.task_id)
        parent = self.graded_parent_job_id
        kind = self.graded_round_kind
        valid_lineage = (parent is None and kind is None) or (
            kind == "revision" and isinstance(parent, str) and bool(parent.strip())
        )
        if not valid_lineage:
            raise ValueError("invalid graded revision lineage")
        if self.delivery_mode is not None and self.delivery_mode not in (
            "github_branch",
            "gateway_artifact",
        ):
            raise ValueError("invalid delivery_mode")
        object.__setattr__(self, "allowed_paths", tuple(self.allowed_paths))
        object.__setattr__(self, "work_packet", MappingProxyType(dict(self.work_packet)))
        object.__setattr__(self, "repair_findings", tuple(self.repair_findings))
        if self.repo_credential is not None:
            object.__setattr__(self, "repo_credential", MappingProxyType(dict(self.repo_credential)))
        contract = self.acceptance_contract
        if contract is not None:
            object.__setattr__(
                self,
                "acceptance_contract",
                MappingProxyType(validate_acceptance_contract(dict(contract))),
            )
        evidence = self.repair_evidence
        if evidence is None:
            object.__setattr__(self, "repair_evidence", None)
        else:
            snapshotted = snapshot_evidence(evidence)
            if not isinstance(snapshotted, dict):
                raise ValueError("repair_evidence must be a mapping")
            object.__setattr__(self, "repair_evidence", MappingProxyType(snapshotted))

    def to_wire(self) -> dict[str, Any]:
        payload = super().to_wire()
        evidence = self.repair_evidence
        if evidence is None:
            payload.pop("repair_evidence", None)
        else:
            payload["repair_evidence"] = snapshot_evidence(dict(evidence))
        if self.repo_credential is None:
            payload.pop("repo_credential", None)
        else:
            payload["repo_credential"] = dict(self.repo_credential)
        if self.acceptance_contract is None:
            payload.pop("acceptance_contract", None)
        else:
            payload["acceptance_contract"] = validate_acceptance_contract(
                dict(self.acceptance_contract)
            )
        if self.graded_parent_job_id is None:
            payload.pop("graded_parent_job_id", None)
        if self.graded_round_kind is None:
            payload.pop("graded_round_kind", None)
        if self.delivery_mode is None:
            payload.pop("delivery_mode", None)
        return payload

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> TaskDraft:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        data = dict(payload)
        data.setdefault("repair_evidence", None)
        data.setdefault("repo_url", "")
        data.setdefault("repo_credential", None)
        data.setdefault("acceptance_contract", None)
        data.setdefault("graded_parent_job_id", None)
        data.setdefault("graded_round_kind", None)
        data.setdefault("delivery_mode", None)
        return super().from_wire(data)


@dataclass(frozen=True)
class TaskLease(_RunnerWireDTO):
    lease_id: str
    task_id: str
    expires_at: str
    selected_cell: str
    provider_pin: str
    fallback_policy: str
    hold_ref: str
    now: str
    outcome_price_usd: float
    # Opaque id the miner sent on the claim that created this lease.
    # Omitted on the wire when the claim did not send one.
    claim_request_id: str | None = None
    bid_id: str | None = None
    offer_kind: str = "firm"
    # Limit offers: the miner's expected charge, at or below ``limit_usd``.
    estimate_usd: float | None = None
    limit_usd: float | None = None
    # Offered duration accepted for this lease and the gateway's absolute solve
    # cutoff (ISO-8601 UTC), fixed when the lease was granted. Present only on
    # ``offers`` claims whose accepted offer carried ``wall_s``; omitted otherwise,
    # so older decoders keep working. Renewal and re-serving never extend it.
    wall_s: float | None = None
    solve_deadline_at: str | None = None
    # Gateway authority bound to this authenticated claim; opt-in only.
    service_level: str | None = None

    def __post_init__(self) -> None:
        require_task_id(self.task_id)
        if self.service_level is not None and (
                not isinstance(self.service_level, str)
                or self.service_level not in {"standard", "protected"}):
            raise ValueError("invalid lease service_level")
        if self.wall_s is None and self.solve_deadline_at is None:
            return
        if _positive_wall_s(self.wall_s) is None or not _utc_deadline(self.solve_deadline_at):
            raise ValueError("invalid lease wall_s/solve_deadline_at")

    def to_wire(self) -> dict[str, Any]:
        payload = super().to_wire()
        if self.service_level is None:
            payload.pop("service_level", None)
        if self.claim_request_id is None:
            payload.pop("claim_request_id", None)
        if self.wall_s is None:
            payload.pop("wall_s", None)
            payload.pop("solve_deadline_at", None)
        return payload

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> TaskLease:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        data = dict(payload)
        data.setdefault("claim_request_id", None)
        data.setdefault("service_level", None)
        data.setdefault("bid_id", None)
        data.setdefault("offer_kind", "firm")
        data.setdefault("estimate_usd", None)
        data.setdefault("limit_usd", None)
        if "wall_s" in data or "solve_deadline_at" in data:
            # Present timing is a complete pair; an explicit null is not absence.
            if data.get("wall_s") is None or data.get("solve_deadline_at") is None:
                raise ValueError("invalid lease wall_s/solve_deadline_at")
        data.setdefault("wall_s", None)
        data.setdefault("solve_deadline_at", None)
        return super().from_wire(data)


def _positive_wall_s(value: Any) -> float | None:
    """Finite positive seconds, integer or fractional; bool refused."""
    if type(value) not in (int, float):
        return None
    try:
        wall = float(value)
    except OverflowError:
        return None
    return wall if math.isfinite(wall) and wall > 0 else None


def _utc_deadline(value: Any) -> bool:
    """A timezone-aware ISO-8601 instant at UTC offset zero."""
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.utcoffset() == timedelta(0)


@dataclass(frozen=True)
class TaskEvent(_RunnerWireDTO):
    lease_id: str
    state: str
    occurred_at: str
    error_category: str | None


@dataclass(frozen=True)
class TaskReceipt(_RunnerWireDTO):
    lease_id: str
    generation_ids: tuple[str, ...] | list[str]
    actual_provider: str
    model: str | None
    prompt_tokens: int
    completion_tokens: int
    cache_read_input_tokens: int
    cache_creation_input_tokens: int
    reasoning_tokens: int
    upstream_cost_usd: float | None
    finish_reason: str | None
    metering_complete: bool
    # Optional diagnostics for an operator that elects to report child models.
    # Network acceptance never requires disclosure of a miner's model routing.
    child_model_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "generation_ids", tuple(self.generation_ids))
        object.__setattr__(self, "child_model_ids", tuple(self.child_model_ids))

    def to_wire(self) -> dict[str, Any]:
        payload = super().to_wire()
        if payload.get("model") is None:
            payload.pop("model", None)
        return payload

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> TaskReceipt:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        data = dict(payload)
        data.setdefault("model", None)
        return super().from_wire(data)


@dataclass(frozen=True)
class TaskTerminal(_RunnerWireDTO):
    lease_id: str
    verification_state: str
    result_ref: str | None
    settlement_state: str
    rating: str | None
    result_commit: str
    # Limit offers only: omitted on the wire when None.
    settled_price_usd: float | None = None

    def to_wire(self) -> dict[str, Any]:
        payload = super().to_wire()
        if payload.get("settled_price_usd") is None:
            payload.pop("settled_price_usd", None)
        return payload

    @classmethod
    def from_wire(cls, payload: Mapping[str, Any]) -> TaskTerminal:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        data = dict(payload)
        data.setdefault("settled_price_usd", None)
        return super().from_wire(data)
