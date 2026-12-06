"""Thin HTTP client for the Ormas gateway ``/api/runner/v1`` miner control plane.

Extracted from the private ``tensorbox_spec.mcp_server.ormas_http_client``'s
``OrmAsGatewayClient`` (the runner-facing subset only — the customer task API,
Outcomes project/job admin, and review endpoints stay private; a miner never
calls them). See ``public_subnet/docs/protocol.md`` for the route contract.

The client never reads a hardcoded token path. Pass either ``token`` directly, or
``token_env`` (an environment variable name) / ``token_path`` (a file path) and
call :func:`load_token` yourself — the caller owns where the token lives.
"""
from __future__ import annotations

import math
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from ._gateway_url import require_secure_gateway_url
from ._private_file import read_private_text
from .protocol import (
    RUNNER_DEVICE_HEADER,
    RUNNER_PROTOCOL_V1,
    RepoRegistration,
    RunnerRegistration,
    TaskDraft,
    TaskEvent,
    TaskLease,
    TaskReceipt,
    TaskTerminal,
    require_task_id,
    snapshot_evidence,
)

__all__ = ["OrmasMinerClient", "OrmasGatewayError", "load_token"]

# Mirrors the gateway's ``runner_api.CLAIM_PAGE_LIMIT``: the most offers one claim may carry.
CLAIM_PAGE_LIMIT = 20
HOTKEY_CHALLENGE_TTL_S = 300
HOTKEY_CHALLENGE_CLOCK_SKEW_S = 300
HOTKEY_CHALLENGE_MAX_BYTES = 512
_HOTKEY = re.compile(r"[1-9A-HJ-NP-Za-km-z]{30,64}")
_MINER_IDENTITY = re.compile(r"miner:[A-Za-z0-9_-]{1,128}")
_HOTKEY_NONCE = re.compile(r"[0-9a-f]{32}")


def _utc_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError("invalid hotkey challenge payload")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid hotkey challenge payload") from None
    if parsed.tzinfo is None:
        raise ValueError("invalid hotkey challenge payload")
    return parsed.astimezone(timezone.utc)


def _utc_now() -> datetime:
    """Clock seam for deterministic freshness tests."""
    return datetime.now(timezone.utc)


def _validate_hotkey_challenge(payload: Any, *, hotkey_ss58: str) -> dict[str, Any]:
    """Validate the official domain-separated statement before releasing a signature."""
    if not isinstance(payload, Mapping) or _HOTKEY.fullmatch(hotkey_ss58) is None:
        raise ValueError("invalid hotkey challenge payload")
    challenge = payload.get("challenge")
    miner_identity = payload.get("miner_identity")
    expires_at = payload.get("expires_at")
    server_now_text = payload.get("now")
    if (
        not isinstance(challenge, str)
        or len(challenge.encode("utf-8")) > HOTKEY_CHALLENGE_MAX_BYTES
        or not isinstance(miner_identity, str)
        or _MINER_IDENTITY.fullmatch(miner_identity) is None
        or not isinstance(expires_at, str)
    ):
        raise ValueError("invalid hotkey challenge payload")

    prefix = f"ormas-hotkey:v1:{miner_identity}:{hotkey_ss58}:"
    suffix = f":{expires_at}"
    if not challenge.startswith(prefix) or not challenge.endswith(suffix):
        raise ValueError("invalid hotkey challenge payload")
    nonce = challenge[len(prefix):len(challenge) - len(suffix)]
    if _HOTKEY_NONCE.fullmatch(nonce) is None:
        raise ValueError("invalid hotkey challenge payload")

    server_now = _utc_timestamp(server_now_text)
    expires = _utc_timestamp(expires_at)
    ttl_s = (expires - server_now).total_seconds()
    local_now = _utc_now()
    clock_skew_s = abs((server_now - local_now).total_seconds())
    if (
        not 0 < ttl_s <= HOTKEY_CHALLENGE_TTL_S
        or expires <= local_now
        or clock_skew_s > HOTKEY_CHALLENGE_CLOCK_SKEW_S
    ):
        raise ValueError("invalid hotkey challenge payload")
    return dict(payload)


def _positive_usd(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(float(value)) and value > 0
    except OverflowError:
        return False


EFFORT_FIELDS: tuple[str, ...] = (
    "attempts", "model_turns", "models_used", "output_tokens", "total_tokens",
)


def _validate_effort(effort: Any) -> dict[str, int]:
    """Return the wire effort block or raise ``ValueError``.

    Mirrors ``runner_api._parse_effort``: exactly the five count fields, each a
    non-negative ``int`` (bools rejected). Counts only — no model identity.
    """
    if not isinstance(effort, Mapping):
        raise ValueError("effort must be a mapping of the five count fields")
    if set(effort) != set(EFFORT_FIELDS):
        raise ValueError(f"effort has exactly the fields {', '.join(EFFORT_FIELDS)}")
    for field in EFFORT_FIELDS:
        value = effort[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"effort.{field} must be a non-negative integer")
    return {field: int(effort[field]) for field in EFFORT_FIELDS}


def _validate_offers(offers: Any) -> None:
    """Raise ``ValueError`` unless ``offers`` is a wire body the gateway accepts.

    Mirrors ``runner_api._parse_offers``: a firm offer is exactly
    ``{job_id, kind, price_usd}``; a limit offer is exactly
    ``{job_id, kind, estimate_usd, limit_usd}`` with ``0 < estimate_usd <= limit_usd``.
    """
    if not isinstance(offers, list) or len(offers) > CLAIM_PAGE_LIMIT:
        raise ValueError(f"offers must be a list of at most {CLAIM_PAGE_LIMIT} entries")
    seen: set[str] = set()
    for offer in offers:
        if not isinstance(offer, dict):
            raise ValueError("each offer must be a dict")
        job_id, kind = offer.get("job_id"), offer.get("kind")
        if not isinstance(job_id, str) or not job_id or job_id in seen:
            raise ValueError("each offer needs a unique non-empty string job_id")
        seen.add(job_id)
        if kind == "firm":
            fields: tuple[str, ...] = ("price_usd",)
        elif kind == "limit":
            fields = ("estimate_usd", "limit_usd")
        else:
            raise ValueError("offer kind must be 'firm' or 'limit'")
        if set(offer) != {"job_id", "kind", *fields}:
            raise ValueError(f"a {kind} offer has exactly job_id, kind and {' and '.join(fields)}")
        for field in fields:
            if not _positive_usd(offer[field]):
                raise ValueError(f"{field} must be a finite, positive number")
        # The gateway compares float-normalized amounts.
        if kind == "limit" and float(offer["estimate_usd"]) > float(offer["limit_usd"]):
            raise ValueError("estimate_usd must be at most limit_usd")


def _validate_window_offer(offer: Any) -> None:
    _validate_offers([offer])
    if not offer["job_id"].strip():
        raise ValueError("job_id must be a non-empty string")
    # POST /offers compares original amounts; /leases normalizes to floats.
    if offer["kind"] == "limit" and offer["estimate_usd"] > offer["limit_usd"]:
        raise ValueError("estimate_usd must be at most limit_usd")


class OrmasGatewayError(RuntimeError):
    """An HTTP error from the gateway, carrying its structured error body.

    The gateway answers failures with ``{"error": {"type": ..., "message": ...}}``
    (``docs/protocol.md``); a bare ``resp.raise_for_status()`` drops that body and
    leaves the operator with only a status code. This error instead carries the
    parsed ``status_code`` / ``error_type`` / ``message``, and its string names
    them (falling back to the raw response text when the body is not the
    structured shape). HTTP 429 also exposes an integer ``Retry-After`` header
    as ``retry_after_s`` when present.
    """

    def __init__(
        self,
        *,
        status_code: int | None,
        error_type: str | None,
        message: str,
        retry_after_s: int | None = None,
    ) -> None:
        self.status_code = status_code
        self.error_type = error_type
        self.message = message
        self.retry_after_s = retry_after_s
        label = f"HTTP {status_code}" if status_code is not None else "HTTP error"
        type_part = f" [{error_type}]" if error_type else ""
        super().__init__(f"gateway {label}{type_part}: {message}")


class _ClaimIdentityError(ValueError):
    """A decoded claim whose lease and draft identify different tasks."""


def _task_path_segment(task_id: str) -> str:
    """Validate and encode one task identity before placing it in a URL path."""
    from urllib.parse import quote

    return quote(require_task_id(task_id), safe="")


def load_token(*, token_env: str | None = None, token_path: str | os.PathLike[str] | None = None) -> str:
    """Resolve a runner token from an env var name or a file path.

    Exactly one of ``token_env`` / ``token_path`` must be given. Never hardcodes
    a default location — the caller decides where its token lives.
    """
    if bool(token_env) == bool(token_path):
        raise ValueError("pass exactly one of token_env or token_path")
    if token_env:
        token = os.environ.get(token_env)
        if not token:
            raise ValueError(f"environment variable {token_env!r} is not set")
        return token
    text = read_private_text(token_path, label="token file", strip=True)
    if not text:
        raise ValueError(f"token file {token_path!r} is empty")
    return text


class OrmasMinerClient:
    """Miner-facing subset of the Ormas gateway HTTP API (``/api/runner/v1``).

    Args:
        base_url: Gateway base URL, e.g. ``https://api.ormas.ai``.
        token: Runner bearer token (``ormr_...``). Sent as ``Authorization: Bearer``.
        http_client: Optional injectable transport (any object with ``.post``/``.get``
            returning a response with ``.raise_for_status()`` + ``.json()`` +
            ``.status_code``). When ``None``, an ``httpx.Client`` is created.
        device_nonce: Optional per-device binding, sent as ``X-Ormas-Runner-Device``
            once the gateway has assigned one at registration.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        http_client: Any | None = None,
        device_nonce: str | None = None,
    ) -> None:
        self.base_url = require_secure_gateway_url(
            base_url, allow_local_transport=http_client is not None,
        )
        self.token = token
        self.device_nonce = device_nonce
        if http_client is not None:
            self._client = http_client
            self._owns_client = False
        else:
            import httpx  # optional dep — only needed on the real HTTP path

            self._client = httpx.Client(
                base_url=self.base_url,
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=60.0,
                # Retain idle channels through the 15s poll without changing pool caps.
                limits=httpx.Limits(
                    max_connections=100, max_keepalive_connections=20, keepalive_expiry=30.0,
                ),
                follow_redirects=False,
                trust_env=False,
            )
            self._owns_client = True

    def _headers(self) -> dict[str, str] | None:
        if not self.device_nonce:
            return None
        return {RUNNER_DEVICE_HEADER: str(self.device_nonce)}

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        headers = self._headers()
        if headers is None:
            return self._client.post(path, json=body)
        return self._client.post(path, json=body, headers=headers)

    @staticmethod
    def _raise_for_status(resp: Any) -> None:
        """``resp.raise_for_status()`` that surfaces the gateway's error body.

        On an HTTP error the raised :class:`OrmasGatewayError` carries the
        structured ``error.type`` / ``error.message`` from ``resp.json()`` when
        present (falling back to ``resp.text``), chained from the original
        transport error.
        """
        try:
            resp.raise_for_status()
        except Exception as exc:
            error_type: str | None = None
            detail: str | None = None
            try:
                payload = resp.json()
            except Exception:  # noqa: BLE001 - the body may not be JSON at all
                payload = None
            if isinstance(payload, Mapping):
                error = payload.get("error")
                if isinstance(error, Mapping):
                    raw_type = error.get("type")
                    raw_message = error.get("message")
                    error_type = None if raw_type is None else str(raw_type)
                    detail = None if raw_message is None else str(raw_message)
            if detail is None:
                text = getattr(resp, "text", None)
                detail = str(text) if text else str(exc)
            status_code = getattr(resp, "status_code", None)
            retry_after_s: int | None = None
            if status_code == 429:
                headers = getattr(resp, "headers", None)
                raw_retry_after = headers.get("Retry-After") if headers is not None else None
                if raw_retry_after is None and headers is not None:
                    raw_retry_after = headers.get("retry-after")
                if raw_retry_after is not None:
                    try:
                        parsed_retry_after = int(str(raw_retry_after).strip())
                    except (TypeError, ValueError):
                        pass
                    else:
                        if parsed_retry_after >= 0:
                            retry_after_s = parsed_retry_after
            raise OrmasGatewayError(
                status_code=status_code,
                error_type=error_type,
                message=detail,
                retry_after_s=retry_after_s,
            ) from exc

    # ------------------------------------------------------------------
    # /api/runner/v1 routes
    # ------------------------------------------------------------------

    def register_runner(self, registration: RunnerRegistration) -> dict[str, Any]:
        """POST /api/runner/v1/registrations.

        Response carries the gateway-authoritative ``poll_interval_s``,
        ``lease_ttl_s``, ``heartbeat_s`` — honor those over any local default.
        """
        resp = self._post("/api/runner/v1/registrations", registration.to_wire())
        self._raise_for_status(resp)
        return resp.json()

    def get_registration(self, runner_id: str | None = None) -> dict[str, Any]:
        """GET /api/runner/v1/runners/me — this token's active registration."""
        from urllib.parse import quote

        path = "/api/runner/v1/runners/me"
        if runner_id is not None:
            path += f"?runner_id={quote(str(runner_id), safe='')}"
        headers = self._headers()
        resp = self._client.get(path) if headers is None else self._client.get(path, headers=headers)
        self._raise_for_status(resp)
        payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError("invalid registration payload")
        return payload

    def register_repository(
        self,
        runner_id: str,
        repository: RepoRegistration,
        *,
        project_id: str,
    ) -> dict[str, Any]:
        """POST /api/runner/v1/repositories — bind a repo to a project + runner."""
        body: dict[str, Any] = {
            **repository.to_wire(),
            "runner_id": runner_id,
            "project_id": project_id,
        }
        resp = self._post("/api/runner/v1/repositories", body)
        self._raise_for_status(resp)
        return resp.json()

    def list_queue(self, runner_id: str) -> dict[str, Any]:
        """GET /api/runner/v1/queue — privacy-safe entries with job_id and envelope.

        Non-2xx responses raise ``OrmasGatewayError``. Only a 404 without
        ``error.type`` signals an older gateway without this route; a typed 404
        such as ``not_found_error`` (unknown runner, or no priced binding) is an
        ordinary error.
        """
        from urllib.parse import quote

        path = f"/api/runner/v1/queue?runner_id={quote(str(runner_id), safe='')}"
        headers = self._headers()
        resp = self._client.get(path) if headers is None else self._client.get(path, headers=headers)
        self._raise_for_status(resp)
        payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError("invalid queue payload")
        return payload

    def list_graded_rounds(self, runner_id: str) -> list[dict[str, Any]]:
        """GET the runner's Graded inbox, using the usual bearer/device binding."""
        from urllib.parse import quote

        if not isinstance(runner_id, str) or not runner_id.strip():
            raise ValueError("runner_id must be a non-empty string")
        path = f"/api/runner/v1/graded-rounds?runner_id={quote(runner_id, safe='')}"
        headers = self._headers()
        resp = self._client.get(path) if headers is None else self._client.get(path, headers=headers)
        self._raise_for_status(resp)
        payload = resp.json()
        if (not isinstance(payload, dict) or not isinstance(payload.get("requests"), list)
                or any(not isinstance(entry, dict) for entry in payload["requests"])):
            raise ValueError("invalid graded rounds payload")
        return payload["requests"]

    def answer_graded_round(
        self, runner_id: str, request_id: str, *, job_id: str,
        decision: str, contract_digest: str,
    ) -> dict[str, Any]:
        """Answer a round using its original contract digest and exact wire body."""
        from urllib.parse import quote

        body = dict(runner_id=runner_id, job_id=job_id, decision=decision,
                    contract_digest=contract_digest)
        if any(not isinstance(value, str) or not value.strip()
               for value in (*body.values(), request_id)):
            raise ValueError("graded round identifiers must be non-empty strings")
        if decision not in {"revision_agree", "revision_decline", "change_order_decline"}:
            raise ValueError("invalid graded round decision")
        segment = quote(request_id, safe="")
        if segment in {".", ".."}:
            segment = segment.replace(".", "%2E")
        resp = self._post(f"/api/runner/v1/graded-rounds/{segment}", body)
        self._raise_for_status(resp)
        return resp.json()

    def submit_change_order_quote(
        self, runner_id: str, job_id: str, *, client_request_id: str,
        contract_digest: str, terms: dict[str, Any],
    ) -> dict[str, Any]:
        """Quote configured firm/limit terms against the amended contract digest."""
        identity = dict(runner_id=runner_id, job_id=job_id,
                        client_request_id=client_request_id, contract_digest=contract_digest)
        if any(not isinstance(value, str) or not value.strip() for value in identity.values()):
            raise ValueError("graded quote identifiers must be non-empty strings")
        if not isinstance(terms, dict) or "job_id" in terms:
            raise ValueError("quote terms must contain only kind and pricing fields")
        _validate_window_offer({"job_id": job_id, **terms})
        resp = self._post("/api/runner/v1/offers", {**identity, **terms})
        self._raise_for_status(resp)
        return resp.json()

    def submit_offer(self, runner_id: str, offer: dict[str, Any]) -> dict[str, Any]:
        """POST an own offer; a replacement returns a new bid identity.

        The offers route accepts pricing fields and runner_id without a schema
        version. Its acknowledgement exposes no reserve or ranking feedback.
        """
        if not isinstance(runner_id, str) or not runner_id.strip():
            raise ValueError("runner_id must be a non-empty string")
        _validate_window_offer(offer)
        resp = self._post("/api/runner/v1/offers", {"runner_id": runner_id, **offer})
        self._raise_for_status(resp)
        return resp.json()

    @staticmethod
    def _offer_path(bid_id: str) -> str:
        from urllib.parse import quote

        if not isinstance(bid_id, str) or not bid_id.strip():
            raise ValueError("bid_id must be a non-empty string")
        segment = quote(bid_id, safe="")
        if segment in {".", ".."}:
            segment = segment.replace(".", "%2E")
        return f"/api/runner/v1/offers/{segment}"

    def get_offer(self, bid_id: str) -> dict[str, Any]:
        """GET an own bid's status, including award_id when awarded."""
        path = self._offer_path(bid_id)
        headers = self._headers()
        resp = self._client.get(path) if headers is None else self._client.get(path, headers=headers)
        self._raise_for_status(resp)
        return resp.json()

    def get_offer_for_job(self, runner_id: str, job_id: str) -> dict[str, Any]:
        """GET this runner's offer for one job after a lost POST.

        ``GET /api/runner/v1/offers?runner_id=&job_id=`` is a read. It never
        resubmits the offer. The same bearer and device headers as
        ``get_offer`` are sent. Non-2xx responses raise ``OrmasGatewayError``.
        """
        from urllib.parse import quote

        if not isinstance(runner_id, str) or not runner_id.strip():
            raise ValueError("runner_id must be a non-empty string")
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        path = (
            "/api/runner/v1/offers"
            f"?runner_id={quote(runner_id, safe='')}"
            f"&job_id={quote(job_id, safe='')}"
        )
        headers = self._headers()
        resp = self._client.get(path) if headers is None else self._client.get(path, headers=headers)
        self._raise_for_status(resp)
        payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError("invalid offer recovery payload")
        return payload

    def withdraw_offer(self, bid_id: str) -> dict[str, Any]:
        """DELETE an open own offer; a nonopen bid raises typed 409 not_open."""
        path = self._offer_path(bid_id)
        headers = self._headers()
        resp = self._client.delete(path) if headers is None else self._client.delete(path, headers=headers)
        self._raise_for_status(resp)
        return resp.json()

    def claim_task(
        self, runner_id: str, *, ask_usd: float | None = None,
        offers: list[dict[str, Any]] | None = None,
        claim_request_id: str | None = None,
        job_id: str | None = None,
    ) -> tuple[TaskLease, TaskDraft] | None:
        """POST /api/runner/v1/leases — typed lease+draft, or None when idle (HTTP 204).

        ``ask_usd`` is an optional legacy firm bid. Omitting it keeps the
        byte-identical claim body. Non-numeric, bool, non-finite or negative
        asks raise ``ValueError`` before any request.

        ``offers`` contains per-job ``{job_id, kind: "firm", price_usd}`` or
        ``{job_id, kind: "limit", estimate_usd, limit_usd}`` dicts
        (``0 < estimate_usd <= limit_usd``) and cannot be combined with
        ``ask_usd``. Malformed
        offers, more than ``CLAIM_PAGE_LIMIT`` entries or a duplicate ``job_id``
        raise ``ValueError`` before any request. An empty list declines new jobs
        but can resume a live lease.

        ``claim_request_id`` is an optional opaque id for this claim request.
        It is sent only when provided. The returned lease exposes the gateway's
        echo when present.

        ``job_id`` limits the claim to that one job (the gateway's requested
        job). It is sent only when provided.
        """
        if job_id is not None and (not isinstance(job_id, str) or not job_id.strip()):
            raise ValueError("job_id must be a non-empty string")
        if offers is not None and ask_usd is not None:
            raise ValueError("offers cannot be combined with ask_usd")
        if ask_usd is not None and (
            not isinstance(ask_usd, (int, float))
            or isinstance(ask_usd, bool)
            or not math.isfinite(float(ask_usd))
            or ask_usd < 0
        ):
            raise ValueError("ask_usd must be a finite, non-negative number")
        if offers is not None:
            _validate_offers(offers)
        body: dict[str, Any] = {"schema_version": RUNNER_PROTOCOL_V1, "runner_id": runner_id}
        if offers is not None:
            body["offers"] = [dict(offer) for offer in offers]
        elif ask_usd is not None:
            body["ask_usd"] = float(ask_usd)
        if claim_request_id is not None:
            body["claim_request_id"] = claim_request_id
        if job_id is not None:
            body["job_id"] = job_id
        resp = self._post("/api/runner/v1/leases", body)
        self._raise_for_status(resp)
        if getattr(resp, "status_code", None) == 204:
            return None
        payload = resp.json()
        if not isinstance(payload, Mapping):
            raise ValueError("invalid claim payload")
        lease_raw = payload.get("lease")
        draft_raw = payload.get("draft")
        if not isinstance(lease_raw, Mapping) or not isinstance(draft_raw, Mapping):
            raise ValueError("invalid claim payload")
        lease = TaskLease.from_wire(lease_raw)
        draft = TaskDraft.from_wire(draft_raw)
        if lease.task_id != draft.task_id:
            raise _ClaimIdentityError("claim task identity mismatch")
        return lease, draft

    def heartbeat_task(
        self,
        task_id: str,
        runner_id: str,
        lease_token: str,
        *,
        renew: bool = True,
        event: TaskEvent | None = None,
    ) -> dict[str, Any]:
        """POST /api/runner/v1/leases/{task_id}/heartbeat — extend the lease or emit progress."""
        task_segment = _task_path_segment(task_id)
        body: dict[str, Any] = {
            "schema_version": RUNNER_PROTOCOL_V1,
            "runner_id": runner_id,
            "lease_token": lease_token,
            "renew": bool(renew),
            "event": None if event is None else event.to_wire(),
        }
        resp = self._post(f"/api/runner/v1/leases/{task_segment}/heartbeat", body)
        self._raise_for_status(resp)
        return resp.json()

    def read_repository_credential(
        self, task_id: str, runner_id: str, lease_token: str,
    ) -> dict[str, Any]:
        """POST /api/runner/v1/leases/{task_id}/repo-credential — ``{repo_credential}``
        for the live lease. It does not renew the lease."""
        task_segment = _task_path_segment(task_id)
        body: dict[str, Any] = {
            "schema_version": RUNNER_PROTOCOL_V1,
            "runner_id": runner_id,
            "lease_token": lease_token,
        }
        resp = self._post(f"/api/runner/v1/leases/{task_segment}/repo-credential", body)
        self._raise_for_status(resp)
        return resp.json()

    def publish_result(self, task_id: str, runner_id: str, lease_token: str, *, source, length: int) -> dict[str, Any]:
        """Upload the bounded public artifact automatically, without repository keys."""
        task_segment = _task_path_segment(task_id)
        headers = dict(self._headers() or {})
        headers.update({'X-Ormas-Runner-Id': runner_id, 'X-Ormas-Lease-Token': lease_token,
            'Content-Type': 'application/vnd.ormas.public-artifact.v1', 'Content-Length': str(length)})
        source.seek(0)
        response = self._client.post(f'/api/runner/v1/leases/{task_segment}/publication',
            content=iter(lambda: source.read(65536), b''), headers=headers, timeout=180.0)
        self._raise_for_status(response)
        return response.json()

    def upload_graded_artifact(
        self, task_id: str, runner_id: str, lease_token: str, *, source, length: int,
    ) -> dict[str, Any]:
        """Upload a raw-file bundle to private custody, never to the repository."""
        task_id = require_task_id(task_id)
        headers = dict(self._headers() or {})
        headers.update({
            'X-Ormas-Runner-Id': runner_id, 'X-Ormas-Lease-Token': lease_token,
            'Content-Type': 'application/vnd.ormas.public-artifact.v1',
            'Content-Length': str(length),
        })
        source.seek(0)
        response = self._client.post(
            f'/api/runner/v1/leases/{task_id}/graded-artifact',
            content=iter(lambda: source.read(65536), b''), headers=headers, timeout=180.0,
        )
        self._raise_for_status(response)
        return response.json()

    def complete_task(
        self,
        task_id: str,
        runner_id: str,
        lease_token: str,
        *,
        receipt: TaskReceipt,
        terminal: TaskTerminal,
        capture: Mapping[str, Any] | None = None,
        effort: Mapping[str, int] | None = None,
        failure_evidence: Mapping[str, Any] | None = None,
        pr_url: str | None = None,
        pr_error: str | None = None,
    ) -> dict[str, Any]:
        """POST /api/runner/v1/leases/{task_id}/complete — 200 done, 202 settling, 410 replay.

        ``effort`` is the optional counts-only disclosure (``attempts``,
        ``model_turns``, ``models_used``, ``output_tokens``, ``total_tokens``);
        it is validated locally and sent only when supplied.
        """
        task_segment = _task_path_segment(task_id)
        wire_effort = _validate_effort(effort) if effort is not None else None
        body: dict[str, Any] = {
            "schema_version": RUNNER_PROTOCOL_V1,
            "runner_id": runner_id,
            "lease_token": lease_token,
            "receipt": receipt.to_wire(),
            "terminal": terminal.to_wire(),
        }
        if capture is not None:
            body["capture"] = snapshot_evidence(capture)
        if wire_effort is not None:
            body["effort"] = wire_effort
        if failure_evidence is not None:
            body["failure_evidence"] = snapshot_evidence(failure_evidence)
        if pr_url is not None:
            body["pr_url"] = pr_url
        if pr_error is not None:
            body["pr_error"] = pr_error
        resp = self._post(f"/api/runner/v1/leases/{task_segment}/complete", body)
        status = getattr(resp, "status_code", None)
        if status in (202, 410):
            return resp.json()
        self._raise_for_status(resp)
        return resp.json()

    def hotkey_challenge(self, runner_id: str, *, hotkey_ss58: str) -> dict[str, Any]:
        """POST /api/runner/v1/hotkey/challenge — mint a one-time registration challenge.

        The gateway binds the challenge to (runner, miner identity, hotkey); it
        is valid for 300 s and can be consumed exactly once. Response keys:
        ``challenge``, ``expires_at``, ``now``, ``miner_identity``. The client
        validates the domain, identity grammar, requested hotkey, nonce, expiry,
        TTL, clock freshness, and maximum size before the statement can reach a
        signer.
        """
        body: dict[str, Any] = {
            "schema_version": RUNNER_PROTOCOL_V1,
            "runner_id": runner_id,
            "hotkey_ss58": hotkey_ss58,
        }
        resp = self._post("/api/runner/v1/hotkey/challenge", body)
        self._raise_for_status(resp)
        return _validate_hotkey_challenge(resp.json(), hotkey_ss58=hotkey_ss58)

    def register_hotkey(
        self,
        runner_id: str,
        *,
        hotkey_ss58: str,
        sign_fn: Callable[[bytes], str],
    ) -> dict[str, Any]:
        """Drive challenge → sign → register for the miner's chain hotkey.

        Mints and validates a domain-separated challenge via
        :meth:`hotkey_challenge`, then calls the injected signer over those exact
        canonical UTF-8 bytes. The signer is injected because this package never
        holds, derives, or loads a hotkey.

        The signature is validated locally BEFORE the register request is sent:
        it must be a non-empty ``str`` of even length consisting only of hex
        digits — anything else raises ``ValueError`` and no request is made.

        Then POSTs ``/api/runner/v1/hotkey`` with ``{schema_version, runner_id,
        hotkey_ss58, challenge, signature_hex}``. A refusal (400/409/503, e.g.
        ``hotkey_claimed``) raises :class:`OrmasGatewayError` carrying the
        server's message — never a returned result — and ``verified`` is never
        set or inferred locally. Returns the response JSON dict
        (``miner_identity``, ``hotkey_ss58``, ``verified``,
        ``signature_scheme``).
        """
        challenge_payload = self.hotkey_challenge(runner_id, hotkey_ss58=hotkey_ss58)
        challenge = challenge_payload["challenge"]
        signature_hex = sign_fn(challenge.encode("utf-8"))
        if (
            not isinstance(signature_hex, str)
            or not signature_hex
            or len(signature_hex) % 2 != 0
            or any(c not in "0123456789abcdefABCDEF" for c in signature_hex)
        ):
            raise ValueError(
                "sign_fn must return a non-empty, even-length hex signature string"
            )
        body: dict[str, Any] = {
            "schema_version": RUNNER_PROTOCOL_V1,
            "runner_id": runner_id,
            "hotkey_ss58": hotkey_ss58,
            "challenge": challenge,
            "signature_hex": signature_hex,
        }
        resp = self._post("/api/runner/v1/hotkey", body)
        self._raise_for_status(resp)
        result = resp.json()
        if (
            not isinstance(result, Mapping)
            or result.get("verified") is not True
            or result.get("signature_scheme") != "sr25519"
            or result.get("hotkey_ss58") != hotkey_ss58
            or result.get("miner_identity") != challenge_payload["miner_identity"]
        ):
            raise ValueError("invalid hotkey registration response")
        return dict(result)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "OrmasMinerClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
