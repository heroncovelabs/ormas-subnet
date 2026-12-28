"""Reference miner loop — register, claim, solve, publish, complete.

This is the pluggable skeleton `docs/DECISIONS.md`
calls for: "a reference miner skeleton with pluggable solve, plus a trivial reference
solver so the skeleton runs end to end." Everything a real miner competes on — model
routing, harness, cost, speed — lives inside the ``solve`` callable you supply. This
module owns only protocol mechanics: claim the lease, give ``solve`` a clean checkout,
publish its result branch, honestly report what happened, and complete.

No model calls happen anywhere in this package.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import warnings
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from httpx import HTTPError, HTTPStatusError, RequestError

from ._trusted_tools import (
    TrustedExecutableUnavailable,
    trusted_executable,
    trusted_path_directory_for,
)
from ._workdir import contained_workdir
from .outcomes_support import prepare_python_c_stdin_handoff
from .client import (
    OrmasGatewayError,
    OrmasMinerClient,
    _ClaimIdentityError,
    _positive_usd,
    _validate_window_offer,
)
from ._recovery import PublicRecovery, RecoveryRequired
from .verification_context import verification_call
from .protocol import (
    RepoRegistration,
    RunnerRegistration,
    TaskDraft,
    TaskEvent,
    TaskLease,
    TaskReceipt,
    TaskTerminal,
    require_task_id,
)

__all__ = [
    "SolveResult",
    "SolveFn",
    "MinerConfig",
    "MinerSkeleton",
    "GitError",
    "VerifyCommandError",
]

# Wire-format result_ref prefixes the gateway accepts (runner_api._valid_result_ref):
# published branches use refs/heads/…; a no-push dry run records a local: pseudo-ref.
_RESULT_REF_HEADS = "refs/heads/ormas/job/"
_RESULT_REF_LOCAL = "local:ormas/job/"
_RESULT_REF_ARTIFACT = "ormas-artifact:"

# Registration/lease defaults returned authoritatively by the gateway at
# /api/runner/v1/registrations (runner_api.py: POLL_INTERVAL_S, LEASE_TTL_S,
# HEARTBEAT_S). Used only until the first registration response arrives.
DEFAULT_POLL_INTERVAL_S = 15
DEFAULT_LEASE_TTL_S = 300
DEFAULT_HEARTBEAT_S = 90

# Bound on the exception text written to the local failure log line. The gateway
# capture allow-list does not carry free text, so this never leaves the process.
_FAILURE_MESSAGE_MAX = 500

# A renew=False progress event is informational — the renewing heartbeat thread
# owns the lease — so one short retry recovers a transient gateway blip without
# delaying verification materially. Only the gateway's transient statuses are
# retried/swallowed; every other refusal (including lease-dead/auth) propagates.
_PROGRESS_HEARTBEAT_TRANSIENT_STATUSES = frozenset({429, 500, 502, 503, 504})
_PROGRESS_HEARTBEAT_RETRY_DELAY_S = 0.25

# `TaskReceipt.model` is optional. Omit it when the solver did not name one.
# Do not send a synthetic stand-in such as "unknown": a third-party receipt
# is valid without a model. ``actual_provider`` is still a plain string, so an
# unnamed provider stays the literal "unknown", paired with
# `metering_complete=False` unless the solver reported a real provider.
_UNKNOWN_PROVIDER = "unknown"

# POSIX-style NAME=value at the start of a verify command. Mirrors the private
# runner's exact rule (grokbuild_client._ENV_ASSIGNMENT_RE / _split_verify_command):
# leading assignment tokens are stripped into the environment; the remaining
# argv is executed directly, never through a shell.
_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_LOGGER = logging.getLogger(__name__)

# Statuses the offer read may return. Terminal rows are not open work.
_OFFER_BID_STATUSES = frozenset({
    "open", "awarded", "not_awarded", "withdrawn", "replaced", "no_capacity",
    "acceptance_capacity", "award_lapsed",
})
_TERMINAL_OFFER_STATUSES = frozenset({
    "not_awarded", "withdrawn", "replaced", "no_capacity",
    "acceptance_capacity", "award_lapsed",
})
_PENDING_OFFER_FENCE = (
    "offer POST outcome unknown; recover own bid identity before claiming"
)


class GitError(RuntimeError):
    """A git subprocess used by the skeleton failed."""


_ROUND_JOURNAL_FIELDS = frozenset({"gateway", "runner_id", "revisions"})
_REVISION_ROUND_FIELDS = frozenset(
    {"job_id", "request_id", "kind", "origin", "bid_id", "deadline", "child_job_id", "claimed"})


def _valid_revision_round(record: Any) -> None:
    """Raise ``ValueError`` unless ``record`` is one agreed revision journal entry."""
    def text(value):
        return isinstance(value, str) and bool(value)

    if (not isinstance(record, dict) or set(record) != _REVISION_ROUND_FIELDS
            or record["kind"] != "revision"
            or not all(text(record[k]) for k in ("job_id", "request_id", "origin", "deadline", "child_job_id"))
            or record["child_job_id"] == record["job_id"] or type(record["claimed"]) is not bool
            or not (record["bid_id"] is None or text(record["bid_id"]))):
        raise ValueError("invalid revision round")


def _deadline_passed(value: str, now: datetime) -> bool:
    try:
        deadline = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return deadline.tzinfo is None or now >= deadline
    except (TypeError, ValueError, AttributeError):
        return True


def _app_read_expired(credential: Any) -> bool:
    """True only for a GitHub App read token whose own ``expires_at`` has passed."""
    if not isinstance(credential, Mapping) or credential.get('kind') != 'github_app_read_token':
        return False
    try:
        expiry = datetime.fromisoformat(credential['expires_at'])
    except (KeyError, TypeError, ValueError):
        return False  # malformed: the read-time validator refuses it
    return expiry.tzinfo is not None and expiry <= datetime.now(timezone.utc)


def _refreshed_app_read(fetch: Callable[[], Any]) -> dict[str, Any]:
    """The App read credential from an authenticated refresh, or ``GitError``.

    The response is validated again at read time. No fallback credential.
    """
    try:
        response = fetch()
    except Exception as exc:  # noqa: BLE001 — any refusal fails this read closed
        logging.getLogger(__name__).warning(
            "repository credential refresh failed: %s", type(exc).__name__)
        raise GitError('private_repository_read_access_unavailable') from None
    credential = response.get('repo_credential') if isinstance(response, Mapping) else None
    if not isinstance(credential, Mapping) or credential.get('kind') != 'github_app_read_token':
        raise GitError('private_repository_read_access_unavailable')
    return dict(credential)


class VerifyCommandError(RuntimeError):
    """``verify_command`` could not be parsed into a runnable argv."""


@dataclass(frozen=True)
class SolveResult:
    """What a ``solve`` implementation hands back to the skeleton.

    ``result_commit`` must already exist in the workdir (solve commits its own
    edits). For public jobs, the gateway publishes that candidate tree as one
    commit on the frozen base, and the skeleton fetches and verifies it. Legacy
    jobs publish the solver's commit to ``ormas/job/<task_id>`` directly.

    The usage/cost fields below are all optional and default to ``None``
    ("unknown") rather than a fabricated zero — "unknown is never zero". The
    skeleton builds the wire ``TaskReceipt`` from exactly what you report here;
    it never invents a provider, model, token count, or cost on your behalf.
    Only the reference solver (`reference_solver.py`) legitimately reports all
    of these as zero/"reference", because it truly made no model call.
    """

    result_commit: str
    changed_paths: tuple[str, ...] = ()
    notes: str = ""
    failure_class: str | None = None
    provider: str | None = None
    model: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cache_read_input_tokens: int | None = None
    cache_creation_input_tokens: int | None = None
    reasoning_tokens: int | None = None
    upstream_cost_usd: float | None = None
    generation_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "generation_ids", tuple(self.generation_ids))


# solve(draft, workdir) -> SolveResult. ``draft`` is the claimed TaskDraft (brief,
# verify_command, allowed_paths, work_packet, ...); ``workdir`` is a fresh checkout
# of ``draft.base_commit``. This is the ONE pluggable step — your mining logic.
SolveFn = Callable[[TaskDraft, Path], SolveResult]


def _terminal_refusal(exc: OrmasGatewayError) -> bool:
    """True for a gateway 4xx refusal other than 409 (a decided, non-transient refusal)."""
    return exc.status_code is not None and 400 <= exc.status_code < 500 and exc.status_code != 409


def _without_legacy_error(capture: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of a retained capture without the legacy free-text ``error`` key."""
    return {key: value for key, value in capture.items() if key != "error"}


_GIT_VALUE_GLOBAL_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
})
_GIT_NETWORK_SUBCOMMANDS = frozenset({"fetch", "push", "pull", "ls-remote", "clone"})
_GIT_REPO_NETWORK_SUBCOMMANDS = frozenset({"fetch", "push", "pull", "ls-remote"})
_UNSAFE_REPO_GIT_CORE_KEYS = frozenset({"sshcommand", "gitproxy", "askpass"})
_UNSAFE_REPO_GIT_HTTP_KEYS = frozenset({
    "proxy",
    "followredirects",
    "curloptresolve",
    "extraheader",
    "sslverify",
    "sslcainfo",
    "sslcapath",
})
_UNSAFE_REPO_GIT_REMOTE_KEYS = frozenset({"proxy", "uploadpack", "receivepack"})


def _git_subcommand(args: Sequence[str]) -> str | None:
    """Return the Git subcommand name from ``args``, skipping global flags."""
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            return args[idx + 1] if idx + 1 < len(args) else None
        if tok in _GIT_VALUE_GLOBAL_OPTS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return None


def _unsafe_repo_git_config_reason(key: str, value: str) -> str | None:
    """Return a refusal reason if a repo-scoped Git config entry alters transport or includes."""
    parts = key.split(".")
    if len(parts) < 2:
        return None
    section = parts[0].lower()
    var = parts[-1].lower()
    if section in ("include", "includeif"):
        return "repository config contains disallowed include directive"
    if section == "url" and var in ("insteadof", "pushinsteadof"):
        return "repository config contains disallowed url rewrite rule"
    if section == "core" and var in _UNSAFE_REPO_GIT_CORE_KEYS:
        return f"repository config contains disallowed transport override {key!r}"
    if section == "protocol" and var == "allow":
        return f"repository config contains disallowed transport override {key!r}"
    if section == "http" and var in _UNSAFE_REPO_GIT_HTTP_KEYS:
        return f"repository config contains disallowed transport override {key!r}"
    if section == "remote" and var in _UNSAFE_REPO_GIT_REMOTE_KEYS:
        return f"repository config contains disallowed transport override {key!r}"
    if section == "credential" and var == "helper" and value.strip():
        return f"repository config contains disallowed transport override {key!r}"
    return None


def _inspect_repo_config(workdir: Path) -> list[tuple[str, str]]:
    """Inspect all effective repo-scoped Git config (local + worktree) and fail closed."""
    try:
        git = trusted_executable("git")
    except TrustedExecutableUnavailable as exc:
        raise GitError("trusted git executable unavailable") from exc
    inspect_env = {
        "PATH": str(git.parent),
        "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }
    listing = subprocess.run(
        [str(git), "-C", str(workdir), "config", "--list", "--includes", "--show-scope", "-z"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
        env=inspect_env,
    )
    if listing.returncode != 0:
        raise GitError("failed to inspect effective repository config")
    raw = listing.stdout
    entries: list[tuple[str, str]] = []
    if raw:
        if not raw.endswith("\x00"):
            raise GitError("repository config listing was not NUL terminated")
        tokens = raw[:-1].split("\x00")
        if len(tokens) % 2 != 0:
            raise GitError("malformed repository config scope listing")
        for idx in range(0, len(tokens), 2):
            scope = tokens[idx]
            if scope not in ("local", "worktree"):
                raise GitError(f"unexpected repository config scope {scope!r}")
            key, _, value = tokens[idx + 1].partition("\n")
            reason = _unsafe_repo_git_config_reason(key, value)
            if reason is not None:
                raise GitError(reason)
            entries.append((key, value))
    return entries


def _run_git(args: Sequence[str], *, cwd: Path, env: Mapping[str, str] | None = None) -> str:
    try:
        git = trusted_executable("git")
    except TrustedExecutableUnavailable as exc:
        raise GitError("trusted git executable unavailable") from exc
    overrides = dict(env or {})
    if set(overrides) - {"GIT_SSH_COMMAND"}:
        raise GitError("unsupported git environment override")
    subcmd = _git_subcommand(args)
    if (
        subcmd in _GIT_REPO_NETWORK_SUBCOMMANDS
        and ((cwd / ".git").exists() or (cwd / "config").is_file())
    ):
        _inspect_repo_config(cwd)
    # Git receives no ambient service secrets, user configuration, proxy or
    # executable search path. The single call-site override is a generated,
    # job-scoped SSH command whose executable is independently vetted below.
    git_env = {
        "PATH": str(git.parent),
        "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        **overrides,
    }
    # Repository code runs between trusted Git operations. Never let it install
    # replacement refs, hooks, fsmonitor commands or credential helpers that
    # alter the object view, execute code or acquire ambient authority.
    git_env["GIT_NO_REPLACE_OBJECTS"] = "1"
    command_config: list[tuple[str, str]] = [
        ("core.hooksPath", os.devnull),
        ("core.fsmonitor", "false"),
        ("credential.helper", ""),
        ("protocol.ext.allow", "never"),
        ("user.name", "Ormas Reference Miner"),
        ("user.email", "reference-miner@ormas.invalid"),
        ("commit.gpgSign", "false"),
    ]
    if subcmd in _GIT_NETWORK_SUBCOMMANDS:
        command_config.extend([
            ("core.sshCommand", ""),
            ("http.followRedirects", "false"),
            ("http.proxy", ""),
        ])
    git_env["GIT_CONFIG_COUNT"] = str(len(command_config))
    for index, (key, value) in enumerate(command_config):
        git_env[f"GIT_CONFIG_KEY_{index}"] = key
        git_env[f"GIT_CONFIG_VALUE_{index}"] = value
    proc = subprocess.run(
        [str(git), *args], cwd=str(cwd), capture_output=True, text=True,
        encoding="utf-8", errors="surrogateescape", check=False, env=git_env,
    )
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    # Preserve the identity of leading-whitespace filenames returned by Git.
    return proc.stdout.rstrip("\r\n")


def _nul_git_paths(output: str) -> tuple[str, ...]:
    """Parse a ``git ... -z`` path list without changing path identity."""
    if output and not output.endswith("\0"):
        raise GitError("git path output was not NUL terminated")
    paths = tuple(output[:-1].split("\0")) if output else ()
    if any(any(0xD800 <= ord(char) <= 0xDFFF for char in path) for path in paths):
        raise GitError("git path is not valid UTF-8")
    return paths


def _public_git(args, *, cwd):
    from .outcomes_support import public_git
    return public_git(args, cwd=cwd)


def _graded_packet(draft):
    """Recognize custody without granting public-execution/publication authority."""
    raw = getattr(draft, 'work_packet', None)
    if not isinstance(raw, Mapping) or raw.get('acceptance_level') != 'graded':
        return None
    contract, policy = raw.get('graded_contract'), raw.get('execution_policy')
    if (not isinstance(contract, Mapping) or not isinstance(policy, Mapping)
            or draft.base_commit != policy.get('repo_base_sha')
            or contract.get('base_sha') != draft.base_commit
            or contract.get('immutable_paths') != policy.get('immutable_paths')):
        raise GitError('graded draft contract mismatch')
    from .outcomes_support import graded_delivery_limits
    graded_delivery_limits(raw.get('delivery_limits'))
    return dict(raw)


def _public_packet(draft):
    from .outcomes_support import has_public_execution, validate_public_execution_packet
    raw = getattr(draft, 'work_packet', None)
    packet = dict(raw) if isinstance(raw, Mapping) else {}
    if not has_public_execution(packet):
        return None
    try:
        encoded = json.dumps(
            packet, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
            allow_nan=False,
        ).encode('utf-8')
        packet = json.loads(encoded)
    except (TypeError, ValueError):
        raise GitError('invalid public work packet') from None
    if getattr(draft, 'work_packet_sha256', None) != hashlib.sha256(encoded).hexdigest():
        raise GitError('public draft packet hash mismatch')
    validate_public_execution_packet(packet)
    policy = packet['execution_policy']
    if (draft.base_commit != policy['repo_base_sha']
            or draft.verify_command != packet['verification_command']
            or tuple(draft.allowed_paths) != tuple(policy['allowed_paths'])):
        raise GitError('public draft contract mismatch')
    return packet


def _build_public_artifact(draft, workdir, result, target):
    from .outcomes_support import build_public_artifact
    packet = _public_packet(draft)
    if packet is None:
        raise GitError('public artifact contract required')
    return build_public_artifact(packet, workdir, result.result_commit, target)


# Pinned GitHub SSH host key (api.github.com/meta). Rotation requires a reviewed runtime update.
_PINNED_GITHUB_HOST_KEY = (
    "github.com ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
)

_SSH_SCHEME_RE = re.compile(r"\A(?:ssh|git\+ssh|ssh\+git)://", re.IGNORECASE)
_SSH_SCP_BRACKET_RE = re.compile(r"\A(?:[^\s/@:]+@)?\[([^\s\]/]+)\]:")
_SSH_SCP_HOST_RE = re.compile(r"\A(?:[^\s/@:]+@)?([^\s/:@]+):")
_WINDOWS_DRIVE_RE = re.compile(r"\A[A-Za-z]:(?:[\\/]|$)")


def _has_scp_colon_before_slash(text: str) -> bool:
    """Match Git's POSIX ``url_is_local_not_ssh``: ``:`` before the first ``/`` (outside ``://``)."""
    if "://" in text:
        return False
    if os.name == "nt" and _WINDOWS_DRIVE_RE.match(text):
        return False
    colon = text.find(":")
    if colon == -1:
        return False
    slash = text.find("/")
    return slash == -1 or colon < slash


def _parse_ssh_remote_host(url: str | None) -> tuple[bool, str | None]:
    """Return ``(is_ssh, canonical_host_or_none)`` for every SSH spelling Git accepts.

    Recognizes ``ssh://``, ``git+ssh://``, ``ssh+git://``, and every SCP-style
    remote Git routes through SSH (any non-``://`` string with ``:`` before the
    first ``/``; Windows drive paths are excluded only on Windows). Malformed
    SSH remotes and non-default SSH ports return ``(True, None)`` so host-key
    pinning fails closed.
    """
    if not isinstance(url, str):
        return False, None
    text = url.strip()
    if not text:
        return False, None
    if _SSH_SCHEME_RE.match(text):
        normalized = "ssh://" + text.split("://", 1)[1]
        parsed = urllib.parse.urlsplit(normalized)
        try:
            port = parsed.port
        except ValueError:
            return True, None
        if port is not None and port != 22:
            return True, None
        host = (parsed.hostname or "").lower()
        return True, (host or None)
    if not _has_scp_colon_before_slash(text):
        return False, None
    bracket = _SSH_SCP_BRACKET_RE.match(text)
    if bracket is not None:
        return True, bracket.group(1).lower()
    scp = _SSH_SCP_HOST_RE.match(text)
    if scp is not None:
        return True, scp.group(1).lower()
    return True, None


def _is_ssh_remote(url: str | None) -> bool:
    is_ssh, _host = _parse_ssh_remote_host(url)
    return is_ssh


def _is_github_ssh_remote(url: str | None) -> bool:
    is_ssh, host = _parse_ssh_remote_host(url)
    return is_ssh and host == "github.com"


@contextmanager
def _credential_git_env(
    credential: Mapping[str, Any] | None,
    *,
    repo_url: str | None = None,
) -> Iterator[dict[str, str] | None]:
    """Yield a pinned GIT_SSH_COMMAND env for SSH remotes and deploy keys.

    Always pins the reviewed GitHub Ed25519 host key with
    ``StrictHostKeyChecking=yes`` and ``GlobalKnownHostsFile=/dev/null`` for
    GitHub SSH remotes (even without an explicit private key) and for every
    ``ssh_deploy_key`` credential. Draft-supplied ``known_hosts`` overrides are
    refused. Temporary key and ``known_hosts`` files are created 0600 and
    removed on context exit.
    """
    private_key: str | None = None
    if isinstance(credential, Mapping):
        raw_hosts = credential.get("known_hosts")
        if raw_hosts is not None and (not isinstance(raw_hosts, str) or raw_hosts.strip()):
            raise GitError("draft known_hosts override is not allowed")
        if credential.get("kind") == "ssh_deploy_key":
            raw_key = credential.get("private_key")
            if isinstance(raw_key, str) and raw_key:
                private_key = raw_key

    is_ssh = _is_ssh_remote(repo_url)
    is_github_ssh = _is_github_ssh_remote(repo_url)
    if is_ssh and not is_github_ssh:
        raise GitError("unpinned SSH remote host is not allowed")

    if private_key is None and not is_github_ssh:
        yield None
        return

    with tempfile.TemporaryDirectory(prefix="ormas-job-key-") as key_dir:
        hosts = os.path.join(key_dir, "known_hosts")
        try:
            ssh = trusted_executable("ssh")
        except TrustedExecutableUnavailable as exc:
            raise GitError("trusted ssh executable unavailable") from exc

        files_to_write: list[tuple[str, str]] = [(hosts, _PINNED_GITHUB_HOST_KEY)]
        key_path: str | None = None
        if private_key is not None:
            key_path = os.path.join(key_dir, "id_job")
            files_to_write.insert(0, (key_path, private_key))

        for target, payload in files_to_write:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                body = payload if payload.endswith("\n") else payload + "\n"
                os.write(fd, body.encode())
            finally:
                os.close(fd)

        ssh_argv: list[str] = [str(ssh), "-F", os.devnull]
        if key_path is not None:
            ssh_argv.extend(["-i", key_path])
        ssh_argv.extend([
            "-o", "IdentityAgent=none",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UserKnownHostsFile=" + hosts,
            "-o", "GlobalKnownHostsFile=" + os.devnull,
            "-o", "BatchMode=yes",
            "-o", "ProxyCommand=none",
        ])
        yield {"GIT_SSH_COMMAND": shlex.join(ssh_argv)}


def _resolve_push_destination(
    workdir: Path,
    push_remote: str,
) -> str:
    """Inspect effective repo config (local + worktree) and resolve a push destination.

    Always audits repo-scoped Git config (even when an explicit URL is passed)
    because ``git -C workdir push`` reads both ``local`` and ``worktree``
    config. Fails closed on includes, URL rewrites, unsafe transport overrides,
    multi-valued/empty entries, or unresolved named remotes.
    """
    target = str(push_remote or "").strip()
    if not target:
        raise GitError("push remote is empty")

    entries: list[tuple[str, str]] = []
    if (workdir / ".git").exists() or (workdir / "config").is_file():
        entries = _inspect_repo_config(workdir)

    if "://" in target or target.startswith("/") or _is_ssh_remote(target):
        return target

    resolved: str | None = None
    for key in (f"remote.{target}.pushurl", f"remote.{target}.url"):
        values = [val.strip() for k, val in entries if k == key]
        if not values:
            continue
        if len(values) > 1:
            raise GitError(f"repository remote {target!r} has multiple {key} entries")
        if not values[0]:
            raise GitError(f"repository remote {target!r} has empty {key} entry")
        if resolved is None:
            resolved = values[0]
    if resolved is not None:
        return resolved

    raise GitError(f"push remote {target!r} URL is not configured")


def _build_receipt(lease_id: str, result: SolveResult) -> TaskReceipt:
    """Build an honest ``TaskReceipt`` from what ``solve`` actually reported.

    Mirrors the private runner's rule for turning partial usage into a receipt
    (``grokbuild_client.task_receipt_from_grok_json``): an unknown token count
    zero-fills on the wire — the DTO field is a plain ``int``, no null allowed
    (see ``TaskReceipt`` in ``protocol.py``) — but that flips
    ``metering_complete=False`` so nobody reads the zero as a real measurement.
    ``upstream_cost_usd`` is ``float | None`` on the wire, so an unknown cost is
    sent as ``None`` — never coerced to ``0.0``. An unnamed provider is the
    literal ``"unknown"``. An unnamed model is omitted, not a synthetic value.
    """
    tokens = {
        "prompt_tokens": result.prompt_tokens,
        "completion_tokens": result.completion_tokens,
        "cache_read_input_tokens": result.cache_read_input_tokens,
        "cache_creation_input_tokens": result.cache_creation_input_tokens,
        "reasoning_tokens": result.reasoning_tokens,
    }
    metering_complete = (
        all(value is not None for value in tokens.values())
        and result.upstream_cost_usd is not None
        and bool(result.provider)
    )
    named_model = result.model if isinstance(result.model, str) and result.model else None
    return TaskReceipt(
        lease_id=lease_id,
        generation_ids=result.generation_ids,
        actual_provider=result.provider or _UNKNOWN_PROVIDER,
        model=named_model,
        prompt_tokens=tokens["prompt_tokens"] or 0,
        completion_tokens=tokens["completion_tokens"] or 0,
        cache_read_input_tokens=tokens["cache_read_input_tokens"] or 0,
        cache_creation_input_tokens=tokens["cache_creation_input_tokens"] or 0,
        reasoning_tokens=tokens["reasoning_tokens"] or 0,
        upstream_cost_usd=result.upstream_cost_usd,
        finish_reason="stop" if metering_complete else None,
        metering_complete=metering_complete,
    )


def _path_covered_by_allowed(changed_rel: str, allowed_paths: Sequence[str]) -> bool:
    """True when ``changed_rel`` is "under" one of ``allowed_paths``.

    Mirrors the private policy's exact semantics
    (``grokbuild_client._policy_path_covers``): an entry ending in ``/`` is a
    directory prefix (covers any path starting with it); any other entry
    matches only by exact equality — ``src/foo`` never accidentally covers
    ``src/foobar``.
    """
    for entry in allowed_paths:
        if not entry:
            continue
        if entry.endswith("/"):
            if changed_rel.startswith(entry):
                return True
        elif changed_rel == entry:
            return True
    return False


def _split_verify_command(verify_command: str) -> tuple[list[str], dict[str, str]]:
    """Parse a verify command: strip leading ``NAME=value`` assignments.

    Mirrors the private runner's exact rule (``grokbuild_client._split_verify_command``):
    only *leading* assignment tokens are consumed into the environment; the
    remaining tokens are the executable argv, run directly — never through a
    shell. Raises :class:`VerifyCommandError` if no executable argv remains.
    """
    try:
        tokens = shlex.split(str(verify_command))
    except ValueError as exc:
        raise VerifyCommandError("verify_command is not a valid shell command") from exc
    env_overrides: dict[str, str] = {}
    while tokens and _ENV_ASSIGNMENT_RE.match(tokens[0]):
        token = tokens.pop(0)
        name, value = token.split("=", 1)
        env_overrides[name] = value
    if not tokens:
        raise VerifyCommandError(
            "verify_command contains only environment assignments; no executable remains"
        )
    return tokens, env_overrides


_VERIFIER_BWRAP_HOST_ENV: dict[str, str] = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
}

_VERIFIER_OVERRIDE_ENV_ALLOWLIST: frozenset[str] = frozenset({
    "CI",
    "LANG",
    "LC_ALL",
    "NO_COLOR",
    "NODE_ENV",
    "ORMAS_REVIEW_CALL",
    "ORMAS_REVIEW_ROOT",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "PYTHONUTF8",
    "PYTHONWARNINGS",
    "PYTHONPATH",
    "TZ",
})


def _verifier_bwrap_path() -> str | None:
    """Return vetted Linux bubblewrap path for network-none legacy verifier isolation, else None."""
    if sys.platform != "linux":
        return None
    try:
        bwrap = str(trusted_executable("bwrap"))
    except TrustedExecutableUnavailable:
        return None
    try:
        probe = subprocess.run(
            [bwrap, "--unshare-all", "--die-with-parent", "--clearenv",
             "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
             "--", "/bin/true"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=dict(_VERIFIER_BWRAP_HOST_ENV),
            timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bwrap if probe.returncode == 0 else None


_VERIFIER_SYSTEM_RO: tuple[str, ...] = (
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
)
_VERIFIER_ETC_RO: tuple[str, ...] = (
    "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts",
    "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime",
    "/etc/ssl", "/etc/ca-certificates", "/etc/alternatives", "/etc/gitconfig",
    "/etc/mime.types",
)


def _bwrap_verifier_argv(
    bwrap_path: str,
    argv: Sequence[str],
    *,
    cwd: Path,
    sandbox_env: Mapping[str, str],
    trusted_home: str | None = None,
    trusted_venv: str | None = None,
) -> list[str]:
    cwd_resolved = str(cwd.resolve())
    cmd: list[str] = [
        bwrap_path,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--clearenv",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
    ]
    for path in _VERIFIER_SYSTEM_RO + _VERIFIER_ETC_RO:
        cmd.extend(["--ro-bind-try", path, path])
    if Path("/etc").is_dir():
        for path in sorted(str(p) for p in Path("/etc").glob("python3*")):
            cmd.extend(["--ro-bind-try", path, path])
    seen_binds: set[str] = {cwd_resolved}
    cmd.extend(["--bind", cwd_resolved, cwd_resolved, "--chdir", cwd_resolved])
    if trusted_home and os.path.isdir(trusted_home):
        home_resolved = str(Path(trusted_home).resolve())
        if home_resolved not in seen_binds:
            seen_binds.add(home_resolved)
            cmd.extend(["--bind", home_resolved, home_resolved])
    if trusted_venv and os.path.isdir(trusted_venv):
        venv_resolved = str(Path(trusted_venv).resolve())
        if venv_resolved not in seen_binds:
            seen_binds.add(venv_resolved)
            cmd.extend(["--ro-bind", venv_resolved, venv_resolved])
    for key in sorted(sandbox_env):
        value = sandbox_env[key]
        if isinstance(value, str) and "\x00" not in key and "\x00" not in value:
            cmd.extend(["--setenv", key, value])
    cmd.extend(["--chmod", "0555", "/", "--remount-ro", "/"])
    cmd.append("--")
    cmd.extend(argv)
    return cmd


_PYTHON_INTERPRETER_NAME_RE = re.compile(r"^python(?:\d+(?:\.\d+)*[a-z]?)?$", re.IGNORECASE)


def _is_within_workspace_root(target_real: str, root_real: str) -> bool:
    try:
        return os.path.commonpath((root_real, target_real)) == root_real
    except ValueError:
        return False


def _is_python_interpreter_name(name: str) -> bool:
    return bool(_PYTHON_INTERPRETER_NAME_RE.fullmatch(name))


def _normalize_trusted_venv_interpreters(
    interpreters: Iterable[str | Path] | None,
) -> set[str]:
    """Resolve provisioner-supplied Python interpreter path(s) to canonical realpaths."""
    allowed: set[str] = set()
    if interpreters is None:
        return allowed
    items: Iterable[str | Path] = (
        (interpreters,) if isinstance(interpreters, (str, Path)) else interpreters
    )
    for item in items:
        text = str(item).strip()
        if not text or not os.path.isabs(text):
            continue
        if not _is_python_interpreter_name(os.path.basename(text)):
            continue
        exe_real = os.path.realpath(text)
        if os.path.isfile(exe_real) and _is_python_interpreter_name(os.path.basename(exe_real)):
            allowed.add(exe_real)
    return allowed


def _trusted_venv_base_interpreters(
    venv_real: str,
    *,
    cwd_real: str | None = None,
) -> set[str]:
    """Return allowed realpath(s) for an external venv's base Python interpreter.

    Never reads ``pyvenv.cfg`` when ``venv_real`` lies inside a miner-writable
    workspace (``cwd_real``).
    """
    if cwd_real is not None and _is_within_workspace_root(venv_real, cwd_real):
        return set()
    pyvenv_cfg = os.path.join(venv_real, "pyvenv.cfg")
    if os.path.islink(pyvenv_cfg) or not os.path.isfile(pyvenv_cfg):
        return set()
    parsed: dict[str, str] = {}
    try:
        with open(pyvenv_cfg, "r", encoding="utf-8", errors="strict") as handle:
            for line in handle:
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip().lower()
                value = value.strip()
                if key and value:
                    parsed[key] = value
    except (OSError, UnicodeDecodeError):
        return set()

    allowed: set[str] = set()
    for key in ("executable", "base-executable"):
        exe = parsed.get(key)
        if not exe or not os.path.isabs(exe):
            continue
        if not _is_python_interpreter_name(os.path.basename(exe)):
            continue
        exe_real = os.path.realpath(exe)
        if os.path.isfile(exe_real) and _is_python_interpreter_name(os.path.basename(exe_real)):
            allowed.add(exe_real)

    # Older stdlib venv (<3.11) and uv omit ``executable`` and declare ``home``
    # (optionally alongside ``version`` or ``version_info``).
    if not allowed:
        home = parsed.get("home")
        if home and os.path.isabs(home) and os.path.isdir(home):
            candidates: list[str] = ["python", "python3"]
            version_text = parsed.get("version") or parsed.get("version_info") or ""
            version_match = re.match(r"(\d+)\.(\d+)", version_text)
            if version_match:
                major, minor = version_match.group(1), version_match.group(2)
                candidates.extend((
                    f"python{major}",
                    f"python{major}.{minor}",
                    f"python{major}.{minor}t",
                ))
            else:
                try:
                    for entry in os.listdir(home):
                        if _is_python_interpreter_name(entry) and entry not in candidates:
                            candidates.append(entry)
                except OSError:
                    pass
            for name in candidates:
                cand = os.path.join(home, name)
                if not os.path.isfile(cand):
                    continue
                cand_real = os.path.realpath(cand)
                if os.path.isfile(cand_real) and _is_python_interpreter_name(os.path.basename(cand_real)):
                    allowed.add(cand_real)
    return allowed


def _is_allowed_trusted_venv_symlink(
    path: str,
    target_real: str,
    *,
    cwd_real: str,
    trusted_venv_real: str,
    base_interpreters: set[str],
) -> bool:
    if _is_within_workspace_root(target_real, trusted_venv_real):
        return True
    if _is_within_workspace_root(target_real, cwd_real):
        return True
    venv_bin = os.path.join(trusted_venv_real, "bin")
    return (
        os.path.dirname(path) == venv_bin
        and _is_python_interpreter_name(os.path.basename(path))
        and target_real in base_interpreters
    )


def _reject_escaping_workspace_symlinks(
    cwd: Path,
    *,
    trusted_venv: str | Path | None = None,
    trusted_venv_interpreters: Iterable[str | Path] | None = None,
) -> None:
    """Walk ``cwd`` with ``followlinks=False`` and refuse escaping symlinks and hardlinks."""
    cwd_real = os.path.realpath(str(cwd))
    if not os.path.isdir(cwd_real):
        return
    trusted_venv_real: str | None = None
    trusted_venv_inside_cwd = False
    trusted_venv_base_interpreters: set[str] = set()
    if trusted_venv is not None:
        venv_text = str(trusted_venv).strip()
        if venv_text:
            venv_norm = os.path.normpath(venv_text)
            if not os.path.islink(venv_norm) and os.path.isdir(venv_norm):
                candidate_real = os.path.realpath(venv_norm)
                pyvenv_cfg = os.path.join(candidate_real, "pyvenv.cfg")
                if not os.path.islink(pyvenv_cfg) and os.path.isfile(pyvenv_cfg):
                    trusted_venv_real = candidate_real
                    trusted_venv_inside_cwd = _is_within_workspace_root(
                        trusted_venv_real, cwd_real,
                    )
                    if trusted_venv_interpreters is not None:
                        trusted_venv_base_interpreters = _normalize_trusted_venv_interpreters(
                            trusted_venv_interpreters,
                        )
                    elif not trusted_venv_inside_cwd:
                        trusted_venv_base_interpreters = _trusted_venv_base_interpreters(
                            candidate_real, cwd_real=cwd_real,
                        )

    trusted_venv_bin_real: str | None = (
        os.path.join(trusted_venv_real, "bin") if trusted_venv_real is not None else None
    )

    git_dir_candidate = os.path.join(cwd_real, ".git")
    git_objects_candidate = os.path.join(git_dir_candidate, "objects")
    git_objects_real: str | None = (
        git_objects_candidate
        if (
            not os.path.islink(git_dir_candidate)
            and os.path.isdir(git_dir_candidate)
            and not os.path.islink(git_objects_candidate)
            and os.path.isdir(git_objects_candidate)
        )
        else None
    )

    def _on_walk_error(err: OSError) -> None:
        raise ValueError(f"workspace_unreadable:{err.filename or ''}") from err

    linked_venv_rel: str | None = None
    # Map (st_dev, st_ino) -> [seen_in_tree_count, max_st_nlink, example_non_exempt_rel]
    hardlink_inodes: dict[tuple[int, int], list[Any]] = {}

    for root, dirs, files in os.walk(
        cwd_real, topdown=True, followlinks=False, onerror=_on_walk_error,
    ):
        for name in (*dirs, *files):
            path = os.path.join(root, name)
            try:
                st = os.lstat(path)
            except OSError as err:
                raise ValueError(f"workspace_unreadable:{path}") from err
            in_trusted_venv = (
                trusted_venv_inside_cwd
                and trusted_venv_real is not None
                and _is_within_workspace_root(path, trusted_venv_real)
            )
            if stat.S_ISLNK(st.st_mode):
                target_real = os.path.realpath(path)
                if in_trusted_venv and trusted_venv_real is not None:
                    if not _is_allowed_trusted_venv_symlink(
                        path,
                        target_real,
                        cwd_real=cwd_real,
                        trusted_venv_real=trusted_venv_real,
                        base_interpreters=trusted_venv_base_interpreters,
                    ):
                        rel = os.path.relpath(path, cwd_real)
                        raise ValueError(f"workspace_escaping_symlink:{rel}")
                elif _is_within_workspace_root(target_real, cwd_real):
                    continue
                elif trusted_venv_real is not None and target_real == trusted_venv_real:
                    if linked_venv_rel is None:
                        linked_venv_rel = os.path.relpath(path, cwd_real)
                else:
                    rel = os.path.relpath(path, cwd_real)
                    raise ValueError(f"workspace_escaping_symlink:{rel}")
            elif stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                inode_key = (st.st_dev, st.st_ino)
                in_trusted_venv_non_bin = in_trusted_venv and (
                    trusted_venv_bin_real is None
                    or not _is_within_workspace_root(path, trusted_venv_bin_real)
                )
                is_exempt = in_trusted_venv_non_bin or (
                    git_objects_real is not None
                    and _is_within_workspace_root(path, git_objects_real)
                )
                rel_opt = None if is_exempt else os.path.relpath(path, cwd_real)
                entry = hardlink_inodes.get(inode_key)
                if entry is None:
                    hardlink_inodes[inode_key] = [1, st.st_nlink, rel_opt]
                else:
                    entry[0] += 1
                    if st.st_nlink > entry[1]:
                        entry[1] = st.st_nlink
                    if rel_opt is not None and (entry[2] is None or rel_opt < entry[2]):
                        entry[2] = rel_opt

    escaping_hardlinks: list[str] = []
    for seen_count, max_nlink, non_exempt_rel in hardlink_inodes.values():
        if non_exempt_rel is not None and max_nlink > seen_count:
            escaping_hardlinks.append(non_exempt_rel)
    if escaping_hardlinks:
        escaping_hardlinks.sort()
        raise ValueError(f"workspace_hardlinked_file:{escaping_hardlinks[0]}")

    if trusted_venv_real is not None and not trusted_venv_inside_cwd:
        rel_prefix = linked_venv_rel or os.path.basename(trusted_venv_real)
        for root, dirs, files in os.walk(
            trusted_venv_real, topdown=True, followlinks=False, onerror=_on_walk_error,
        ):
            for name in (*dirs, *files):
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except OSError as err:
                    raise ValueError(f"workspace_unreadable:{path}") from err
                if stat.S_ISLNK(st.st_mode):
                    target_real = os.path.realpath(path)
                    if not _is_allowed_trusted_venv_symlink(
                        path,
                        target_real,
                        cwd_real=cwd_real,
                        trusted_venv_real=trusted_venv_real,
                        base_interpreters=trusted_venv_base_interpreters,
                    ):
                        rel_in_venv = os.path.relpath(path, trusted_venv_real)
                        raise ValueError(
                            f"workspace_escaping_symlink:{os.path.join(rel_prefix, rel_in_venv)}"
                        )


def _kill_verifier_process_group(proc: subprocess.Popen[Any]) -> None:
    """SIGKILL the verifier child's process group, falling back cleanly if gone."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except OSError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def _run_verify_command(
    verify_command: str, *, cwd: Path, path_prefix: str | None = None,
    evidence_identity=None, raise_setup_errors: bool = False,
    trusted_public_python: bool = False, timeout_s=None,
    on_launch_error: Callable[[OSError], None] | None = None,
    trusted_venv_interpreters: Iterable[str | Path] | None = None,
) -> int:
    """Run ``verify_command`` in ``cwd`` under a bounded, credential-free env.

    No shell, no ambient secrets: only ``PATH``, a scratch ``HOME`` (so nothing
    reads or writes the real one), and ``LANG`` cross into the child — no
    provider keys or tokens. The nonsecret ORMAS_VERIFIER_SCRATCH_DIR also crosses
    so the external driver's Docker bind mounts resolve on a sibling-container host.
    ORMAS_VERIFIER_PACKAGE_CACHE crosses only when explicitly set for the host wheel cache.
    Returns the exit code; a command that can't even be parsed or launched
    fails closed (1 / 127) rather than raising past the caller.
    When ``path_prefix`` is set, it is prepended to the child's ``PATH`` and
    ``VIRTUAL_ENV`` is set to that prefix's parent directory.
    Validated public verifier commands set ``trusted_public_python`` so their
    leading ``python3`` is replaced with an operator-vetted absolute system
    interpreter and the inherited ``PATH`` cannot choose the verifier process.
    Legacy non-public verifier commands require an unprivileged network-none
    sandbox (``bwrap --unshare-all``) with clean host environment and
    allowlisted in-sandbox ``--setenv`` bindings, failing closed when isolation
    is unavailable.
    Validators set ``raise_setup_errors`` to distinguish a command that never
    launched from a real verifier that returned the same numeric exit code.
    ``timeout_s`` is an optional wall-clock bound. ``None`` leaves the
    ``subprocess.run`` call without a ``timeout`` keyword (the legacy path).
    Any other value launches the verifier in its own session
    (``start_new_session=True``) and on ``TimeoutExpired`` kills the entire
    process group via ``os.killpg(..., signal.SIGKILL)``, reaps the child, and
    re-raises ``TimeoutExpired`` instead of returning an exit code.
    ``on_launch_error`` receives the caught exception once only when process
    launch raises ``OSError``, before the existing error handling.
    """
    try:
        argv, env_overrides = _split_verify_command(verify_command)
    except VerifyCommandError as exc:
        if raise_setup_errors:
            raise ValueError("invalid_verifier_command") from exc
        return 1
    trusted_python: Path | None = None
    bwrap_path: str | None = None
    trusted_venv: str | None = None
    if trusted_public_python:
        # This mode is used only after the generated public execution contract
        # has been reconstructed and validated.  Keep that boundary explicit:
        # leading environment assignments and legacy toolchain prefixes belong
        # to the legacy verifier path, never to the embedded public verifier.
        if path_prefix is not None or env_overrides or argv[0] != "python3":
            if raise_setup_errors:
                raise ValueError("invalid_public_verifier_command")
            return 1
        try:
            trusted_python = trusted_executable("python3")
        except TrustedExecutableUnavailable as exc:
            if raise_setup_errors:
                raise ValueError("trusted_verifier_python_unavailable") from exc
            return 127
        argv[0] = str(trusted_python)
    else:
        for key, value in env_overrides.items():
            if key not in _VERIFIER_OVERRIDE_ENV_ALLOWLIST or "\x00" in value or "\n" in value or "\r" in value:
                if raise_setup_errors:
                    raise ValueError(f"disallowed_verifier_env:{key}")
                return 1
        if path_prefix is not None:
            trusted_venv = os.path.dirname(os.path.normpath(path_prefix))
            if trusted_venv_interpreters is None:
                trusted_venv_interpreters = getattr(path_prefix, "trusted_interpreters", None)
    try:
        _reject_escaping_workspace_symlinks(
            cwd,
            trusted_venv=trusted_venv,
            trusted_venv_interpreters=trusted_venv_interpreters,
        )
    except ValueError:
        if raise_setup_errors:
            raise
        return 98
    if not trusted_public_python:
        bwrap_path = _verifier_bwrap_path()
        if not bwrap_path:
            if raise_setup_errors:
                raise ValueError("verifier_sandbox_unavailable")
            return 98
    with tempfile.TemporaryDirectory(prefix="ormas-verify-home-") as scratch_home:
        env: dict[str, str] = {}
        if trusted_python is not None:
            path_parts: list[str] = []
            docker_dir = trusted_path_directory_for(
                "docker",
                forbidden_shadows=("git", "python3", "python", "sh"),
            )
            if docker_dir is not None and str(docker_dir) != str(trusted_python.parent):
                path_parts.append(str(docker_dir))
            path_parts.append(str(trusted_python.parent))
            env["PATH"] = os.pathsep.join(path_parts)
        elif path_prefix is not None:
            env["PATH"] = path_prefix + os.pathsep + os.environ.get("PATH", "")
            env["VIRTUAL_ENV"] = trusted_venv
        else:
            path = os.environ.get("PATH")
            if path:
                env["PATH"] = path
        env["HOME"] = "/tmp" if bwrap_path is not None else scratch_home
        lang = os.environ.get("LANG")
        if lang:
            env["LANG"] = lang
        if bwrap_path is not None:
            env["TMPDIR"] = "/tmp"
        else:
            scratch_root = os.environ.get("ORMAS_VERIFIER_SCRATCH_DIR")
            if scratch_root:
                # The verifier runtime's scratch root is tempfile.gettempdir(), steered by TMPDIR.
                env["ORMAS_VERIFIER_SCRATCH_DIR"] = scratch_root
                env["TMPDIR"] = scratch_root
            if "ORMAS_VERIFIER_PACKAGE_CACHE" in os.environ:
                env["ORMAS_VERIFIER_PACKAGE_CACHE"] = os.environ["ORMAS_VERIFIER_PACKAGE_CACHE"]
        # Apply allowlisted overrides only to the inside-sandbox env, never to bwrap's host env.
        env.update(env_overrides)
        try:
            with verification_call(verify_command, env, cwd=cwd,
                                   identity=evidence_identity) as bound_env:
                launch_argv, stdin_script = prepare_python_c_stdin_handoff(argv)
                if bwrap_path is not None:
                    exec_argv = _bwrap_verifier_argv(
                        bwrap_path,
                        launch_argv,
                        cwd=cwd,
                        sandbox_env=bound_env,
                        trusted_home=None,
                        trusted_venv=trusted_venv,
                    )
                    exec_env = dict(_VERIFIER_BWRAP_HOST_ENV)
                else:
                    exec_argv = launch_argv
                    exec_env = bound_env
                # None keeps today's unbounded run: the keyword is omitted, not
                # passed as timeout=None. Any other value launches the child in
                # its own session so TimeoutExpired kills the whole process group.
                if timeout_s is None:
                    try:
                        run_kwargs = {"input": stdin_script} if stdin_script is not None else {}
                        proc = subprocess.run(
                            exec_argv, cwd=str(cwd), env=exec_env, capture_output=True, text=True,
                            **run_kwargs,
                        )
                    except OSError as exc:
                        if on_launch_error is not None:
                            on_launch_error(exc)
                        raise
                    returncode = proc.returncode
                else:
                    try:
                        popen_kwargs = {"stdin": subprocess.PIPE} if stdin_script is not None else {}
                        proc = subprocess.Popen(
                            exec_argv,
                            cwd=str(cwd),
                            env=exec_env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            start_new_session=True,
                            **popen_kwargs,
                        )
                    except OSError as exc:
                        if on_launch_error is not None:
                            on_launch_error(exc)
                        raise
                    with proc:
                        try:
                            if stdin_script is not None:
                                proc.communicate(input=stdin_script, timeout=timeout_s)
                            else:
                                proc.communicate(timeout=timeout_s)
                        except subprocess.TimeoutExpired:
                            _kill_verifier_process_group(proc)
                            proc.wait()
                            raise
                        except BaseException:
                            _kill_verifier_process_group(proc)
                            raise
                        returncode = proc.returncode
        except ValueError:
            if raise_setup_errors:
                raise
            return 74  # Missing/ambiguous retained evidence is not a verifier pass.
        except OSError:
            if raise_setup_errors:
                raise
            return 127
    return returncode


@dataclass
class MinerConfig:
    """Static identity + defaults for one miner process.

    ``repo_id`` is used for binding; ``repo_url`` is the legacy clone fallback.
    Packet jobs use their own repository; set both fields to ``""`` if unbound.
    ``push_remote``
    controls whether the result branch is actually pushed (``None`` records a
    ``local:`` ref instead — useful for a dry run or a test double).
    ``ask_usd`` is the miner's firm ask sent with every claim; the default
    ``None`` sends no ask — the byte-identical two-field claim body — and the
    server derives one. A bad value raises ``ValueError`` at the claim, locally.

    ``runner_id`` may be ``""`` on the first run — the gateway assigns it
    (``runr_<12hex>``) at registration, and ``MinerSkeleton.register`` adopts
    the assigned id into this field. Afterwards it is the assigned/known id:
    pass the one the gateway issued; a non-empty id it has not issued to this
    token is refused 404.

    ``miner_id`` is the chosen public miner identity; lowercase 3–40
    ``[a-z0-9-]``; globally unique; optional.

    ``offer_fn`` receives each queue entry ``{job_id, created_at, envelope}``
    and returns a wire offer, or ``None`` to decline: firm
    ``{job_id, kind: "firm", price_usd}``, or limit
    ``{job_id, kind: "limit", estimate_usd, limit_usd}`` with
    ``0 < estimate_usd <= limit_usd``. The estimate is the expected charge
    (expected cost of the usual chain plus margin); the limit is the hard
    ceiling (worst-case chain). An operator with a single number sends it as
    both. When set, it replaces ``ask_usd``. Only a queue HTTP 404 with
    no ``error.type`` (an older gateway without the route) falls back to the
    legacy ``ask_usd`` claim, and that is remembered for the process; a 404
    carrying ``not_found_error`` (unknown runner, or no priced binding) and
    every other queue error are raised.

    ``offer_window`` explicitly opts in to the gateway's offer-window routes.
    It defaults to False. In window mode, ``offer_fn`` supplies terms or a
    positive ``ask_usd`` supplies static firm pricing. Own bid identities and
    immutable terms persist in the existing gateway/runner recovery namespace;
    an unknown award or ambiguous POST refuses execution.

    ``change_order_terms`` opts in to Graded change-order quoting with static
    firm ``{kind, price_usd}`` or limit ``{kind, estimate_usd, limit_usd}``
    terms. The default ``None`` declines change orders. A pass reads the
    Graded inbox after its ordinary claim: an idle pass straight away; a pass
    that leased work once that work is finished, and only after this process
    has read the inbox or run a Graded lease. An eligible revision agrees.
    The child named in the agree reply is recorded in a round journal and
    claimed by job id before ordinary work, on the agreeing pass or a later
    one, until its agreed delivery deadline. Inbox failures are retried on a
    later pass; only an idle pass lets an authentication refusal propagate.
    A reply is sent once. A lost reply is not recovered; see
    ``MinerSkeleton._rounds_state`` for what that leaves unclaimed.

    ``settle_fn(lease, result)`` sets the price for a verified limit delivery,
    capped at the lease's limit. Without it, the price is the limit. It must be
    deterministic and must not raise, and must return a finite non-negative
    number. An invalid return or a raise is never repriced. A task without a
    public packet completes as ``failed``. A public-packet task has already
    published its artifact, so it is retained for recovery with no completion
    sent, and every later ``run_once`` re-raises from recovery (claiming
    nothing) until the hook returns a valid price.

    ``claim_refusal_backoff_s`` and ``claim_refusal_backoff_max_s`` shape the
    idle sleep after a *gateway claim refusal* — an :class:`OrmasGatewayError`
    other than 401/403 — absorbed by :meth:`MinerSkeleton.run_forever`. The
    n-th consecutive refusal sleeps ``min(base * 2 ** (n - 1), cap)``, where
    ``base`` is ``claim_refusal_backoff_s`` (or the poll interval in effect
    when ``None``) and ``cap`` is ``claim_refusal_backoff_max_s`` (or ``base``
    when ``None``). With both ``None`` the sleep is exactly the poll interval,
    so the default daemon behaviour is unchanged. Any claim that returns 2xx
    resets the schedule; transport errors are not refusals and keep idling at
    the poll interval. The schedule is a local daemon concern only — the lease
    heartbeat carries no runner health, so nothing here changes the wire
    protocol.
    """

    runner_id: str
    runner_version: str
    platform: str
    capacity: int
    cells: tuple[str, ...]
    workdir_root: Path
    repo_id: str
    repo_url: str
    push_remote: str | None = "origin"
    device_nonce: str | None = None
    heartbeat_interval_s: float = float(DEFAULT_HEARTBEAT_S)
    ask_usd: float | None = None
    miner_id: str | None = None
    offer_fn: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None
    settle_fn: Callable[[TaskLease, SolveResult], float] | None = None
    offer_window: bool = False
    claim_refusal_backoff_s: float | None = None
    claim_refusal_backoff_max_s: float | None = None
    change_order_terms: dict[str, Any] | None = None


class MinerSkeleton:
    """The claim → clone → solve → verify → publish → complete loop.

    Instantiate one per running miner process. ``solve_fn`` is the only thing a
    real miner needs to replace; everything else here is protocol plumbing.
    """

    # Live lease id for the initial clone only; refreshes an expired App read.
    _clone_lease_id: str | None = None

    def __init__(
        self,
        client: OrmasMinerClient,
        config: MinerConfig,
        solve_fn: SolveFn,
    ) -> None:
        self.client = client
        self.config = config
        self.solve_fn = solve_fn
        # Poll/lease cadences adopted from the gateway's registration response
        # (see register()); the module defaults stand until then.
        self.poll_interval_s = float(DEFAULT_POLL_INTERVAL_S)
        self.lease_ttl_s = float(DEFAULT_LEASE_TTL_S)
        # Set (from the heartbeat thread or a completion attempt) the moment the
        # gateway tells us our lease is gone (409 lease_lost). A long-running
        # ``solve_fn`` is expected to poll this cooperatively — the skeleton
        # cannot interrupt arbitrary user code, only ask it to stop. Cleared at
        # the start of every claimed run.
        self.cancelled = threading.Event()
        # A renewal request can outlive the bounded join at the end of a lease.
        self._heartbeat_lock = threading.Lock()
        # Summary of the most recently claimed run (see ``_run_leased_task``).
        # ``None`` until a lease has been claimed and handled at least once, so
        # an idle ``run_once()`` never reports a stale prior run's summary.
        self.last_run: dict[str, Any] | None = None
        self._public_recovery: PublicRecovery | None = None
        # Set once the queue answers a bare 404 (an older gateway without the
        # route) so later polls claim with ``ask_usd`` without re-probing.
        self._queue_unsupported = False
        # Only the exact claim-step exception is retryable by the daemon.
        self._claim_error: BaseException | None = None
        # Process-local backstop while a refused lease identity is not yet durable.
        self._refused_offer_leases = set()
        # Consecutive gateway claim refusals (a non-401/403 OrmasGatewayError)
        # and the last one seen, for :meth:`claim_health`. The counter drives
        # the exponential backoff in :meth:`run_forever` and is reset by any
        # 2xx claim. ``_last_claim_refusal`` is deliberately NOT cleared on a
        # reset: an operator still wants to see the most recent refusal.
        self._consecutive_claim_refusals = 0
        self._last_claim_refusal: dict[str, Any] | None = None
        # Set once this process has read a Graded inbox or run a Graded lease.
        # Until then a pass that leased work reads no inbox, so its requests
        # stay exactly the ordinary ones. Known limit: a miner busy from its
        # first pass, with no Graded lease since it started, answers pending
        # requests only at its first idle pass.
        self._graded_rounds_in_use = False
        # Set when rounds.json cannot be read or validated: round claiming and
        # round journalling stop for this process and the file is left as is.
        self._rounds_disabled = False

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------

    def register(self, *, health_extra: dict[str, Any] | None = None) -> dict[str, Any]:
        """POST a registration and adopt the gateway's response cadences.

        When ``config.runner_id`` is empty the gateway assigns one
        (``runr_<12hex>``) and returns it; whatever non-empty ``runner_id``
        the response carries is adopted into ``config.runner_id`` so every
        later claim/heartbeat/complete uses the assigned id.
        The registration response authoritatively carries ``poll_interval_s``,
        ``heartbeat_s`` and ``lease_ttl_s``: each field present replaces the
        local default — stored on ``self.poll_interval_s`` / ``self.lease_ttl_s``
        and on ``config.heartbeat_interval_s`` — so a gateway cadence change
        does not silently desynchronise every miner. Fields the response omits
        keep the module defaults. Returns the gateway's raw response.
        """
        cells = list(self.config.cells)
        if any(c.startswith('task:lang/') for c in cells):
            cells.append('task:publication/github-artifact-v1')
            cells.append('task:acceptance/independent-v1')
            cells.append('task:acceptance/independent-v3')
            # A public-execution miner already runs the real
            # (Docker) base check for every packet it claims regardless of
            # whether the client proved it locally (v2) or deferred it
            # (v3) — no new infrastructure, so it advertises this cell too.
            cells.append('task:preflight/deferred-v1')
        health: dict[str, Any] = {"cells": list(dict.fromkeys(cells))}
        if self.config.device_nonce:
            health["device_nonce"] = self.config.device_nonce
        if health_extra:
            health.update(health_extra)
        registration = RunnerRegistration(
            runner_id=self.config.runner_id,
            runner_version=self.config.runner_version,
            platform=self.config.platform,
            capacity=self.config.capacity,
            health=health,
            miner_id=self.config.miner_id,
        )
        response = self.client.register_runner(registration)
        if isinstance(response, Mapping):
            # The gateway ASSIGNS the runner id on a first registration (empty
            # ``runner_id`` in, ``runr_<12hex>`` out) and echoes a known one;
            # adopt whatever it returns so every later claim/heartbeat/complete
            # carries the assigned id, not the locally configured one.
            assigned = response.get("runner_id")
            if isinstance(assigned, str) and assigned:
                self.config.runner_id = assigned
            poll = response.get("poll_interval_s")
            if poll is not None:
                self.poll_interval_s = float(poll)
            heartbeat_s = response.get("heartbeat_s")
            if heartbeat_s is not None:
                self.config.heartbeat_interval_s = float(heartbeat_s)
            lease_ttl = response.get("lease_ttl_s")
            if lease_ttl is not None:
                self.lease_ttl_s = float(lease_ttl)
        return response

    def bind(self, *, project_id: str, base_commit: str) -> dict[str, Any]:
        """Bind this miner's repo_id to a client project at a base commit."""
        repository = RepoRegistration(
            repo_id=self.config.repo_id,
            display_alias=self.config.repo_id,
            base_commit=base_commit,
            preflight_state="ready",
        )
        return self.client.register_repository(
            self.config.runner_id, repository, project_id=project_id,
        )

    # ------------------------------------------------------------------
    # Git mechanics
    # ------------------------------------------------------------------

    def _fresh_workdir(self, task_id: str) -> Path:
        """Return a clean per-task workdir path, replacing any crashed-job leftover.

        A run killed mid-task leaves ``workdir_root/<task_id>`` behind, and the
        same lease is re-served on restart — the leftover must be removed,
        not treated as fatal, or every restart wedges on it.
        """
        workdir = contained_workdir(
            self.config.workdir_root, task_id, field_name="task_id"
        )
        if workdir.exists():
            shutil.rmtree(workdir)
        workdir.parent.mkdir(parents=True, exist_ok=True)
        return workdir

    def _read_credential(self, draft: TaskDraft, lease_id: str | None) -> Any:
        """The credential for one private read under this still-live lease.

        A missing or expired App token is replaced through the authenticated lease; the
        replacement stays local to this read, never in the draft or receipt.
        """
        credential = draft.repo_credential
        if lease_id is None or (credential is not None and not _app_read_expired(credential)):
            return credential
        return _refreshed_app_read(lambda: self.client.read_repository_credential(
            draft.task_id, self.config.runner_id, lease_id))

    def _clone_and_checkout(self, draft: TaskDraft) -> Path:
        workdir = self._fresh_workdir(draft.task_id)
        if _graded_packet(draft) is not None:
            # Custody never acquires a repository key or enters legacy write-key
            # handling. The frozen base must be readable without a credential.
            source = draft.repo_url or self.config.repo_url
            _public_git(['clone', '--no-checkout', source, str(workdir)], cwd=workdir.parent)
            _public_git(['checkout', '--detach', draft.base_commit], cwd=workdir)
            return workdir
        packet = _public_packet(draft)
        if packet is not None:
            from .outcomes_support import validate_repository_credential, repository_git
            visibility = packet['execution_requirements']['repository_visibility']
            try:
                credential = (self._read_credential(draft, self._clone_lease_id)
                              if visibility == 'private' else draft.repo_credential)
                validate_repository_credential(visibility, draft.repo_url, credential)
                if visibility == 'private':
                    repository_git(['clone', '--no-checkout', draft.repo_url, str(workdir)],
                        cwd=workdir.parent, repo_url=draft.repo_url, credential=credential)
                else:
                    _public_git(['clone', '--no-checkout', draft.repo_url, str(workdir)], cwd=workdir.parent)
            except ValueError as exc:
                shutil.rmtree(workdir, ignore_errors=True)  # a killed clone leaves a partial checkout
                raise GitError(str(exc)) from None
            except BaseException:
                shutil.rmtree(workdir, ignore_errors=True)
                raise
            _public_git(['checkout', '--detach', draft.base_commit], cwd=workdir)
            return workdir
        source = draft.repo_url if (getattr(draft, "repo_credential", None) and draft.repo_url) else self.config.repo_url
        if not source:
            raise GitError("legacy job has no clone repository; supply --repo-url "
                           "or a job repository with its credential")
        with _credential_git_env(getattr(draft, "repo_credential", None), repo_url=source) as env:
            _run_git(["clone", source, str(workdir)], cwd=workdir.parent, env=env)
        if draft.base_commit:
            _run_git(["checkout", draft.base_commit], cwd=workdir)
        return workdir

    def _publish(self, task_id: str, workdir: Path, result: SolveResult, draft: TaskDraft | None = None) -> str:
        if draft is None:
            raise GitError('publication scope decision required')
        scope_ok, _changed_paths = self._compute_scope(
            workdir, draft, result, warn_on_mismatch=False,
        )
        if not scope_ok:
            raise GitError('publication scope validation failed')
        branch = f"ormas/job/{task_id}"
        _run_git(["branch", "-f", branch, result.result_commit], cwd=workdir)
        if draft is not None and getattr(draft, "repo_credential", None) and draft.repo_url:
            if (workdir / ".git").exists() or (workdir / "config").is_file():
                _inspect_repo_config(workdir)
            with _credential_git_env(draft.repo_credential, repo_url=draft.repo_url) as env:
                _run_git(
                    ["push", draft.repo_url, f"{branch}:refs/heads/{branch}"],
                    cwd=workdir,
                    env=env,
                )
            return f"{_RESULT_REF_HEADS}{task_id}"
        if self.config.push_remote:
            resolved_url = _resolve_push_destination(
                workdir,
                self.config.push_remote,
            )
            with _credential_git_env(None, repo_url=resolved_url) as env:
                _run_git(
                    ["push", resolved_url, f"{branch}:refs/heads/{branch}"],
                    cwd=workdir,
                    env=env,
                )
            return f"{_RESULT_REF_HEADS}{task_id}"
        return f"{_RESULT_REF_LOCAL}{task_id}"

    def _publish_public(self, lease, draft, workdir, result, *, capture=None):
        if not isinstance(capture, Mapping) or capture.get('scope_ok') is not True:
            raise GitError('public publication scope validation failed')
        store = self._public_recovery
        is_gateway_artifact = getattr(draft, 'delivery_mode', None) == 'gateway_artifact'
        if is_gateway_artifact:
            visibility = (
                (draft.work_packet.get('execution_requirements') or {}).get('repository_visibility')
                if isinstance(draft.work_packet, Mapping)
                else None
            )
            if visibility != 'public':
                raise GitError('gateway_artifact delivery requires public visibility')
        with ExitStack() as stack:
            if store is not None:
                pending = store.pending()
                if pending is not None and pending['stage'] == 'claimed':
                    if capture is None:
                        raise RecoveryRequired('public artifact requires frozen capture')
                    pending = store.checkpoint_artifact(
                        lambda source: _build_public_artifact(draft, workdir, result, source),
                        result=asdict(result), capture=capture,
                    )
                if pending is None or pending['stage'] != 'artifact':
                    raise RecoveryRequired('public artifact checkpoint is missing')
                source = stack.enter_context(store.artifact_source(pending))
                length, digest, tree_sha = (pending['artifact_length'],
                                           pending['artifact_sha256'], pending['tree_sha'])
            else:
                source = stack.enter_context(tempfile.TemporaryFile())
                length, digest, tree_sha = _build_public_artifact(draft, workdir, result, source)
            if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
                raise GitError('public publication identity mismatch')
            self.client.heartbeat_task(
                draft.task_id, self.config.runner_id, lease.lease_id, renew=True,
            )
            try:
                published = self.client.publish_result(draft.task_id, self.config.runner_id,
                    lease.lease_id, source=source, length=length)
            except OrmasGatewayError as exc:
                if not self._gateway_conflict(exc, "public_publication_attempt_unavailable"):
                    raise
                source.seek(0)
                self.client.heartbeat_task(
                    draft.task_id, self.config.runner_id, lease.lease_id, renew=True,
                )
                published = self.client.publish_result(draft.task_id, self.config.runner_id,
                    lease.lease_id, source=source, length=length)
        commit = published.get('result_commit')
        if is_gateway_artifact:
            # Gateway mints result_commit from the uploaded artifact without pushing
            # to GitHub; the SDK verifies format/digest identity and validators verify
            # tree/parent integrity when replaying the held artifact.
            ref = f'{_RESULT_REF_ARTIFACT}{digest}'
            if (published.get('result_ref') != ref or published.get('artifact_sha256') != digest
                    or published.get('tree_sha') != tree_sha or not isinstance(commit, str)
                    or not re.fullmatch('[0-9a-f]{40}', commit)):
                raise GitError('public publication identity mismatch')
            return ref, replace(result, result_commit=commit)
        ref = f'refs/heads/ormas/job/{draft.task_id}'
        if (published.get('result_ref') != ref or published.get('artifact_sha256') != digest
                or published.get('tree_sha') != tree_sha or not isinstance(commit, str)
                or not re.fullmatch('[0-9a-f]{40}', commit)):
            raise GitError('public publication identity mismatch')
        if draft.work_packet['execution_requirements']['repository_visibility'] == 'private':
            from .outcomes_support import repository_git
            credential = self._read_credential(draft, lease.lease_id)
            try:
                repository_git(['fetch', '--no-tags', draft.repo_url, commit], cwd=workdir,
                    repo_url=draft.repo_url, credential=credential)
            except ValueError as exc:
                raise GitError(str(exc)) from None
        else:
            _public_git(['fetch', '--no-tags', draft.repo_url, commit], cwd=workdir)
        fetched_tree = _public_git(['rev-parse', commit + '^{tree}'], cwd=workdir).decode().strip()
        if fetched_tree != tree_sha:
            raise GitError('public publication tree mismatch')
        parents = _public_git(['rev-list', '--parents', '-n', '1', commit], cwd=workdir).decode().split()
        if parents != [commit, draft.base_commit]:
            raise GitError('public publication parent mismatch')
        return ref, replace(result, result_commit=commit)

    def _publish_graded(self, lease, draft, workdir, result, *, capture=None):
        """Hold one frozen bundle; retry transport/5xx with those identical bytes."""
        from .outcomes_support import build_graded_artifact

        store = self._public_recovery
        if store is None:
            raise RecoveryRequired('graded custody requires a recovery journal')
        pending = store.pending()
        if pending is not None and pending['stage'] == 'claimed':
            if capture is None:
                raise RecoveryRequired('graded artifact requires frozen capture')
            pending = store.checkpoint_artifact(
                lambda target: build_graded_artifact(
                    _graded_packet(draft), workdir, result.result_commit, target),
                result=asdict(result), capture=capture,
            )
        if pending is None or pending['stage'] != 'artifact':
            raise RecoveryRequired('graded artifact checkpoint is missing')
        deadline = time.monotonic() + self.lease_ttl_s
        backoff = max(1.0, self.config.heartbeat_interval_s)
        with store.artifact_source(pending) as source:
            while True:
                if self.cancelled.is_set():
                    raise RecoveryRequired('graded artifact cancelled')
                try:
                    self.client.heartbeat_task(
                        draft.task_id, self.config.runner_id, lease.lease_id, renew=True,
                    )
                    source.seek(0)
                    held = self.client.upload_graded_artifact(
                        draft.task_id, self.config.runner_id, lease.lease_id,
                        source=source, length=pending['artifact_length'],
                    )
                except OrmasGatewayError as exc:
                    if self._gateway_conflict(exc, "lease_lost"):
                        self.cancelled.set()
                    if exc.status_code is not None and exc.status_code < 500:
                        raise
                    if time.monotonic() + backoff >= deadline:
                        raise
                except (HTTPError, OSError):
                    if time.monotonic() + backoff >= deadline:
                        raise
                else:
                    break
                # Same gateway-authoritative cadence and lease bound as completion.
                time.sleep(backoff)
                backoff *= 2
        if (not isinstance(held, Mapping) or held.get('status') != 'held'
                or held.get('artifact_digest') != pending['artifact_sha256']
                or self.cancelled.is_set()):
            raise GitError('graded artifact hold mismatch')
        if capture.get('status') == 'verified':
            capture['graded_artifact_digest'] = held['artifact_digest']
        return None, result

    def _resolve_graded_artifact_refusal(self, lease, draft, exc, start):
        """Close a refused hold, never replace an ambiguous upload with a delivery."""
        store = self._public_recovery
        pending = store.pending() if store is not None else None
        if (pending is None or pending['stage'] != 'artifact'
                or _graded_packet(draft) is None):
            return False
        if self.cancelled.is_set() or (isinstance(exc, OrmasGatewayError)
                and self._gateway_conflict(exc, "lease_lost")):
            self.cancelled.set()
            self.last_run['lease_lost'] = True
            self._acknowledge_public(None, revoked=True)
            return True
        if (not isinstance(exc, OrmasGatewayError) or exc.status_code is None
                or not 400 <= exc.status_code < 500):
            return False
        # Custody was explicitly refused, so there is no delivery to replay.
        # Tell the gateway too; a silent local tombstone would leave its lease
        # running and it could re-serve the same acknowledged claim.
        self._report_lease_failure(lease, draft, exc, start,
                                  verification_state='publish_failed', failure_class='publish_failed')
        return True

    def _material_diff_sha256(self, workdir: Path, base_commit: str, result_commit: str) -> str | None:
        if not base_commit or not result_commit:
            return None
        try:
            diff = _run_git(
                ["diff", "--no-ext-diff", "--no-textconv", base_commit, result_commit],
                cwd=workdir,
            )
        except GitError:
            return None
        return hashlib.sha256(diff.encode("utf-8")).hexdigest()

    def _compute_scope(
        self,
        workdir: Path,
        draft: TaskDraft,
        result: SolveResult,
        *,
        warn_on_mismatch: bool = True,
    ) -> tuple[bool, tuple[str, ...]]:
        """Compute ``scope_ok``/``changed_paths`` for real, from git — not the solver's say-so.

        ``changed_paths`` is the literal, rename-disabled path union between
        ``base_commit`` and ``result_commit`` in the workdir: the ground truth
        of what actually landed. The solver's
        own ``SolveResult.changed_paths`` is used only as a cross-check; a
        mismatch is warned (never silently trusted over git — a solver could be
        wrong or lying about its own diff). ``scope_ok`` requires every changed
        path to be covered by ``allowed_paths`` when that list is nonempty.
        Public packets additionally reject every change covered by their frozen
        ``immutable_paths``. Coverage uses ``_path_covered_by_allowed``, mirroring
        the private policy's directory-prefix-vs-exact-match rule.
        """
        packet = _public_packet(draft)
        if packet is not None:
            from .outcomes_support import public_result_scope
            scope_ok, changed_paths = public_result_scope(
                packet, workdir, result.result_commit,
            )
        else:
            diff_out = _run_git(
                ["diff", "--no-ext-diff", "--no-textconv",
                 "--name-only", "--no-renames", "-z",
                 draft.base_commit, result.result_commit, "--"], cwd=workdir,
            )
            changed_paths = _nul_git_paths(diff_out)
            allowed = tuple(draft.allowed_paths)
            scope_ok = ((not allowed)
                        or all(_path_covered_by_allowed(p, allowed) for p in changed_paths))
        reported = set(result.changed_paths)
        actual = set(changed_paths)
        if warn_on_mismatch and reported != actual:
            warnings.warn(
                "solve()-reported changed_paths "
                f"{sorted(reported)} does not match git diff {sorted(actual)}; "
                "using git diff as ground truth for scope_ok",
                stacklevel=2,
            )
        return scope_ok, changed_paths

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------

    def _emit_progress_heartbeat(
        self,
        lease: TaskLease,
        draft: TaskDraft,
        *,
        state: str,
        sleep: Callable[[float], None] | None = None,
    ) -> bool:
        """Emit one informational ``renew=False`` event without risking the lease.

        Returns ``True`` when the gateway accepted the event. A transient
        gateway status (429/500/502/503/504) or transport error gets exactly
        one short retry; a second transient failure is logged at WARNING and
        swallowed so a passing solve still verifies and completes. Explicit
        lease-dead/auth refusals (409/404/410/401/403) and every other error
        propagate unchanged: a dead lease must still fail closed. A raw
        ``httpx.HTTPStatusError`` is a status answer, not a transport error,
        so it is classified by the same allowlist instead of being swallowed
        as an ``HTTPError``. Lease renewal (``renew=True``) is untouched —
        the heartbeat thread owns it.
        """
        sleep_fn = time.sleep if sleep is None else sleep
        event = TaskEvent(
            lease_id=lease.lease_id,
            state=state,
            occurred_at=lease.now,
            error_category=None,
        )
        for attempt in range(2):
            try:
                self.client.heartbeat_task(
                    draft.task_id,
                    self.config.runner_id,
                    lease.lease_id,
                    renew=False,
                    event=event,
                )
                return True
            except HTTPStatusError as exc:
                # An injected transport may surface the raw status error
                # instead of the client's OrmasGatewayError. It is still an
                # explicit gateway answer: only the transient allowlist is
                # retried/swallowed; 409/404/410/401/403 fail closed.
                if exc.response.status_code not in _PROGRESS_HEARTBEAT_TRANSIENT_STATUSES:
                    raise
                if attempt == 0:
                    sleep_fn(_PROGRESS_HEARTBEAT_RETRY_DELAY_S)
                    continue
                _LOGGER.warning(
                    "progress heartbeat %s for task %s failed after retry: "
                    "gateway %s: %s",
                    state, draft.task_id, exc.response.status_code, exc,
                )
            except OrmasGatewayError as exc:
                if exc.status_code not in _PROGRESS_HEARTBEAT_TRANSIENT_STATUSES:
                    raise
                if attempt == 0:
                    sleep_fn(_PROGRESS_HEARTBEAT_RETRY_DELAY_S)
                    continue
                _LOGGER.warning(
                    "progress heartbeat %s for task %s failed after retry: "
                    "gateway %s [%s]: %s",
                    state, draft.task_id, exc.status_code, exc.error_type, exc.message,
                )
            except (RequestError, OSError) as exc:
                # Transport-only errors (connect/read timeouts, resets, DNS)
                # never carry a gateway lease verdict, so they are transient.
                if attempt == 0:
                    sleep_fn(_PROGRESS_HEARTBEAT_RETRY_DELAY_S)
                    continue
                _LOGGER.warning(
                    "progress heartbeat %s for task %s failed after retry: %s",
                    state, draft.task_id, exc,
                )
        return False

    def _stop_heartbeat(self, stop, heartbeat, state) -> None:
        # A delayed 409 belongs only to this lease. Retire its state before
        # the next run can clear and reuse the shared cancellation event.
        with self._heartbeat_lock:
            state["retired"] = 1
        stop.set()
        heartbeat.join(timeout=5.0)

    def _heartbeat_loop(
        self, task_id: str, lease: TaskLease, stop: threading.Event, state: dict[str, int],
    ) -> None:
        """Renew the lease on a fixed cadence until told to stop or the lease is lost.

        Runs for as long as the lease is held by the caller — the caller (see
        :meth:`_run_leased_task`) only signals ``stop`` once the completion has
        been resolved, not merely once ``solve_fn`` returns. This prevents the
        lease from going unrenewed during publish, verify, and completion.

        A transient renewal failure is logged at WARNING (with the gateway's
        HTTP status and message when it is an :class:`OrmasGatewayError`) and
        the loop CONTINUES — the previous behaviour (``except Exception:
        return``) is why that renewal count was zero even on a working
        network: the thread died silently on the very first failure. A missed
        renewal also erodes the live lease, so the FIRST failure is retried
        immediately, recovering the tick it just cost rather than waiting out a
        full new cadence on top of it. A second consecutive failure falls back
        to the gateway's cadence: a refused connection fails in milliseconds, so
        retrying every failure immediately would spin this thread against a dead
        gateway. The normal cadence resumes as soon as a renewal succeeds. Only a confirmed ``lease_lost`` (409) stops
        the loop outright: the lease is provably gone, so nothing is left to
        renew, and ``self.cancelled`` is set so a cooperative ``solve_fn`` can
        notice and stop early. ``state["renewals"]`` counts successful
        renewals for the run summary. ``KeyboardInterrupt`` is a
        ``BaseException``, not caught here, and propagates.
        """
        interval = max(1.0, self.config.heartbeat_interval_s)
        wait_s = interval
        # One immediate retry recovers the tick a failure just cost the lease.
        # A SECOND consecutive failure falls back to the gateway's cadence: with
        # no floor at all, a refused connection (which fails in milliseconds)
        # would turn this thread into a spin loop against a dead gateway.
        consecutive_failures = 0
        while not stop.wait(wait_s):
            try:
                self.client.heartbeat_task(
                    task_id, self.config.runner_id, lease.lease_id, renew=True,
                )
            except OrmasGatewayError as exc:
                if self._gateway_conflict(exc, "lease_lost"):
                    _LOGGER.warning(
                        "lease lost for task %s: gateway %s [%s]: %s",
                        task_id, exc.status_code, exc.error_type, exc.message,
                    )
                    with self._heartbeat_lock:
                        if not state.get("retired"):
                            self.cancelled.set()
                    return
                _LOGGER.warning(
                    "heartbeat renewal failed for task %s: gateway %s [%s]: %s",
                    task_id, exc.status_code, exc.error_type, exc.message,
                )
                consecutive_failures += 1
                wait_s = 0.0 if consecutive_failures == 1 else interval
                continue
            except Exception as exc:  # noqa: BLE001 - transport error; keep renewing
                _LOGGER.warning("heartbeat renewal failed for task %s: %s", task_id, exc)
                consecutive_failures += 1
                wait_s = 0.0 if consecutive_failures == 1 else interval
                continue
            state["renewals"] = state.get("renewals", 0) + 1
            consecutive_failures = 0
            wait_s = interval

    # ------------------------------------------------------------------
    # The loop
    # ------------------------------------------------------------------

    def run_once(self) -> bool:
        """Claim one task if available, solve+verify it, and complete.

        ``False`` when idle. For an ordinary task (no public packet), once a
        lease is held nothing that goes wrong afterwards — a raising
        ``solve_fn`` or ``settle_fn``, a git failure in clone/publish, a
        verify/publish crash — escapes: the failure is reported to the gateway
        as a failed terminal so the lease completes instead of silently
        expiring server-side, and the call returns ``True``.

        A public (bounded-packet) task is journalled. A failure after its
        artifact is saved — including a raising ``settle_fn`` — sends no
        completion: the artifact is retained for exact recovery and the call
        returns ``False``. Every later call resolves that retained work before
        claiming and raises (claiming nothing) until it can complete, for
        example once the hook returns a valid price. ``RecoveryRequired``,
        claim failures and ``KeyboardInterrupt`` propagate.
        """
        self._claim_error = None
        namespace = getattr(self.client, 'base_url', None)
        if namespace and self.config.runner_id:
            store = PublicRecovery(self.config.workdir_root, namespace, self.config.runner_id)
            with store.lock():
                self._public_recovery = store
                try:
                    return self._run_once_locked()
                finally:
                    self._public_recovery = None
        return self._run_once_locked()

    def _claim_task(self) -> tuple[TaskLease, TaskDraft] | None:
        if self.config.offer_window:
            try:
                return self._claim_offer_window()
            except _ClaimIdentityError as exc:
                raise RecoveryRequired("lease award task identity mismatch") from exc
        offer_fn = self.config.offer_fn
        if offer_fn is not None and not self._queue_unsupported:
            try:
                queue = self.client.list_queue(self.config.runner_id)
            except OrmasGatewayError as exc:
                if exc.status_code != 404 or exc.error_type is not None:
                    raise
                self._queue_unsupported = True
            else:
                offers = []
                for entry in queue.get("jobs", []):
                    offer = offer_fn(entry)
                    if offer is not None:
                        offers.append(offer)
                return self.client.claim_task(self.config.runner_id, offers=offers)
        return self.client.claim_task(self.config.runner_id, ask_usd=self.config.ask_usd)

    def _offer_state(self, *, allow_pending: bool = False) -> dict[str, Any]:
        """Load the offer journal.

        Unsafe, corrupt, and identity-mismatched records always refuse.
        A non-None ``pending`` intent refuses unless the caller is the
        recovery path (``allow_pending=True``), which reads it before offering.
        """
        store = self._public_recovery
        if store is None:
            raise RecoveryRequired("offer recovery requires gateway and runner identity")
        path = store.root / "offers.json"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {"gateway": store.namespace, "runner_id": store.runner_id,
                    "bids": {}, "current": {}, "pending": None}
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as source:
                metadata = os.fstat(source.fileno())
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
                        or metadata.st_uid != os.getuid()):
                    raise RecoveryRequired("offer recovery record is unsafe")
                state = json.load(source)
            if (state["gateway"] != store.namespace or state["runner_id"] != store.runner_id
                    or not isinstance(state["bids"], dict) or not isinstance(state["current"], dict)):
                raise RecoveryRequired("offer recovery identity mismatch")
            for bid_id, bid in state["bids"].items():
                if not isinstance(bid_id, str) or not bid_id:
                    raise ValueError("invalid bid identity")
                _validate_window_offer(bid["terms"])
            for job_id, bid_id in state["current"].items():
                if state["bids"][bid_id]["terms"]["job_id"] != job_id:
                    raise ValueError("invalid bid job identity")
            refused = state.get("refused_leases", [])
            if (not isinstance(refused, list) or any(
                    not isinstance(record, dict) or set(record) != {"job_id", "lease_id", "bid_id"}
                    or not all(isinstance(record[key], str) and record[key]
                               for key in ("job_id", "lease_id"))
                    or (record["bid_id"] is not None and (
                        not isinstance(record["bid_id"], str) or not record["bid_id"]))
                    for record in refused)):
                raise ValueError("invalid refused lease identity")
            if state["pending"] is not None:
                if not allow_pending:
                    raise RecoveryRequired(_PENDING_OFFER_FENCE)
                _validate_window_offer(state["pending"])
            return state
        except (ValueError, KeyError, TypeError):
            raise RecoveryRequired("offer recovery record is corrupt") from None

    def _refuse_pending_offer(self, cause: BaseException | None = None) -> None:
        """Keep the pending intent and stop this poll. The POST is not replayed."""
        raise RecoveryRequired(_PENDING_OFFER_FENCE) from cause

    def _recover_pending_offer(self, state: dict[str, Any]) -> set[str]:
        """One own-offer read for a lost POST. Returns jobs that must not be re-offered."""
        intent = state.get("pending")
        if intent is None:
            return set()
        job_id = intent["job_id"]
        try:
            response = self.client.get_offer_for_job(self.config.runner_id, job_id)
        except OrmasGatewayError as exc:
            if ((exc.status_code is not None and exc.status_code >= 500)
                    or (exc.status_code == 404 and exc.error_type is None)):
                self._refuse_pending_offer(exc)
            raise
        except (HTTPError, OSError, TimeoutError, RuntimeError, ValueError) as exc:
            self._refuse_pending_offer(exc)
        if (not isinstance(response, Mapping) or response.get("job_id") != job_id
                or type(response.get("window_closed")) is not bool or "bid" not in response):
            self._refuse_pending_offer()
        bid = response["bid"]
        if bid is not None and (
                not isinstance(bid, Mapping)
                or not isinstance(bid.get("bid_id"), str) or not bid["bid_id"]
                or not isinstance(bid.get("status"), str)
                or bid["status"] not in _OFFER_BID_STATUSES):
            self._refuse_pending_offer()
        terminal = (
            isinstance(bid, Mapping)
            and bid.get("status") in _TERMINAL_OFFER_STATUSES
            and (bid.get("terms") != intent or bid.get("bid_id") in state["bids"])
        )
        if bid is None or terminal:
            if response["window_closed"] is not True:
                self._refuse_pending_offer()
            _LOGGER.warning(
                "pending offer for job %s closed without an adoptable bid", job_id)
            state["pending"] = None
            self._save_offers(state)
            return {job_id}
        bid_id, status = bid["bid_id"], bid["status"]
        award_id = bid.get("award_id")
        if (bid_id in state["bids"] or bid.get("terms") != intent
                or (status == "awarded" and (
                    not isinstance(award_id, str) or not award_id))):
            self._refuse_pending_offer()
        record = {
            "terms": dict(intent),
            "status": status,
            "window_closes_at": bid.get("window_closes_at"),
        }
        if status == "awarded":
            record["award_id"] = award_id
        self._note_reopenable_bid(record, bid)
        state["bids"][bid_id] = record
        state["current"][job_id] = bid_id
        state["pending"] = None
        self._save_offers(state)
        return {job_id}

    def _save_offers(self, state: dict[str, Any]) -> None:
        self._save_journal("offers", state)

    def _sync_offer_refusals(self, state: dict[str, Any]) -> None:
        refused = state.setdefault("refused_leases", [])
        dirty = False
        for job_id, lease_id, bid_id in self._refused_offer_leases:
            if not all(isinstance(value, str) and value for value in (job_id, lease_id, bid_id)):
                continue
            record = {"job_id": job_id, "lease_id": lease_id, "bid_id": bid_id}
            if record not in refused:
                refused.append(record)
                dirty = True
        if dirty:
            self._save_offers(state)

    def _save_rounds(self, state: dict[str, Any]) -> None:
        self._save_journal("rounds", state)

    def _save_journal(self, kind: str, state: dict[str, Any]) -> None:
        root = self._public_recovery.root
        raw = json.dumps(state, allow_nan=False, separators=(",", ":")).encode()
        fd, name = tempfile.mkstemp(prefix=kind + "-", dir=root)
        try:
            with os.fdopen(fd, "wb") as target:
                target.write(raw)
                target.flush()
                os.fsync(target.fileno())
            os.replace(name, root / (kind + ".json"))
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    @staticmethod
    def _note_reopenable_bid(record, response):
        # A losing bid can still win if the first winner lapses. Keep only
        # explicit evidence from the latest own-bid read, including on restart.
        if response["status"] == "not_awarded" and response.get("offer_final") is False:
            record["offer_final"] = False
        else:
            record.pop("offer_final", None)

    @staticmethod
    def _gateway_conflict(exc: OrmasGatewayError, message: str) -> bool:
        """Match an exact 409 code, including the gateway's conflict_error envelope."""
        return (exc.status_code == 409
                and (exc.error_type == message
                     or (exc.error_type == "conflict_error" and exc.message == message)))

    def _read_bid(self, state: dict[str, Any], bid_id: str, *,
                  queue_award: Mapping[str, Any] | None = None) -> dict[str, Any]:
        bid = state["bids"].get(bid_id)
        if bid is None:
            raise RecoveryRequired("unknown own award bid")
        if bid.get("legacy"):
            return bid
        response = self.client.get_offer(bid_id)
        status, award = response.get("status"), response.get("award_id")
        if (response.get("bid_id") != bid_id or status not in
                {"open", "awarded", "not_awarded", "withdrawn", "replaced", "no_capacity",
                 "acceptance_capacity", "award_lapsed"}
                or (status == "awarded" and (not isinstance(award, str) or not award))
                # A later award requires a new bid. Even matching queue and
                # own-bid responses cannot reopen this terminal bid ID.
                or (bid["status"] == "award_lapsed" and status != "award_lapsed")
                or (bid["status"] == "awarded" and status != "award_lapsed" and (
                    status != "awarded" or bid.get("award_id") != award))):
            raise RecoveryRequired("invalid own bid status or award identity")
        if queue_award is not None and status == "award_lapsed":
            # The gateway may expire an award between the queue and own-bid
            # reads. Check the saved identity before overwriting its status.
            job_id = bid["terms"]["job_id"]
            listed = queue_award.get("award_id")
            reopenable = bid["status"] == "not_awarded" and bid.get("offer_final") is False
            if (response.get("offer_final") is not True
                    or queue_award.get("awarded_to_you") is not True
                    or not isinstance(listed, str) or not listed.strip()
                    or queue_award["job_id"] != job_id or state["current"].get(job_id) != bid_id
                    or (not reopenable and bid["status"] not in {"open", "awarded", "award_lapsed"})
                    or ((bid["status"] == "awarded" or bid.get("award_id") is not None)
                        and bid.get("award_id") != listed)
                    or award not in (None, listed)
                    or response.get("job_id", job_id) != job_id
                    or response.get("runner_id", state["runner_id"]) != state["runner_id"]
                    or response.get("gateway", state["gateway"]) != state["gateway"]):
                raise RecoveryRequired("queue award bid identity mismatch")
            # The own-bid payload may omit the award ID after expiry.
            # Preserve the identity we just checked against the queue.
            award = listed
        elif status == "award_lapsed" and bid.get("award_id") is not None:
            # A later ordinary refresh must not discard or replace it either.
            if award not in (None, bid["award_id"]):
                raise RecoveryRequired("invalid own bid status or award identity")
            award = bid["award_id"]
        bid["status"] = status
        bid["award_id"] = award
        self._note_reopenable_bid(bid, response)
        self._save_offers(state)
        return bid

    def _check_offer_lease(self, state, claimed, legacy_offers=(), skipped_jobs=()):
        if claimed is None:
            return None
        lease, draft = claimed
        identity = (lease.task_id, lease.lease_id, lease.bid_id)
        if lease.task_id in skipped_jobs:
            self._refused_offer_leases.add(identity)
        self._sync_offer_refusals(state)
        refusal = {"job_id": lease.task_id, "lease_id": lease.lease_id, "bid_id": lease.bid_id}
        if identity in self._refused_offer_leases or refusal in state["refused_leases"]:
            exc = RecoveryRequired("queue award bid identity mismatch")
            self._claim_error = exc
            raise exc
        if getattr(draft, "graded_round_kind", None) == "revision":
            # Only a child named by this miner's own agree reply. Any other
            # revision lease meets the checks below, as on origin/main.
            record = self._revision_record(lease)
            if record is not None:
                return self._check_revision_lease(state, claimed, record)
        bid = state["bids"].get(lease.bid_id)
        legacy = False
        if bid is None:
            terms = next((offer for offer in legacy_offers if offer["job_id"] == lease.task_id), None)
            if terms is None:
                raise RecoveryRequired("lease has unknown own award bid")
            bid = {"terms": terms, "status": "awarded", "legacy": True}
            legacy = True
        else:
            bid = self._read_bid(state, lease.bid_id)
        terms = bid["terms"]
        if (bid["status"] != "awarded" or lease.task_id != terms["job_id"]
                or draft.task_id != terms["job_id"] or draft.runner_id != self.config.runner_id
                or self._frozen_terms_differ(lease, terms)):
            raise RecoveryRequired("lease award bid identity or frozen terms mismatch")
        if legacy:
            if not isinstance(lease.bid_id, str) or not lease.bid_id:
                raise RecoveryRequired("legacy offer lease has no bid identity")
            state["bids"][lease.bid_id] = bid
            state["current"][lease.task_id] = lease.bid_id
            self._save_offers(state)
        return claimed

    @staticmethod
    def _frozen_terms_differ(lease, terms) -> bool:
        return (lease.offer_kind != terms["kind"]
                or lease.outcome_price_usd != float(terms.get("price_usd", terms.get("limit_usd")))
                or lease.estimate_usd != (float(terms["estimate_usd"]) if terms["kind"] == "limit" else None)
                or lease.limit_usd != (float(terms["limit_usd"]) if terms["kind"] == "limit" else None))

    def _check_revision_lease(self, state, claimed, record):
        """A recorded revision child: the parent's bid, terms and original job."""
        lease, draft = claimed
        if (draft.task_id != lease.task_id or draft.runner_id != self.config.runner_id
                or draft.graded_parent_job_id != record["origin"]):
            raise RecoveryRequired("lease award bid identity or frozen terms mismatch")
        if record["bid_id"] is not None:
            bid = self._read_bid(state, record["bid_id"])
            if (lease.bid_id != record["bid_id"] or bid["status"] != "awarded"
                    or bid["terms"]["job_id"] != record["origin"]
                    or self._frozen_terms_differ(lease, bid["terms"])):
                raise RecoveryRequired("lease award bid identity or frozen terms mismatch")
        elif lease.bid_id is not None:
            # The parent was leased outside this journal. Only a legacy claim's
            # bid has no frozen window terms to keep; a lost award is recovery.
            if self.client.get_offer(lease.bid_id).get("status") != "legacy":
                raise RecoveryRequired("unknown own award bid")
            terms = {"job_id": record["origin"], "kind": lease.offer_kind}
            if lease.offer_kind == "limit":
                terms.update(estimate_usd=lease.estimate_usd, limit_usd=lease.limit_usd)
            else:
                terms["price_usd"] = lease.outcome_price_usd
            try:
                _validate_window_offer(terms)
            except ValueError:
                raise RecoveryRequired("lease award bid identity or frozen terms mismatch") from None
            state["bids"].setdefault(lease.bid_id, {"terms": terms, "status": "awarded", "legacy": True})
            state["current"].setdefault(record["origin"], lease.bid_id)
            self._save_offers(state)
            self._update_revision(record["child_job_id"], bid_id=lease.bid_id)
        # Without a bid the lease carries no award and no offer terms
        # (runner_api.py:_draft_and_lease): a legacy parent's child.
        return claimed

    def _claim_offer_window(self) -> tuple[TaskLease, TaskDraft] | None:
        state = self._offer_state(allow_pending=True)
        # Reconcile a lost POST before any queue read, and never resubmit it here.
        recovered_jobs = self._recover_pending_offer(state)
        self._sync_offer_refusals(state)
        if self._queue_unsupported:
            if state["bids"]:
                raise RecoveryRequired("own offer bids require gateway queue support")
            return self.client.claim_task(self.config.runner_id, ask_usd=self.config.ask_usd)
        try:
            queue = self.client.list_queue(self.config.runner_id)
        except OrmasGatewayError as exc:
            if exc.status_code != 404 or exc.error_type is not None:
                raise
            if state["bids"]:
                raise RecoveryRequired("own offer bids require gateway queue support") from exc
            self._queue_unsupported = True
            return self.client.claim_task(self.config.runner_id, ask_usd=self.config.ask_usd)
        missing_pricing = self.config.offer_fn is None and not _positive_usd(self.config.ask_usd)
        legacy_offers = []
        skipped_jobs = set()
        rounds = self._rounds_state()
        children = {r["child_job_id"] for r in rounds["revisions"]} if rounds is not None else set()
        for entry in queue.get("jobs", []):
            job_id = entry["job_id"]
            if job_id in children:
                # An agreed revision child is never priced. It is claimed by
                # job id, and its lease is checked against its record.
                continue
            # The intent resolved above is not priced or posted again this poll.
            # An award already on the queue still has to match the saved bid.
            if job_id in recovered_jobs and not entry.get("awarded_to_you"):
                continue
            bid_id = state["current"].get(job_id)
            bid = state["bids"].get(bid_id)
            if entry.get("awarded_to_you"):
                awarded = self._read_bid(state, entry.get("bid_id"), queue_award=entry)
                if awarded["status"] == "award_lapsed" and not awarded.get("legacy"):
                    # Keep the empty-offer claim for other jobs, but neither
                    # reprice nor accept a lease for this one during this poll.
                    recovered_jobs.add(job_id)
                    skipped_jobs.add(job_id)
                    continue
                if (awarded["status"] != "awarded" or awarded.get("award_id") != entry.get("award_id")):
                    raise RecoveryRequired("queue award bid identity mismatch")
                if awarded["terms"]["job_id"] != job_id:
                    # Only a revision child carries another job's award
                    # (outcomes_jobs.py: it inherits the parent's). One this
                    # journal does not name is left unclaimed and unpriced.
                    skipped_jobs.add(job_id)
                    _LOGGER.debug("queue job %s carries an unrecorded inherited award", job_id)
                continue
            if bid is not None and not bid.get("legacy"):
                bid = self._read_bid(state, bid_id)
                if bid["status"] == "awarded":
                    continue
            if self.config.offer_fn is not None:
                offer = self.config.offer_fn(entry)
            else:
                if missing_pricing:
                    continue
                offer = {"job_id": job_id, "kind": "firm", "price_usd": self.config.ask_usd}
            if offer is None:
                if bid is not None and not bid.get("legacy") and bid["status"] == "open":
                    try:
                        response = self.client.withdraw_offer(bid_id)
                    except OrmasGatewayError as exc:
                        if not self._gateway_conflict(exc, "not_open"):
                            raise
                        self._read_bid(state, bid_id)
                    else:
                        if response != {"bid_id": bid_id, "status": "withdrawn"}:
                            raise RecoveryRequired("invalid own bid withdrawal")
                        bid["status"] = "withdrawn"
                        self._save_offers(state)
                continue
            _validate_window_offer(offer)
            if offer["job_id"] != job_id:
                raise ValueError("offer job_id must match its queue entry")
            offer = dict(offer)
            if (bid is not None and not bid.get("legacy") and bid["terms"] == offer
                    and bid["status"] == "open"):
                continue
            # Save the intent before the single POST. A lost response is read
            # back with get_offer_for_job on the next poll; recovery does not
            # resubmit it. The bid-id route cannot do this — it needs the id.
            state["pending"] = offer
            self._save_offers(state)
            try:
                response = self.client.submit_offer(self.config.runner_id, offer)
            except OrmasGatewayError as exc:
                if exc.status_code is None or exc.status_code >= 500:
                    raise  # The gateway may have recorded the POST.
                state["pending"] = None
                self._save_offers(state)
                if self._gateway_conflict(exc, "not_offering") and (bid is None or bid.get("legacy")):
                    legacy_offers.append(offer)
                    continue
                if self._gateway_conflict(exc, "window_closed"):
                    if bid is not None:
                        self._read_bid(state, bid_id)
                    continue
                raise
            new_id, closes = response.get("bid_id"), response.get("window_closes_at")
            if (not isinstance(new_id, str) or not new_id or new_id in state["bids"]
                    or not isinstance(closes, str) or not closes):
                raise RecoveryRequired("offer response has no new bid identity or window_closes_at")
            state["pending"] = None
            state["bids"][new_id] = {"terms": offer, "status": "open", "window_closes_at": closes}
            state["current"][job_id] = new_id
            self._save_offers(state)
        if missing_pricing and not state["bids"]:
            raise ValueError("offer-window pricing requires a positive ask_usd or offer_fn")
        # An own award can be absent from the queue page; recover its frozen
        # terms through an empty-offer claim before requiring fresh pricing.
        claimed = self.client.claim_task(self.config.runner_id, offers=[])
        if claimed is not None:
            return self._check_offer_lease(state, claimed, skipped_jobs=skipped_jobs)
        if missing_pricing:
            raise ValueError("offer-window pricing requires a positive ask_usd or offer_fn")
        if legacy_offers:
            claimed = self.client.claim_task(self.config.runner_id, offers=legacy_offers)
            return self._check_offer_lease(state, claimed, legacy_offers, skipped_jobs)
        return None

    def _poll_graded_rounds(self) -> bool:
        """Answer pending requests; return whether a revision was agreed.

        Reading this optional exchange is best effort so older gateways and
        miners outside Graded admission can still claim ordinary work. A failed
        read grants no consent. Replies use the gateway's persisted status for
        replay safety; every non-pending row is left alone. Each reply is sent
        once; what its reply names is journalled after it arrives.
        """
        try:
            requests = self.client.list_graded_rounds(self.config.runner_id)
        except OrmasGatewayError as exc:
            if exc.status_code in {401, 403}:
                raise
            _LOGGER.debug("Graded inbox read failed: %s", exc.error_type)
            return False
        except Exception as exc:  # optional read; includes transport/schema failures
            _LOGGER.debug("Graded inbox read failed: %s", type(exc).__name__)
            return False
        self._graded_rounds_in_use = True
        journalled = self._public_recovery is not None
        rounds = offers = None
        if journalled and any(r.get("status") == "pending" for r in requests):
            rounds = self._rounds_state()
            if self.config.offer_window:
                try:
                    offers = self._offer_state(allow_pending=True)
                except RecoveryRequired as exc:
                    _LOGGER.warning("Graded requests left pending: %s", exc)
                    return False
        agreed = False
        for request in requests:
            if request.get("status") != "pending":
                continue
            kind = request.get("kind")
            if kind == "revision":
                # The gateway refuses every reply, agree or decline, once the
                # acceptance window has closed; posting then only earns a 409.
                try:
                    closes = datetime.fromisoformat(request["window_closes_at"].replace("Z", "+00:00"))
                    if closes.tzinfo is None or datetime.now(timezone.utc) >= closes:
                        continue
                except (KeyError, TypeError, ValueError, AttributeError):
                    continue
                eligible = False
                try:
                    index, allowance = request["revision_index"], request["revision_allowance"]
                    deadline = datetime.fromisoformat(
                        request["revision_delivery_deadline"].replace("Z", "+00:00"))
                    # The gateway numbers revisions from 1 (count + 1).
                    eligible = (
                        type(index) is int and type(allowance) is int
                        and 1 <= index <= allowance and deadline.tzinfo is not None
                        and datetime.now(timezone.utc) < deadline
                    )
                except (KeyError, TypeError, ValueError, AttributeError):
                    pass  # Incomplete timing/allowance never grants consent.
                # With the round journal disabled an agreed child could be
                # claimed by nothing, so the request is declined.
                eligible = eligible and (not journalled or rounds is not None)
                decision = "revision_agree" if eligible else "revision_decline"
            elif kind == "change_order":
                if self.config.change_order_terms is not None:
                    response = self._graded_round_reply(
                        self.client.submit_change_order_quote,
                        self.config.runner_id, request["job_id"],
                        client_request_id=request["request_id"],
                        contract_digest=request["amended_contract_digest"],
                        terms=self.config.change_order_terms,
                    )
                    if response is not None and offers is not None:
                        self._journal_quote(offers, request, response)
                    continue
                decision = "change_order_decline"
            else:
                continue
            response = self._graded_round_reply(
                self.client.answer_graded_round,
                self.config.runner_id, request["request_id"], job_id=request["job_id"],
                decision=decision, contract_digest=request["contract_digest"],
            )
            if response is not None and decision == "revision_agree":
                agreed = True
                if rounds is not None:
                    self._journal_revision(rounds, offers, request, response)
        return agreed

    def _graded_round_reply(self, send, *args, **kwargs) -> dict[str, Any] | None:
        """Send one reply; return its body, or ``None`` when no reply arrived.

        A refused or failed reply never stops ordinary claiming and is not
        sent again by this pass.
        """
        try:
            response = send(*args, **kwargs)
            return dict(response) if isinstance(response, Mapping) else {}
        except OrmasGatewayError as exc:
            if exc.status_code in {401, 403}:
                raise
            _LOGGER.debug("Graded round reply refused: %s", exc.error_type)
        except Exception as exc:  # transport/schema failure; the next pass reads status again
            _LOGGER.debug("Graded round reply failed: %s", type(exc).__name__)
        return None

    def _journal_quote(self, offers, request, response) -> None:
        """Window mode: the quote reply's own bid, so its award's lease is known."""
        bid_id, child = response.get("bid_id"), response.get("job_id")
        closes = response.get("window_closes_at")
        if (not isinstance(bid_id, str) or not bid_id or bid_id in offers["bids"]
                or not isinstance(child, str) or not child or child == request.get("job_id")
                or child in offers["current"] or not isinstance(closes, str) or not closes):
            _LOGGER.warning("quote %s reply has no new bid identity", request.get("request_id"))
            return
        offers["bids"][bid_id] = {"terms": {"job_id": child, **self.config.change_order_terms},
                                  "status": "open", "window_closes_at": closes}
        offers["current"][child] = bid_id
        try:
            self._save_offers(offers)
        except OSError as exc:
            offers["bids"].pop(bid_id)
            offers["current"].pop(child)
            _LOGGER.warning("quote %s bid not journalled: %s", request.get("request_id"), exc)

    # ------------------------------------------------------------------
    # Graded round journal: revision children this miner agreed to
    # ------------------------------------------------------------------

    def _rounds_state(self) -> dict[str, Any] | None:
        """Read ``rounds.json``; ``None`` when it is disabled for this process.

        The round journal holds one record per agreed revision, keyed by the
        parent's ``(job_id, request_id)``: the child job id from the agree
        reply, the original job and its bid, the agreed delivery deadline and
        whether the child was claimed. A later revision in the same chain finds
        its original job and bid through the record that names its parent as a
        child. Records are never deleted; one whose deadline has passed is no
        longer a claim target.

        A journal that cannot be read or validated is never read as consent:
        this process stops round claiming and round journalling, logs once,
        leaves the file untouched as evidence and declines new revisions.
        Ordinary claiming continues under its own checks.

        Stated limits. A reply is sent once. If an agree or a window-mode
        quote reply is lost, or the journal write after it fails, nothing is
        re-sent and nothing is reconstructed. A revision child in default mode
        is still picked up by an ordinary claim whenever the offer hook offers
        it; otherwise it goes unclaimed and ordinary claiming continues. In
        window mode an unrecorded child listed under its inherited parent award
        is left unpriced and unclaimed. The award of a quote whose reply was
        lost is a lease this miner cannot identify: it is refused as on
        origin/main ("lease has unknown own award bid"), on every pass that is
        served it. Recovery waits for the gateway to name the child in the
        inbox entry.
        """
        store = self._public_recovery
        if store is None or self._rounds_disabled:
            return None
        empty = {"gateway": store.namespace, "runner_id": store.runner_id, "revisions": []}
        try:
            fd = os.open(store.root / "rounds.json", os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return empty
        except OSError as exc:
            return self._disable_rounds("unreadable (%s)" % type(exc).__name__)
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as source:
                metadata = os.fstat(source.fileno())
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
                        or metadata.st_uid != os.getuid()):
                    return self._disable_rounds("unsafe")
                state = json.load(source)
            if (not isinstance(state, dict) or set(state) != _ROUND_JOURNAL_FIELDS
                    or state["gateway"] != store.namespace or state["runner_id"] != store.runner_id
                    or not isinstance(state["revisions"], list)):
                return self._disable_rounds("identity or shape mismatch")
            keys, children = set(), set()
            for record in state["revisions"]:
                _valid_revision_round(record)
                keys.add((record["job_id"], record["request_id"]))
                children.add(record["child_job_id"])
            if not len(keys) == len(children) == len(state["revisions"]):
                return self._disable_rounds("duplicate record")
            return state
        except (OSError, ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            return self._disable_rounds("corrupt (%s)" % type(exc).__name__)

    def _disable_rounds(self, reason: str) -> None:
        self._rounds_disabled = True
        _LOGGER.warning("Graded round journal %s: round claiming disabled for this process;"
                        " the file is left unchanged", reason)
        return None

    def _save_revisions(self, rounds) -> bool:
        try:
            self._save_rounds(rounds)
            return True
        except OSError as exc:
            _LOGGER.warning("Graded round journal not written: %s", exc)
            return False

    def _journal_revision(self, rounds, offers, request, response) -> None:
        """Record the child named in an agree reply, under ``(job_id, request_id)``."""
        job_id, request_id = request.get("job_id"), request.get("request_id")
        # A later revision is requested on the previous child; the gateway
        # still leases it under the original job's bid and names that job.
        previous = next((r for r in rounds["revisions"] if r["child_job_id"] == job_id), None)
        origin = previous["origin"] if previous is not None else job_id
        bid_id = None
        if offers is not None:
            bid_id = previous["bid_id"] if previous is not None else offers["current"].get(origin)
        record = {"job_id": job_id, "request_id": request_id, "kind": "revision", "origin": origin,
                  "bid_id": bid_id, "deadline": request.get("revision_delivery_deadline"),
                  "child_job_id": response.get("child_job_id"), "claimed": False}
        try:
            _valid_revision_round(record)
        except ValueError:
            _LOGGER.warning("agreed revision %s has no child job identity", request_id)
            return
        if any((r["job_id"], r["request_id"]) == (job_id, request_id)
               or r["child_job_id"] == record["child_job_id"] for r in rounds["revisions"]):
            _LOGGER.warning("agreed revision %s is already journalled", request_id)
            return
        rounds["revisions"].append(record)
        if not self._save_revisions(rounds):
            rounds["revisions"].remove(record)

    def _revision_record(self, lease):
        """The journalled agreement that names this lease's job as its child."""
        rounds = self._rounds_state()
        if rounds is None:
            return None
        return next((r for r in rounds["revisions"] if r["child_job_id"] == lease.task_id), None)

    def _update_revision(self, child_job_id, **fields) -> None:
        rounds = self._rounds_state()
        if rounds is None:
            return
        for record in rounds["revisions"]:
            if record["child_job_id"] == child_job_id:
                record.update(fields)
                self._save_revisions(rounds)
                return

    def _claim_agreed_revision(self) -> tuple[TaskLease, TaskDraft] | None:
        """Claim an agreed child by job id, whatever ordinary pricing decides.

        A refused or failed targeted claim (anything but 401/403) is logged
        and left for a later pass; it never stops the ordinary claim.
        """
        rounds = self._rounds_state()
        if rounds is None:
            return None
        now = datetime.now(timezone.utc)
        for record in rounds["revisions"]:
            # The gateway closes a revision child at its agreed delivery deadline.
            if record["claimed"] or _deadline_passed(record["deadline"], now):
                continue
            child, state, offers = record["child_job_id"], None, None
            if self.config.offer_window:
                state = self._offer_state(allow_pending=True)
                bid = state["bids"].get(record["bid_id"]) if record["bid_id"] is not None else None
                if bid is not None:
                    # The offer only puts the parent's frozen terms on the
                    # lease; the gateway leases a revision at the parent's price.
                    offers = [{**bid["terms"], "job_id": child}]
            try:
                if offers is not None:
                    claimed = self.client.claim_task(self.config.runner_id, offers=offers, job_id=child)
                else:
                    claimed = self.client.claim_task(
                        self.config.runner_id, ask_usd=self.config.ask_usd, job_id=child)
            except OrmasGatewayError as exc:
                if exc.status_code in {401, 403}:
                    raise
                _LOGGER.warning("agreed revision %s claim refused: %s", child, exc.error_type)
                continue
            except Exception as exc:  # noqa: BLE001 - transport/schema; a later pass retries
                _LOGGER.warning("agreed revision %s claim failed: %s", child, type(exc).__name__)
                continue
            if claimed is None:
                continue
            return self._check_offer_lease(state, claimed) if state is not None else claimed
        return None

    def _note_round_lease(self, claimed) -> None:
        lease, draft = claimed
        if self._public_recovery is None or getattr(draft, "graded_round_kind", None) != "revision":
            return
        record = self._revision_record(lease)
        if record is not None and not record["claimed"]:
            self._update_revision(lease.task_id, claimed=True)

    def _run_once_locked(self) -> bool:
        store = self._public_recovery
        if store is not None and (pending := store.pending()) is not None:
            return self._recover_public(pending)
        try:
            claimed = self._claim_agreed_revision()
            if claimed is None:
                claimed = self._claim_task()
        except (OrmasGatewayError, HTTPError, OSError) as exc:
            self._claim_error = exc
            raise
        if claimed is None and self._poll_graded_rounds():
            # The agreed child is queued for this runner alone at the parent's
            # terms; an empty-offer claim never leases a queued job.
            try:
                claimed = (self._claim_agreed_revision() if store is not None
                           else self._claim_task())
            except (OrmasGatewayError, HTTPError, OSError) as exc:
                self._claim_error = exc
                raise
        if claimed is None:
            return False
        self._note_round_lease(claimed)
        if claimed[1].work_packet.get("acceptance_level") == "graded":
            self._graded_rounds_in_use = True
        done = self._run_claimed(store, claimed)
        if self._graded_rounds_in_use:
            # Read the inbox only once the leased work is settled, so it can
            # neither delay nor fail that work. An agreed child is claimed on
            # a later pass.
            try:
                self._poll_graded_rounds()
            except Exception as exc:  # noqa: BLE001 - the next pass reads it again
                _LOGGER.debug("Graded inbox after work failed: %s", type(exc).__name__)
        return done

    def _run_claimed(self, store, claimed) -> bool:
        lease, draft = claimed
        lease_task_id = require_task_id(lease.task_id)
        draft_task_id = require_task_id(draft.task_id)
        if lease_task_id != draft_task_id:
            raise ValueError("claim task identity mismatch")
        start = time.monotonic()
        try:
            if _graded_packet(draft) is not None or _public_packet(draft) is not None:
                if store is None:
                    raise RecoveryRequired('public recovery requires gateway identity')
                store.begin(lease, draft)
                try:
                    checkout = contained_workdir(
                        self.config.workdir_root, draft.task_id, field_name="task_id"
                    )
                except ValueError:
                    raise RecoveryRequired("public checkout path is unsafe") from None
                if checkout.exists():
                    raise RecoveryRequired('public checkout has no matching recovery record')
            self._run_leased_task(lease, draft, start)
        except RecoveryRequired as exc:
            if self._resolve_graded_artifact_refusal(lease, draft, exc, start):
                return store.pending() is None
            raise
        except Exception as exc:  # noqa: BLE001 - contained + reported; KeyboardInterrupt propagates
            if self._resolve_graded_artifact_refusal(lease, draft, exc, start):
                return store.pending() is None
            if store is not None and (pending := store.pending()) is not None:
                if pending['stage'] in {'artifact', 'completion'}:
                    # A publication or completion may already have reached the
                    # gateway. Never replace it with a new failure completion.
                    _LOGGER.warning('public task %s retained for exact recovery', draft.task_id)
                    return False
            self._report_lease_failure(lease, draft, exc, start)
        return True

    def _recover_public(self, pending) -> bool:
        """Resolve retained public work before any claim or solver invocation."""
        self.cancelled.clear()
        try:
            task_id = require_task_id(pending['task_id'])
            lease = (TaskLease.from_wire(pending['lease']) if 'lease' in pending else
                     SimpleNamespace(lease_id=pending['lease_id'], task_id=task_id))
            if lease.task_id != task_id:
                raise ValueError("lease task identity mismatch")
            delivery_mode = pending.get('delivery_mode')
            if delivery_mode is not None and (
                not isinstance(delivery_mode, str)
                or delivery_mode not in {'github_branch', 'gateway_artifact'}
            ):
                raise ValueError("invalid delivery_mode")
            draft = SimpleNamespace(task_id=task_id, base_commit=pending['base_commit'],
                                    repo_url=pending['repo_url'],
                                    work_packet=pending.get('work_packet'), repo_credential=None,
                                    delivery_mode=delivery_mode)
        except (AttributeError, KeyError, TypeError, ValueError):
            raise RecoveryRequired('public recovery identity mismatch') from None
        start = time.monotonic()
        last_run = {'task_id': draft.task_id, 'renewals': 0, 'lease_lost': False,
                    'completion_attempts': 0, 'completion_error': None,
                    'settlement': None, 'recovered': True}
        self.last_run = last_run
        # Renew the recovered lease for the whole recovery, as _run_leased_task does.
        stop = threading.Event()
        state: dict[str, int] = {"renewals": 0}
        heartbeat = threading.Thread(
            target=self._heartbeat_loop, args=(draft.task_id, lease, stop, state), daemon=True,
        )
        heartbeat.start()
        try:
            if pending['stage'] == 'claimed':
                # The process died before a bounded artifact was durably captured.
                # Its provider outcome is unknown, so do not call the solver again.
                self._report_lease_failure(lease, draft, RecoveryRequired('public execution interrupted'), start)
                return self._public_recovery.pending() is None
            if pending['stage'] == 'artifact' and draft.work_packet is None:
                _LOGGER.warning('public task %s recovery skipped: legacy artifact record '
                                'has no work_packet; retained as history', draft.task_id)
                self._public_recovery.acknowledge()
                return True
            if pending.get('version') != 2 and not (
                pending.get('version') == 1 and pending['stage'] == 'completion'
            ):
                raise RecoveryRequired(
                    'legacy public recovery lacks frozen publication scope authorization'
                )
            if pending['stage'] == 'artifact':
                graded = _graded_packet(draft) is not None
                try:
                    workdir = contained_workdir(
                        self.config.workdir_root, draft.task_id, field_name="task_id"
                    )
                except ValueError:
                    raise RecoveryRequired('public recovery checkout is missing or unsafe') from None
                if not graded and delivery_mode != 'gateway_artifact' and (workdir.is_symlink() or not workdir.is_dir()):
                    raise RecoveryRequired('public recovery checkout is missing or unsafe')
                try:
                    publish = self._publish_graded if graded else self._publish_public
                    result_ref, result = publish(
                        lease, draft, workdir, SolveResult(**pending['result']),
                        capture=pending['capture'],
                    )
                except Exception as exc:
                    if self._resolve_graded_artifact_refusal(lease, draft, exc, start):
                        return self._public_recovery.pending() is None
                    if (not isinstance(exc, OrmasGatewayError)
                            or not self._gateway_conflict(exc, "lease_lost")):
                        raise
                    self.cancelled.set()
                    last_run['lease_lost'] = True
                    self._acknowledge_public(None, revoked=True)
                    return True
                capture = pending['capture']
                self._freeze_public_completion(lease, result_ref, result, capture, graded=graded)
                pending = self._public_recovery.pending()
            kwargs = self._public_recovery.completion_for_wire(pending)
            terminal_wire = kwargs['terminal']
            capture = _without_legacy_error(kwargs['capture'])
            if (_graded_packet(draft) is not None
                    and terminal_wire.get('verification_state') == 'verified'):
                capture['graded_artifact_digest'] = pending['artifact_sha256']
            try:
                response = self._complete_with_retry(
                    draft.task_id, lease, start, receipt=TaskReceipt.from_wire(kwargs['receipt']),
                    terminal=TaskTerminal.from_wire(terminal_wire),
                    capture=capture,
                    last_run=last_run,
                )
            except OrmasGatewayError as exc:
                if not (_terminal_refusal(exc)
                        and (terminal_wire.get('verification_state') in {'failed', 'aborted'}
                             or (_graded_packet(draft) is not None
                                 and terminal_wire.get('verification_state') == 'publish_failed'))):
                    raise
                # The gateway permanently refused this failure report: log it once
                # and release the retained record instead of replaying it forever.
                _LOGGER.warning(
                    "public failure report for task %s refused by gateway %s [%s]; releasing record",
                    draft.task_id, exc.status_code, exc.error_type,
                )
                self._public_recovery.acknowledge()
                return True
            self._acknowledge_public(response, revoked=last_run["lease_lost"])
            return self._public_recovery.pending() is None
        finally:
            self._stop_heartbeat(stop, heartbeat, state)
            last_run['renewals'] = state.get('renewals', 0)
            if self.cancelled.is_set():
                last_run['lease_lost'] = True

    def _settled_price(self, lease: TaskLease, result: SolveResult, state: str) -> float | None:
        if state != "verified" or getattr(lease, "offer_kind", None) != "limit":
            return None
        limit = getattr(lease, "limit_usd", None)
        if (not isinstance(limit, (int, float)) or isinstance(limit, bool)
                or not math.isfinite(limit) or limit < 0):
            raise ValueError("limit_usd must be a finite, non-negative number")
        price = limit if self.config.settle_fn is None else self.config.settle_fn(lease, result)
        if (not isinstance(price, (int, float)) or isinstance(price, bool)
                or not math.isfinite(price) or price < 0):
            raise ValueError("settle_fn must return a finite, non-negative number")
        return float(min(limit, price))

    def _freeze_public_completion(self, lease, result_ref, result, capture, *, graded=False):
        if not graded and capture.get('scope_ok') is not True and (
            result_ref is not None or result.result_commit
        ):
            raise GitError('publication scope validation failed')
        terminal = TaskTerminal(lease_id=lease.lease_id,
            verification_state=capture['status'], result_ref=None if graded else result_ref,
            settlement_state='unset', rating=None, result_commit='' if graded else result.result_commit,
            settled_price_usd=self._settled_price(lease, result, capture['status']))
        receipt = _build_receipt(lease.lease_id, result)
        if self._public_recovery is not None and self._public_recovery.pending() is not None:
            self._public_recovery.freeze(receipt=receipt, terminal=terminal, capture=capture)
        return receipt, terminal

    def _acknowledge_public(self, response, *, revoked=False):
        if self._public_recovery is None or self._public_recovery.pending() is None:
            return
        # A concurrent heartbeat refusal cannot acknowledge a completion.
        # Settling replies still replay. Every terminal receipt needs validation.
        if response is None and revoked:
            self._public_recovery.acknowledge()
        elif isinstance(response, Mapping) and response.get('status') in {'done', 'failed'}:
            receipt = response.get('receipt')
            if (not isinstance(receipt, Mapping) or not isinstance(receipt.get('receipt_id'), str)
                    or not receipt['receipt_id'].strip()):
                raise RecoveryRequired('public completion response has no receipt acknowledgement')
            if receipt.get('task_id', self.last_run['task_id']) != self.last_run['task_id']:
                raise RecoveryRequired('public completion response identity mismatch')
            self._public_recovery.acknowledge()
        elif (isinstance(response, Mapping) and response.get('status') == 'outcome_unknown'
                and self._public_recovery.pending().get('completion', {}).get('terminal', {}).get('verification_state') == 'aborted'):
            self._public_recovery.acknowledge()
        elif not isinstance(response, Mapping) or response.get('status') != 'settling':
            raise RecoveryRequired('public completion response was not acknowledged')

    def _run_leased_task(self, lease: TaskLease, draft: TaskDraft, start: float) -> None:
        """The claim → complete path for one held lease. Errors propagate to
        :meth:`run_once`, which reports them as a failed terminal, except for
        public work already saved at the artifact or completion stage, which is
        retained for recovery without a completion.

        The heartbeat thread keeps renewing across the ENTIRE lease hold — not
        just through ``solve_fn`` — and is only stopped once the completion is
        resolved: accepted, terminally refused, or the lease already lost.
        ``self.last_run`` is
        always set before this method returns or an exception leaves it (see
        the ``finally`` below), so a caller can read the summary of even a
        failed run.
        """
        self.cancelled.clear()
        # The clone runs before the heartbeat starts, under the just-claimed lease.
        self._clone_lease_id = lease.lease_id
        try:
            workdir = self._clone_and_checkout(draft)
        finally:
            self._clone_lease_id = None
        stop = threading.Event()
        state: dict[str, int] = {"renewals": 0}
        heartbeat = threading.Thread(
            target=self._heartbeat_loop, args=(draft.task_id, lease, stop, state), daemon=True,
        )
        heartbeat.start()
        last_run: dict[str, Any] = {
            "task_id": draft.task_id,
            "renewals": 0,
            "lease_lost": False,
            "completion_attempts": 0,
            "completion_error": None,
            "settlement": None,
        }
        try:
            graded = _graded_packet(draft) is not None
            validated_catalog_packet = _public_packet(draft)
            packet = None if graded else validated_catalog_packet
            if packet is not None:
                base_exit = _run_verify_command(
                    draft.verify_command, cwd=workdir, trusted_public_python=True,
                )
                if base_exit == 0:
                    # A passing base is not an interrupted run. Complete it
                    # before solve_fn; the gateway rejects the generic abort.
                    if not self.cancelled.is_set():
                        self._report_lease_failure(
                            lease,
                            draft,
                            VerifyCommandError('public base already passes'),
                            start,
                            failure_class='base_preflight_non_red',
                            verification_state='failed',
                            known_cost_usd=0.0,
                        )
                    return
                if base_exit != 86:
                    raise VerifyCommandError(
                        'public base did not reproduce the frozen assertion failure')
            if self.cancelled.is_set():
                return
            result = self.solve_fn(draft, workdir)

            if self.cancelled.is_set():
                # The lease is already gone (the heartbeat thread saw a 409
                # lease_lost while solve_fn ran). Publishing/verifying/
                # completing against a dead lease is pointless — and
                # completing is explicitly forbidden (item 4 of the contract:
                # "no completion is attempted on a dead lease").
                return

            # Informational only: a transient blip here must not abort a passing
            # solve. Explicit lease-dead/auth refusals still propagate.
            self._emit_progress_heartbeat(lease, draft, state="verifying")

            verify_launch_errors: list[OSError] = []
            verify_exit_code = _run_verify_command(
                draft.verify_command,
                cwd=workdir,
                trusted_public_python=validated_catalog_packet is not None,
                on_launch_error=verify_launch_errors.append,
            )
            wall_s = time.monotonic() - start

            material_sha = self._material_diff_sha256(workdir, draft.base_commit, result.result_commit)
            scope_ok, changed_paths = self._compute_scope(workdir, draft, result)

            verification_state = "verified" if (verify_exit_code == 0 and scope_ok) else "failed"
            capture: dict[str, Any] = {
                "status": verification_state,
                "scope_ok": scope_ok,
                "file_count": len(changed_paths),
                "changed_paths": [{"path": p} for p in changed_paths],
                "wall_s": wall_s,
            }
            # runner_api._project_attempts requires 0 <= verify_exit_code <= 255; a
            # signal-killed process (negative returncode) is omitted rather than
            # sent malformed.
            if 0 <= verify_exit_code <= 255:
                capture["attempts"] = [{"verify_exit_code": verify_exit_code}]
            if material_sha is not None:
                capture["material_diff_sha256"] = material_sha
            if verify_launch_errors:
                capture["failure_class"] = "setup_failure"
            elif result.failure_class is not None:
                capture["failure_class"] = result.failure_class

            if graded:
                result_ref = None
                if verification_state == 'verified':
                    self._publish_graded(lease, draft, workdir, result, capture=capture)
            elif not scope_ok:
                capture["failure_class"] = "scope_violation"
                result_ref = None
                result = replace(result, result_commit="")
            elif packet is not None:
                result_ref, result = self._publish_public(
                    lease, draft, workdir, result, capture=capture,
                )
            elif getattr(draft, 'delivery_mode', None) == 'gateway_artifact':
                raise GitError('gateway_artifact delivery requires public execution packet')
            else:
                result_ref = self._publish(draft.task_id, workdir, result, draft=draft)
            receipt, terminal = self._freeze_public_completion(
                lease, result_ref, result, capture, graded=graded)

            response = self._complete_with_retry(
                draft.task_id,
                lease,
                start,
                receipt=receipt,
                terminal=terminal,
                capture=capture,
                last_run=last_run,
            )
            if isinstance(response, Mapping):
                receipt_wire = response.get("receipt")
                if isinstance(receipt_wire, Mapping):
                    last_run["settlement"] = receipt_wire.get("settlement")
            self.last_run = last_run
            self._acknowledge_public(response, revoked=last_run["lease_lost"])
        finally:
            self._stop_heartbeat(stop, heartbeat, state)
            last_run["renewals"] = state.get("renewals", 0)
            if self.cancelled.is_set():
                last_run["lease_lost"] = True
            self.last_run = last_run

    def _complete_with_retry(
        self,
        task_id: str,
        lease: TaskLease,
        start: float,
        *,
        receipt: TaskReceipt,
        terminal: TaskTerminal,
        capture: Mapping[str, Any],
        last_run: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Call ``complete_task``, retrying a TRANSIENT refusal while the lease lives.

        The retry bound is the lease itself, never an invented attempt count:
        keep retrying only while ``time.monotonic() - start < self.lease_ttl_s``
        (``lease_ttl_s`` comes from the gateway's registration response — see
        :meth:`register` — not a local constant), leaving room for one more
        attempt before the deadline. Backoff starts at the registered heartbeat
        cadence (``self.config.heartbeat_interval_s``, also gateway-supplied)
        and doubles each retry. There is no ``max_attempts``: the lease TTL is
        the real, gateway-authoritative bound, so adding one would be an
        arbitrary ceiling with no basis.

        A TERMINAL refusal (HTTP 4xx other than 409) is never retried — the
        gateway has decided, and burning the rest of the lease on a doomed
        retry only delays the crash report. It is re-raised so
        :meth:`run_once`'s existing contained-failure path (``_report_lease_failure``)
        handles it. A 409 ``lease_lost`` means the lease is gone outright: no
        retry, no further completion attempt, ``self.cancelled`` is set and
        ``None`` is returned (not raised — there is nothing left to report a
        crash against).
        """
        deadline = start + self.lease_ttl_s
        backoff = max(1.0, self.config.heartbeat_interval_s)
        attempts = 0
        while True:
            attempts += 1
            last_run["completion_attempts"] = attempts
            try:
                response = self.client.complete_task(
                    task_id, self.config.runner_id, lease.lease_id,
                    receipt=receipt, terminal=terminal, capture=capture,
                )
            except OrmasGatewayError as exc:
                last_run["completion_error"] = {
                    "status_code": exc.status_code,
                    "error_type": exc.error_type,
                    "message": exc.message,
                }
                if self._gateway_conflict(exc, "lease_lost"):
                    self.cancelled.set()
                    last_run["lease_lost"] = True
                    return None
                terminal_refusal = (
                    exc.status_code is not None
                    and 400 <= exc.status_code < 500
                    and exc.status_code != 409
                )
                if terminal_refusal:
                    raise
                if time.monotonic() + backoff >= deadline:
                    raise
                time.sleep(backoff)
                backoff *= 2
                continue
            except Exception as exc:  # noqa: BLE001 - a transport/connection error is transient too
                last_run["completion_error"] = {
                    "status_code": None,
                    "error_type": None,
                    "message": str(exc),
                }
                if time.monotonic() + backoff >= deadline:
                    raise
                time.sleep(backoff)
                backoff *= 2
                continue
            last_run["completion_error"] = None
            return response

    def _report_lease_failure(
        self, lease: TaskLease, draft: TaskDraft, exc: Exception, start: float,
        *,
        failure_class: str | None = None,
        verification_state: str | None = None,
        known_cost_usd: float | None = None,
    ) -> None:
        """Report a held lease as a failed terminal.

        The heartbeat is already stopped by the time this runs (solve's
        ``finally``, or before it ever started when the clone failed), except
        when the public base check calls it before ``solve_fn``. The terminal
        says ``verification_state='failed'`` / ``settlement_state='unset'``
        with no result ref. A public crash leaves ``result_commit`` empty; a
        private crash points it at the base commit. The capture carries only
        gateway allow-listed keys plus a ``failure_class``; the exception
        message (truncated) goes to the local log only. The default
        receipt reports unknown usage rather than fabricated zeros. A caller
        that already knows no provider ran (a public base that exits 0) passes
        ``failure_class``, ``verification_state='failed'``, and
        ``known_cost_usd=0.0`` so this same completion carries a known zero
        cost instead of the public abort class. Reporting itself is
        best-effort: if even the completion call cannot reach the gateway
        there is nothing more this process can do for the lease, so that
        secondary failure only warns. A public report the gateway refuses
        with a terminal 4xx (not 409) is logged and its retained record is
        released; a 5xx or transport error keeps the record for recovery.
        """
        public = self._public_recovery is not None and self._public_recovery.pending() is not None
        packet = getattr(draft, 'work_packet', None)
        graded = isinstance(packet, Mapping) and packet.get('acceptance_level') == 'graded'
        if failure_class is None:
            local_failure_class = "git_error" if isinstance(exc, GitError) else "solve_error"
            failure_class = 'public_execution_interrupted' if public else local_failure_class
        else:
            local_failure_class = failure_class
        if verification_state is None:
            verification_state = "aborted" if public else "failed"
        terminal = TaskTerminal(
            lease_id=lease.lease_id,
            verification_state=verification_state,
            result_ref=None,
            settlement_state="unset",
            rating=None,
            result_commit="" if public or graded else draft.base_commit,
        )
        solved = SolveResult(result_commit=draft.base_commit, failure_class=failure_class)
        if known_cost_usd is not None:
            # No provider ran, so the zero is a measurement, not a fill-in.
            solved = SolveResult(
                result_commit=draft.base_commit,
                failure_class=failure_class,
                provider="none",
                prompt_tokens=0,
                completion_tokens=0,
                cache_read_input_tokens=0,
                cache_creation_input_tokens=0,
                reasoning_tokens=0,
                upstream_cost_usd=known_cost_usd,
            )
        receipt = _build_receipt(lease.lease_id, solved)
        _LOGGER.warning(
            "task %s failed (%s): %s",
            draft.task_id, local_failure_class, str(exc)[:_FAILURE_MESSAGE_MAX],
        )
        capture: dict[str, Any] = {
            "status": "failed",
            "scope_ok": False,
            "file_count": 0,
            "changed_paths": [],
            "wall_s": time.monotonic() - start,
            "failure_class": failure_class,
        }
        local_failure = {
            'task_id': draft.task_id,
            'failure_class': local_failure_class,
            'exception_type': type(exc).__name__,
        }
        if public:
            self._public_recovery.freeze(receipt=receipt, terminal=terminal, capture=capture)
        if self.last_run is None or self.last_run.get('task_id') != draft.task_id:
            self.last_run = local_failure
        else:
            self.last_run.update(local_failure)
        try:
            response = self.client.complete_task(
                draft.task_id,
                self.config.runner_id,
                lease.lease_id,
                receipt=receipt,
                terminal=terminal,
                capture=capture,
            )
            if public:
                self._acknowledge_public(response)
        except OrmasGatewayError as report_exc:
            if public and _terminal_refusal(report_exc):
                _LOGGER.warning(
                    "public failure report for task %s refused by gateway %s [%s]; releasing record",
                    draft.task_id, report_exc.status_code, report_exc.error_type,
                )
                self._public_recovery.acknowledge()
                return
            warnings.warn(
                f"could not report crashed task {draft.task_id!r} to the gateway "
                f"({report_exc}); the lease will expire server-side",
                stacklevel=2,
            )
        except Exception as report_exc:  # noqa: BLE001 - nothing more to do for this lease
            warnings.warn(
                f"could not report crashed task {draft.task_id!r} to the gateway "
                f"({report_exc}); the lease will expire server-side",
                stacklevel=2,
            )

    def claim_health(self) -> dict[str, Any]:
        """Local operator health report for the claim step.

        Returns ``{"last_claim_refusal": ... or None, "consecutive_claim_refusals": int}``.
        A refusal is a gateway :class:`OrmasGatewayError` other than 401/403
        absorbed by :meth:`run_forever`. ``last_claim_refusal`` is
        ``{"status": int, "type": error type or None, "at": float epoch seconds}``
        and is retained after the consecutive counter resets on a 2xx claim.
        This is a purely local view: it is never sent on the wire — the lease
        heartbeat carries no runner health.
        """
        last = self._last_claim_refusal
        return {
            "last_claim_refusal": dict(last) if last is not None else None,
            "consecutive_claim_refusals": self._consecutive_claim_refusals,
        }

    def _claim_refusal_backoff_s(self, *, interval: float) -> float:
        """Sleep for a gateway claim refusal: ``min(base * 2 ** (n - 1), cap)``.

        ``n`` is the 1-based consecutive refusal count just recorded. ``base``
        is ``config.claim_refusal_backoff_s`` or, when ``None``, the poll
        interval in effect; ``cap`` is ``config.claim_refusal_backoff_max_s``
        or, when ``None``, ``base``. With both unset this is exactly
        ``interval``, so the default daemon cadence is unchanged.
        """
        base = self.config.claim_refusal_backoff_s
        if base is None:
            base = interval
        cap = self.config.claim_refusal_backoff_max_s
        if cap is None:
            cap = base
        return float(min(base * (2 ** (self._consecutive_claim_refusals - 1)), cap))

    def run_forever(
        self,
        *,
        poll_interval_s: float | None = None,
        max_iterations: int | None = None,
        idle_sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Poll until stopped. ``max_iterations`` bounds it for tests/dry runs.

        The idle sleep between polls is the gateway-adopted
        ``self.poll_interval_s`` unless ``poll_interval_s`` is given as an
        explicit override. Claim refusals and transport errors log one warning
        and idle at that cadence; credential refusals (401/403), recovery
        failures and ``KeyboardInterrupt`` still propagate.

        A gateway claim refusal (an :class:`OrmasGatewayError` other than
        401/403) additionally backs off: the n-th consecutive refusal sleeps
        ``min(base * 2 ** (n - 1), cap)`` (see :meth:`_claim_refusal_backoff_s`),
        and any successful claim — 2xx, whether it returns a lease or an empty
        idle page — resets the schedule. A 429 ``Retry-After`` header raises
        that sleep to the server minimum. Transport errors (``HTTPError`` /
        ``OSError``) are not refusals: they keep the plain poll cadence.
        """
        interval = self.poll_interval_s if poll_interval_s is None else poll_interval_s
        iterations = 0
        while max_iterations is None or iterations < max_iterations:
            iterations += 1
            try:
                did_work = self.run_once()
            except (OrmasGatewayError, HTTPError, OSError, RecoveryRequired) as exc:
                if self._claim_error is not exc or (
                    isinstance(exc, OrmasGatewayError) and exc.status_code in (401, 403)
                ):
                    raise
                self._claim_error = None
                _LOGGER.warning("claim failed: %s: %s", type(exc).__name__, exc)
                did_work = False
                if isinstance(exc, OrmasGatewayError):
                    # A gateway refusal (not 401/403, already excluded above):
                    # record it and back off. Transport errors fall through to
                    # the plain poll cadence and are not refusals.
                    self._consecutive_claim_refusals += 1
                    self._last_claim_refusal = {
                        "status": exc.status_code,
                        "type": exc.error_type,
                        "at": time.time(),
                    }
                    delay = self._claim_refusal_backoff_s(interval=interval)
                    if exc.status_code == 429 and exc.retry_after_s is not None:
                        # Retry-After is a server minimum, even when the local
                        # refusal schedule or its configured cap is shorter.
                        delay = max(delay, float(exc.retry_after_s))
                    idle_sleep(delay)
                    continue
            else:
                # A 2xx claim — a lease or an idle page — resets the schedule.
                self._consecutive_claim_refusals = 0
            if not did_work:
                idle_sleep(interval)
