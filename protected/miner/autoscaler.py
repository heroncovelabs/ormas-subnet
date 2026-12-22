"""Lease-safe, queue-driven autoscaler for protected AWS Nitro miners.

Pure Python 3.12 standard library. The planner is deterministic and free of
I/O; AWS and gateway access live behind injectable adapters. Scale-down is
fail-closed: an instance stops only when gateway telemetry proves it is
running, idle, unleased, and past the idle threshold.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
import types
import typing
import urllib.request
from urllib.parse import urlsplit

STATE_VERSION = 1

__all__ = [
    "STATE_VERSION",
    "AutoscalerConfig",
    "AutoscalerError",
    "AutoscalePlan",
    "AutoscalerState",
    "AwsCliEc2Adapter",
    "ClusterSnapshot",
    "ConfigError",
    "ConfigPathError",
    "Ec2Adapter",
    "GatewayAdapter",
    "GatewayTelemetry",
    "HostTelemetry",
    "HttpGatewayAdapter",
    "InstanceStatus",
    "StatePathError",
    "TickResult",
    "load_config",
    "load_state",
    "main",
    "plan_autoscale_actions",
    "run_autoscale_tick",
    "save_state",
]

_INSTANCE_ID_PATTERN = re.compile(r"^i-[A-Za-z0-9][A-Za-z0-9_-]*$")
_REGION_PATTERN = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_PROFILE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ENV_NAME_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SECRET_KEY_MARKERS = (
    "token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "authorization",
    "credential",
)
_CONFIG_KEYS = frozenset(
    {
        "managed_instance_ids",
        "min_hot",
        "max_hosts",
        "idle_stop_after_s",
        "scale_up_cooldown_s",
        "max_start_per_tick",
        "max_stop_per_tick",
        "aws_region",
        "aws_profile",
        "gateway_status_url",
        "gateway_token_env",
        "gateway_timeout_s",
    }
)
_STATE_KEYS = frozenset({"idle_since_s", "last_scale_up_s", "version"})
_DIRECTORY_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
)
_READ_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)
_TEMP_OPEN_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
)
_GATEWAY_RESPONSE_LIMIT = 1024 * 1024


class AutoscalerError(Exception):
    """Base class for fixed-message autoscaler errors."""


class ConfigError(AutoscalerError, ValueError):
    """Invalid autoscaler configuration."""


class ConfigPathError(ConfigError, OSError):
    """Unsafe autoscaler configuration path."""


class StatePathError(AutoscalerError, OSError, ValueError):
    """Unsafe autoscaler state path."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _validate_instance_ids(
    value: object, *, label: str, allow_empty: bool = False
) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ConfigError(f"{label} must be a sequence of EC2 instance IDs")
    normalized: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not entry:
            raise ConfigError(f"{label} entries must be non-empty strings")
        if _INSTANCE_ID_PATTERN.fullmatch(entry) is None:
            raise ConfigError(f"{label} entries must be safe EC2 instance IDs")
        normalized.append(entry)
    if not normalized and not allow_empty:
        raise ConfigError(f"{label} must not be empty")
    if len(set(normalized)) != len(normalized):
        raise ConfigError(f"{label} must not contain duplicates")
    return tuple(normalized)


def _validate_aws_region(value: object) -> str:
    if not isinstance(value, str) or _REGION_PATTERN.fullmatch(value) is None:
        raise ConfigError("aws_region must be a valid AWS region name")
    return value


def _validate_aws_profile(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _PROFILE_PATTERN.fullmatch(value) is None:
        raise ConfigError("aws_profile must be a safe AWS profile name")
    return value


def _normalize_gateway_url(value: str) -> str:
    # urlsplit requires brackets around IPv6 literals. Accept the common
    # unbracketed loopback spelling without ever widening the host set.
    lowered = value.lower()
    if lowered.startswith("http://::1"):
        return "http://[::1]" + value[len("http://::1") :]
    if lowered.startswith("https://::1"):
        return "https://[::1]" + value[len("https://::1") :]
    return value


def _validate_gateway_url(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{label} must be an https:// URL")
    if value != value.strip() or any(
        char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in value
    ):
        raise ConfigError(f"{label} must not contain whitespace or control characters")
    normalized = _normalize_gateway_url(value)
    try:
        parts = urlsplit(normalized)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        parts = None
        host = None
    if parts is None:
        raise ConfigError(f"{label} must be a valid URL")
    if parts.username is not None or parts.password is not None:
        raise ConfigError(f"{label} must not contain credentials")
    if host is None or not host:
        raise ConfigError(f"{label} must include a host")
    scheme = parts.scheme.lower()
    if scheme == "https":
        return normalized
    if scheme == "http" and host.lower() in _LOOPBACK_HOSTS:
        return normalized
    raise ConfigError(f"{label} must use https:// except for loopback hosts")


def _validate_gateway_token_env(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _ENV_NAME_PATTERN.fullmatch(value) is None:
        raise ConfigError("gateway_token_env must be a valid environment variable name")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_non_standard_constant(_value: str) -> object:
    raise ValueError("non-standard JSON numeric constant")


def _parse_json(text: str, *, error_message: str) -> object:
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
        pass
    raise ValueError(error_message)


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _is_secret_like_key(key: object) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    return any(marker in lowered for marker in _SECRET_KEY_MARKERS)


# File-based loaders (tests, tooling) may execute this module without first
# registering it in sys.modules. dataclasses resolves string annotations
# through sys.modules, so provide the record and populate it once the
# definitions exist.
_STANDALONE_MODULE = sys.modules.get(__name__) is None
if _STANDALONE_MODULE:
    sys.modules[__name__] = types.ModuleType(__name__)


@dataclass(frozen=True)
class AutoscalerConfig:
    managed_instance_ids: tuple[str, ...]
    min_hot: int = 2
    max_hosts: int = 6
    idle_stop_after_s: int | float = 1200
    scale_up_cooldown_s: int | float = 60
    max_start_per_tick: int = 4
    max_stop_per_tick: int = 2
    aws_region: str = "us-east-2"
    aws_profile: str | None = None
    gateway_status_url: str | None = None
    gateway_token_env: str | None = None
    gateway_timeout_s: float = 10.0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "managed_instance_ids",
            _validate_instance_ids(
                self.managed_instance_ids, label="managed_instance_ids"
            ),
        )
        if not _is_int(self.min_hot) or self.min_hot < 0:
            raise ConfigError("min_hot must be a non-negative integer")
        if not _is_int(self.max_hosts) or self.max_hosts < self.min_hot:
            raise ConfigError("max_hosts must be an integer >= min_hot")
        if not _is_finite_number(self.idle_stop_after_s) or self.idle_stop_after_s < 0:
            raise ConfigError("idle_stop_after_s must be a finite non-negative number")
        if (
            not _is_finite_number(self.scale_up_cooldown_s)
            or self.scale_up_cooldown_s < 0
        ):
            raise ConfigError(
                "scale_up_cooldown_s must be a finite non-negative number"
            )
        if not _is_int(self.max_start_per_tick) or self.max_start_per_tick < 1:
            raise ConfigError("max_start_per_tick must be a positive integer")
        if not _is_int(self.max_stop_per_tick) or self.max_stop_per_tick < 1:
            raise ConfigError("max_stop_per_tick must be a positive integer")
        object.__setattr__(
            self, "aws_region", _validate_aws_region(self.aws_region)
        )
        object.__setattr__(
            self, "aws_profile", _validate_aws_profile(self.aws_profile)
        )
        if self.gateway_status_url is not None:
            object.__setattr__(
                self,
                "gateway_status_url",
                _validate_gateway_url(
                    self.gateway_status_url, label="gateway_status_url"
                ),
            )
        object.__setattr__(
            self,
            "gateway_token_env",
            _validate_gateway_token_env(self.gateway_token_env),
        )
        if (
            not _is_finite_number(self.gateway_timeout_s)
            or self.gateway_timeout_s <= 0
        ):
            raise ConfigError("gateway_timeout_s must be a positive finite number")

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> AutoscalerConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("autoscaler config must be a JSON object")
        unknown = [key for key in data if key not in _CONFIG_KEYS]
        if unknown:
            if any(_is_secret_like_key(key) for key in unknown):
                raise ConfigError(
                    "autoscaler config must not contain secret values"
                )
            raise ConfigError("autoscaler config contains an unknown key")
        if "managed_instance_ids" not in data:
            raise ConfigError("autoscaler config requires managed_instance_ids")
        return cls(**{key: data[key] for key in _CONFIG_KEYS if key in data})


@dataclass(frozen=True)
class InstanceStatus:
    instance_id: str
    ec2_state: str
    active_jobs: int = 0
    has_active_lease: bool = False
    telemetry_known: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.instance_id, str) or not self.instance_id:
            raise ValueError("instance_id must be a non-empty string")
        if not isinstance(self.ec2_state, str) or not self.ec2_state:
            raise ValueError("ec2_state must be a non-empty string")
        object.__setattr__(self, "ec2_state", self.ec2_state.lower())
        if not _is_int(self.active_jobs) or self.active_jobs < 0:
            raise ValueError("active_jobs must be a non-negative integer")
        if type(self.has_active_lease) is not bool:
            raise ValueError("has_active_lease must be a bool")
        if type(self.telemetry_known) is not bool:
            raise ValueError("telemetry_known must be a bool")


@dataclass(frozen=True)
class ClusterSnapshot:
    queued_protected: int
    instances: tuple[InstanceStatus, ...] = ()
    gateway_telemetry_available: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.queued_protected) or self.queued_protected < 0:
            raise ValueError("queued_protected must be a non-negative integer")
        if type(self.gateway_telemetry_available) is not bool:
            raise ValueError("gateway_telemetry_available must be a bool")
        if isinstance(self.instances, (str, bytes)) or not isinstance(
            self.instances, Sequence
        ):
            raise ValueError("instances must be a sequence of InstanceStatus")
        normalized: list[InstanceStatus] = []
        seen: set[str] = set()
        for instance in self.instances:
            if not isinstance(instance, InstanceStatus):
                raise ValueError("instances must contain only InstanceStatus values")
            if instance.instance_id in seen:
                raise ValueError("instances must not contain duplicate instance IDs")
            seen.add(instance.instance_id)
            normalized.append(instance)
        object.__setattr__(self, "instances", tuple(normalized))


@dataclass(frozen=True)
class AutoscalerState:
    idle_since_s: Mapping[str, float] = field(default_factory=dict)
    last_scale_up_s: float | None = None
    version: int = STATE_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.idle_since_s, Mapping):
            raise ValueError("idle_since_s must be a mapping")
        normalized: dict[str, float] = {}
        for key, value in self.idle_since_s.items():
            if not isinstance(key, str) or not key:
                raise ValueError("idle_since_s keys must be non-empty strings")
            if not _is_finite_number(value) or value < 0:
                raise ValueError(
                    "idle_since_s timestamps must be finite non-negative numbers"
                )
            normalized[key] = float(value)
        last_scale_up = self.last_scale_up_s
        if last_scale_up is not None:
            if not _is_finite_number(last_scale_up) or last_scale_up < 0:
                raise ValueError(
                    "last_scale_up_s must be a finite non-negative number"
                )
            last_scale_up = float(last_scale_up)
        if not _is_int(self.version) or self.version != STATE_VERSION:
            raise ValueError("unsupported autoscaler state version")
        object.__setattr__(
            self, "idle_since_s", types.MappingProxyType(normalized)
        )
        object.__setattr__(self, "last_scale_up_s", last_scale_up)

    def to_dict(self) -> dict[str, object]:
        return {
            "idle_since_s": dict(self.idle_since_s),
            "last_scale_up_s": self.last_scale_up_s,
            "version": self.version,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> AutoscalerState:
        if not isinstance(data, Mapping):
            raise ValueError("autoscaler state must be a JSON object")
        unknown = [key for key in data if key not in _STATE_KEYS]
        if unknown:
            raise ValueError("autoscaler state contains an unknown key")
        return cls(
            idle_since_s=data.get("idle_since_s", {}),
            last_scale_up_s=data.get("last_scale_up_s"),
            version=data.get("version", STATE_VERSION),
        )


@dataclass(frozen=True)
class AutoscalePlan:
    start_instance_ids: tuple[str, ...]
    stop_instance_ids: tuple[str, ...]
    updated_state: AutoscalerState
    reasons: tuple[str, ...]
    metrics: Mapping[str, int | float | bool]

    def __post_init__(self) -> None:
        if not isinstance(self.updated_state, AutoscalerState):
            raise ValueError("updated_state must be an AutoscalerState")
        if not isinstance(self.metrics, Mapping):
            raise ValueError("metrics must be a mapping")
        object.__setattr__(self, "start_instance_ids", tuple(self.start_instance_ids))
        object.__setattr__(self, "stop_instance_ids", tuple(self.stop_instance_ids))
        object.__setattr__(self, "reasons", tuple(self.reasons))
        object.__setattr__(
            self, "metrics", types.MappingProxyType(dict(self.metrics))
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "start_instance_ids": list(self.start_instance_ids),
            "stop_instance_ids": list(self.stop_instance_ids),
            "updated_state": self.updated_state.to_dict(),
            "reasons": list(self.reasons),
            "metrics": dict(self.metrics),
        }


def plan_autoscale_actions(
    snapshot: ClusterSnapshot,
    config: AutoscalerConfig,
    *,
    now_s: float,
    state: AutoscalerState | None = None,
) -> AutoscalePlan:
    """Compute the next lease-safe start/stop sets without side effects."""
    if not isinstance(snapshot, ClusterSnapshot):
        raise TypeError("snapshot must be a ClusterSnapshot")
    if not isinstance(config, AutoscalerConfig):
        raise TypeError("config must be an AutoscalerConfig")
    if not _is_finite_number(now_s) or now_s < 0:
        raise ValueError("now_s must be a finite non-negative number")
    now = float(now_s)
    if state is None:
        state = AutoscalerState()
    elif not isinstance(state, AutoscalerState):
        raise TypeError("state must be an AutoscalerState")

    managed_ids = config.managed_instance_ids
    allowed = set(managed_ids)
    snapshot_by_id = {instance.instance_id: instance for instance in snapshot.instances}
    ignored_unmanaged = sum(
        1 for instance in snapshot.instances if instance.instance_id not in allowed
    )

    instances: dict[str, InstanceStatus] = {}
    for instance_id in managed_ids:
        instance = snapshot_by_id.get(instance_id)
        if instance is None:
            instance = InstanceStatus(
                instance_id=instance_id,
                ec2_state="unknown",
                active_jobs=0,
                has_active_lease=False,
                telemetry_known=False,
            )
        instances[instance_id] = instance

    telemetry_ok: dict[str, bool] = {}
    verified_idle: dict[str, bool] = {}
    for instance_id, instance in instances.items():
        telemetry_ok[instance_id] = (
            snapshot.gateway_telemetry_available and instance.telemetry_known
        )
        verified_idle[instance_id] = (
            instance.ec2_state == "running"
            and telemetry_ok[instance_id]
            and instance.active_jobs == 0
            and not instance.has_active_lease
        )

    new_idle_since: dict[str, float] = {}
    for instance_id in managed_ids:
        if not verified_idle[instance_id]:
            continue
        previous = state.idle_since_s.get(instance_id)
        if previous is not None and previous <= now:
            new_idle_since[instance_id] = previous
        else:
            new_idle_since[instance_id] = now

    running_managed = sum(
        1 for instance_id in managed_ids if instances[instance_id].ec2_state == "running"
    )
    pending_managed = sum(
        1 for instance_id in managed_ids if instances[instance_id].ec2_state == "pending"
    )
    stopped_managed = sum(
        1 for instance_id in managed_ids if instances[instance_id].ec2_state == "stopped"
    )
    idle_running_managed = sum(
        1 for instance_id in managed_ids if verified_idle[instance_id]
    )
    busy_running_managed = sum(
        1
        for instance_id in managed_ids
        if instances[instance_id].ec2_state == "running"
        and telemetry_ok[instance_id]
        and (
            instances[instance_id].active_jobs > 0
            or instances[instance_id].has_active_lease
        )
    )
    unknown_telemetry_running_managed = sum(
        1
        for instance_id in managed_ids
        if instances[instance_id].ec2_state == "running"
        and not telemetry_ok[instance_id]
    )

    reasons: list[str] = []
    start_ids: tuple[str, ...] = ()
    stop_ids: tuple[str, ...] = ()
    eligible_stop_candidates: list[str] = []
    new_last_scale_up = state.last_scale_up_s
    deficit = max(0, snapshot.queued_protected - idle_running_managed - pending_managed)
    headroom = max(0, config.max_hosts - (running_managed + pending_managed))

    if not snapshot.gateway_telemetry_available:
        reasons.append("gateway_telemetry_unavailable")
    else:
        if deficit > 0:
            cooldown_active = (
                state.last_scale_up_s is not None
                and (now - state.last_scale_up_s) < config.scale_up_cooldown_s
            )
            if cooldown_active:
                reasons.append("scale_up_cooldown_active")
            elif headroom == 0:
                reasons.append("at_max_hosts")
            else:
                stopped_candidates = [
                    instance_id
                    for instance_id in managed_ids
                    if instances[instance_id].ec2_state == "stopped"
                ]
                want = min(deficit, headroom, config.max_start_per_tick)
                start_ids = tuple(stopped_candidates[:want])
                if start_ids:
                    new_last_scale_up = now
                    reasons.append("scale_up_queued_demand")
                else:
                    reasons.append("no_stopped_managed_instances")

        if not start_ids and deficit == 0:
            max_stops_by_min_hot = max(
                0, (running_managed + pending_managed) - config.min_hot
            )
            max_stops_by_demand = max(
                0, idle_running_managed - snapshot.queued_protected
            )
            stop_budget = min(
                config.max_stop_per_tick,
                max_stops_by_min_hot,
                max_stops_by_demand,
            )
            for instance_id in reversed(managed_ids):
                instance = instances[instance_id]
                if (
                    instance.ec2_state == "running"
                    and telemetry_ok[instance_id]
                    and instance.active_jobs == 0
                    and instance.has_active_lease is False
                    and instance_id in new_idle_since
                    and (now - new_idle_since[instance_id])
                    >= config.idle_stop_after_s
                ):
                    eligible_stop_candidates.append(instance_id)
            stop_ids = tuple(eligible_stop_candidates[:stop_budget])
            for instance_id in stop_ids:
                new_idle_since.pop(instance_id, None)
            if stop_ids:
                reasons.append("scale_down_idle_overflow")
            elif unknown_telemetry_running_managed:
                reasons.append("telemetry_unknown_protected")
            elif max_stops_by_min_hot == 0 and (running_managed + pending_managed) > 0:
                reasons.append("at_min_hot_floor")
            elif eligible_stop_candidates:
                reasons.append("no_action")
            elif idle_running_managed:
                reasons.append("idle_threshold_not_met")
            else:
                reasons.append("no_action")

    updated_state = AutoscalerState(
        idle_since_s=new_idle_since,
        last_scale_up_s=new_last_scale_up,
    )
    metrics: dict[str, int | float | bool] = {
        "queued_protected": snapshot.queued_protected,
        "managed_total": len(managed_ids),
        "running_managed": running_managed,
        "pending_managed": pending_managed,
        "stopped_managed": stopped_managed,
        "idle_running_managed": idle_running_managed,
        "busy_running_managed": busy_running_managed,
        "unknown_telemetry_running_managed": unknown_telemetry_running_managed,
        "eligible_stop_candidates": len(eligible_stop_candidates),
        "deficit": deficit,
        "headroom": headroom,
        "planned_starts": len(start_ids),
        "planned_stops": len(stop_ids),
        "ignored_unmanaged_instances": ignored_unmanaged,
        "gateway_telemetry_available": snapshot.gateway_telemetry_available,
    }
    return AutoscalePlan(
        start_instance_ids=start_ids,
        stop_instance_ids=stop_ids,
        updated_state=updated_state,
        reasons=tuple(reasons),
        metrics=metrics,
    )


def _ensure_state_directory(path: Path) -> None:
    missing: list[Path] = []
    current = path
    while True:
        try:
            current_stat = os.lstat(current)
        except FileNotFoundError:
            missing.append(current)
            parent = current.parent
            if parent == current:
                break
            current = parent
            continue
        except OSError:
            current_stat = None
        if current_stat is None:
            raise StatePathError("state directory could not be inspected")
        if not stat.S_ISDIR(current_stat.st_mode):
            raise StatePathError("state directory is not a directory")
        break
    for directory in reversed(missing):
        failed = False
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            continue
        except OSError:
            failed = True
        if failed:
            raise StatePathError("state directory could not be created")


def _open_state_directory(path: Path) -> int:
    try:
        dir_fd = os.open(path, _DIRECTORY_OPEN_FLAGS)
    except OSError:
        dir_fd = None
    if dir_fd is None:
        raise StatePathError("state directory could not be opened safely")
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise StatePathError("state directory is not a directory")
        os.set_inheritable(dir_fd, False)
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def _check_state_target(name: str, dir_fd: int) -> None:
    try:
        target_stat = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(target_stat.st_mode):
        raise StatePathError("state path must not be a symlink")
    if not stat.S_ISREG(target_stat.st_mode):
        raise StatePathError("state path must be a regular file")


def save_state(
    path: str | os.PathLike[str], state: AutoscalerState
) -> None:
    """Atomically persist autoscaler state with owner-only permissions."""
    if not isinstance(state, AutoscalerState):
        raise TypeError("state must be an AutoscalerState")
    target = Path(path)
    name = target.name
    if not name or name in {".", ".."}:
        raise StatePathError("state path must name a regular file")
    parent = target.parent
    payload = _canonical_json_bytes(state.to_dict()) + b"\n"

    _ensure_state_directory(parent)

    dir_fd: int | None = None
    temp_name: str | None = None
    try:
        dir_fd = _open_state_directory(parent)
        _check_state_target(name, dir_fd)
        temp_name = f".{name}.{secrets.token_hex(12)}.tmp"
        fd = os.open(temp_name, _TEMP_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
        try:
            os.set_inheritable(fd, False)
            os.fchmod(fd, 0o600)
            remaining = memoryview(payload)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError(errno.EIO, "short state write")
                remaining = remaining[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        temp_name = None
        os.fsync(dir_fd)
    finally:
        if temp_name is not None and dir_fd is not None:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except OSError:
                pass
        if dir_fd is not None:
            os.close(dir_fd)


def load_state(path: str | os.PathLike[str]) -> AutoscalerState:
    """Load autoscaler state, returning an empty state when it is absent."""
    source = Path(path)
    name = source.name
    if not name or name in {".", ".."}:
        raise StatePathError("state path must name a regular file")
    parent = source.parent

    try:
        dir_fd = os.open(parent, _DIRECTORY_OPEN_FLAGS)
    except FileNotFoundError:
        return AutoscalerState()
    except OSError:
        dir_fd = None
    if dir_fd is None:
        raise StatePathError("state directory could not be opened safely")

    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise StatePathError("state directory is not a directory")
        try:
            target_stat = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            return AutoscalerState()
        if stat.S_ISLNK(target_stat.st_mode):
            raise StatePathError("state path must not be a symlink")
        if not stat.S_ISREG(target_stat.st_mode):
            raise StatePathError("state path must be a regular file")
        try:
            fd = os.open(name, _READ_OPEN_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return AutoscalerState()
        except OSError:
            fd = None
        if fd is None:
            raise StatePathError("state file could not be opened safely")
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StatePathError("state path must be a regular file")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)

    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise ValueError("autoscaler state must be UTF-8 JSON")
    return AutoscalerState.from_mapping(
        _parse_json(text, error_message="autoscaler state is not valid JSON")
    )


def load_config(path: str | os.PathLike[str]) -> AutoscalerConfig:
    """Load a strict, secret-free autoscaler configuration file."""
    source = Path(path)
    try:
        source_stat = os.lstat(source)
    except FileNotFoundError:
        raise
    if stat.S_ISLNK(source_stat.st_mode):
        raise ConfigPathError("autoscaler config path must not be a symlink")
    if not stat.S_ISREG(source_stat.st_mode):
        raise ConfigPathError("autoscaler config path must be a regular file")

    try:
        fd = os.open(source, _READ_OPEN_FLAGS)
    except OSError:
        fd = None
    if fd is None:
        raise ConfigPathError("autoscaler config could not be opened safely")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConfigPathError("autoscaler config path must be a regular file")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)

    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise ConfigError("autoscaler config must be UTF-8 JSON")
    return AutoscalerConfig.from_mapping(
        _parse_json(text, error_message="autoscaler config is not valid JSON")
    )


@dataclass(frozen=True)
class HostTelemetry:
    active_jobs: int = 0
    has_active_lease: bool = False
    telemetry_known: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.active_jobs) or self.active_jobs < 0:
            raise ValueError("active_jobs must be a non-negative integer")
        if type(self.has_active_lease) is not bool:
            raise ValueError("has_active_lease must be a bool")
        if type(self.telemetry_known) is not bool:
            raise ValueError("telemetry_known must be a bool")


@dataclass(frozen=True)
class GatewayTelemetry:
    queued_protected: int
    hosts: Mapping[str, HostTelemetry] = field(default_factory=dict)
    available: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.queued_protected) or self.queued_protected < 0:
            raise ValueError("queued_protected must be a non-negative integer")
        if type(self.available) is not bool:
            raise ValueError("available must be a bool")
        if not isinstance(self.hosts, Mapping):
            raise ValueError("hosts must be a mapping")
        normalized: dict[str, HostTelemetry] = {}
        for instance_id, telemetry in self.hosts.items():
            if not isinstance(instance_id, str) or not instance_id:
                raise ValueError("host keys must be non-empty strings")
            if not isinstance(telemetry, HostTelemetry):
                raise ValueError("hosts must contain only HostTelemetry values")
            normalized[instance_id] = telemetry
        object.__setattr__(self, "hosts", types.MappingProxyType(normalized))


@typing.runtime_checkable
class GatewayAdapter(typing.Protocol):
    def fetch_telemetry(
        self, managed_instance_ids: Sequence[str]
    ) -> GatewayTelemetry:
        ...


@typing.runtime_checkable
class Ec2Adapter(typing.Protocol):
    def describe_instance_states(
        self, instance_ids: Sequence[str]
    ) -> Mapping[str, str]:
        ...

    def start_instances(self, instance_ids: Sequence[str]) -> None:
        ...

    def stop_instances(self, instance_ids: Sequence[str]) -> None:
        ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: typing.Any,
        code: int,
        msg: str,
        headers: typing.Any,
        newurl: str,
    ) -> None:
        return None


def _parse_host_telemetry(entry: object) -> HostTelemetry:
    if not isinstance(entry, dict):
        raise ValueError("gateway host telemetry must be a JSON object")
    return HostTelemetry(
        active_jobs=entry.get("active_jobs", 0),
        has_active_lease=entry.get("has_active_lease", False),
        telemetry_known=entry.get("telemetry_known", True),
    )


def _parse_gateway_payload(payload: object) -> GatewayTelemetry:
    if not isinstance(payload, dict):
        raise ValueError("gateway telemetry must be a JSON object")
    queued_protected = payload.get("queued_protected")
    if not _is_int(queued_protected) or queued_protected < 0:
        raise ValueError("queued_protected must be a non-negative integer")
    raw_instances = payload.get("instances", {})
    hosts: dict[str, HostTelemetry] = {}
    if isinstance(raw_instances, dict):
        for instance_id, entry in raw_instances.items():
            if not isinstance(instance_id, str) or not instance_id:
                raise ValueError("gateway instance IDs must be non-empty strings")
            hosts[instance_id] = _parse_host_telemetry(entry)
    elif isinstance(raw_instances, list):
        for entry in raw_instances:
            if not isinstance(entry, dict):
                raise ValueError("gateway instance entries must be JSON objects")
            instance_id = entry.get("instance_id")
            if not isinstance(instance_id, str) or not instance_id:
                raise ValueError("gateway instance entries require instance_id")
            if instance_id in hosts:
                raise ValueError("gateway instance entries must be unique")
            hosts[instance_id] = _parse_host_telemetry(entry)
    else:
        raise ValueError("gateway instances must be an object or a list")
    return GatewayTelemetry(
        queued_protected=queued_protected,
        hosts=hosts,
        available=True,
    )


class HttpGatewayAdapter:
    """Stdlib HTTPS gateway adapter with no redirects and request-time tokens."""

    def __init__(
        self,
        status_url: str,
        *,
        token_env: str | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self._status_url = _validate_gateway_url(
            status_url, label="gateway_status_url"
        )
        self._token_env = _validate_gateway_token_env(token_env)
        if not _is_finite_number(timeout_s) or timeout_s <= 0:
            raise ValueError("gateway_timeout_s must be a positive finite number")
        self._timeout_s = float(timeout_s)

    def fetch_telemetry(
        self, managed_instance_ids: Sequence[str]
    ) -> GatewayTelemetry:
        try:
            return self._fetch_telemetry(managed_instance_ids)
        except Exception:
            return GatewayTelemetry(
                queued_protected=0,
                hosts={},
                available=False,
            )

    def _fetch_telemetry(
        self, managed_instance_ids: Sequence[str]
    ) -> GatewayTelemetry:
        if isinstance(managed_instance_ids, (str, bytes)) or not isinstance(
            managed_instance_ids, Sequence
        ):
            raise ValueError("managed_instance_ids must be a sequence")
        headers = {
            "Accept": "application/json",
            "User-Agent": "tensorbox-nitro-autoscaler/1",
        }
        if self._token_env is not None:
            token = os.environ.get(self._token_env)
            if not token:
                return GatewayTelemetry(
                    queued_protected=0,
                    hosts={},
                    available=False,
                )
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(
            self._status_url,
            headers=headers,
            method="GET",
        )
        # Disable ambient proxies: a bearer token must never be handed to one.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )
        response = opener.open(request, timeout=self._timeout_s)
        try:
            status = getattr(response, "status", None)
            if status is None:
                getcode = getattr(response, "getcode", None)
                status = getcode() if callable(getcode) else 200
            if status != 200:
                return GatewayTelemetry(
                    queued_protected=0,
                    hosts={},
                    available=False,
                )
            raw = response.read(_GATEWAY_RESPONSE_LIMIT + 1)
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()
        if len(raw) > _GATEWAY_RESPONSE_LIMIT:
            raise ValueError("gateway telemetry response is too large")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is None:
            raise ValueError("gateway telemetry must be UTF-8 JSON")
        return _parse_gateway_payload(
            _parse_json(text, error_message="gateway telemetry is not valid JSON")
        )


class AwsCliEc2Adapter:
    """EC2 adapter that shells out to the AWS CLI with an allowlist."""

    def __init__(
        self,
        region: str = "us-east-2",
        profile: str | None = None,
        allowed_instance_ids: Sequence[str] = (),
        *,
        aws_binary: str = "aws",
    ) -> None:
        self._region = _validate_aws_region(region)
        self._profile = _validate_aws_profile(profile)
        self._allowed_instance_ids = _validate_instance_ids(
            allowed_instance_ids,
            label="allowed_instance_ids",
            allow_empty=True,
        )
        self._allowed_set = frozenset(self._allowed_instance_ids)
        if (
            not isinstance(aws_binary, str)
            or not aws_binary
            or aws_binary.startswith("-")
        ):
            raise ValueError("aws_binary must be a non-empty executable name")
        self._aws_binary = aws_binary

    def _validated_call_ids(
        self,
        instance_ids: Sequence[str],
        *,
        require_allowed: bool,
    ) -> tuple[str, ...]:
        if isinstance(instance_ids, (str, bytes)) or not isinstance(
            instance_ids, Sequence
        ):
            raise ValueError("instance_ids must be a sequence")
        validated: list[str] = []
        for instance_id in instance_ids:
            if (
                not isinstance(instance_id, str)
                or _INSTANCE_ID_PATTERN.fullmatch(instance_id) is None
            ):
                raise ValueError("instance_ids must contain safe EC2 instance IDs")
            if require_allowed and instance_id not in self._allowed_set:
                raise ValueError("refusing to operate on an unmanaged EC2 instance")
            validated.append(instance_id)
        return tuple(validated)

    def _run(self, arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
        command = [
            self._aws_binary,
            "ec2",
            *arguments,
            "--region",
            self._region,
        ]
        if self._profile is not None:
            command.extend(["--profile", self._profile])
        command.extend(["--output", "json"])
        return subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )

    def describe_instance_states(
        self, instance_ids: Sequence[str]
    ) -> Mapping[str, str]:
        ids = self._validated_call_ids(instance_ids, require_allowed=False)
        if not ids:
            return {}
        completed = self._run(["describe-instances", "--instance-ids", *ids])
        if getattr(completed, "returncode", 1) != 0:
            return {}
        stdout = getattr(completed, "stdout", "")
        if not isinstance(stdout, str):
            return {}
        try:
            payload = _parse_json(
                stdout,
                error_message="aws describe-instances returned invalid JSON",
            )
        except ValueError:
            return {}
        if not isinstance(payload, dict):
            return {}
        reservations = payload.get("Reservations", [])
        if not isinstance(reservations, list):
            return {}
        states: dict[str, str] = {}
        for reservation in reservations:
            if not isinstance(reservation, dict):
                return {}
            instances = reservation.get("Instances", [])
            if not isinstance(instances, list):
                return {}
            for instance in instances:
                if not isinstance(instance, dict):
                    return {}
                instance_id = instance.get("InstanceId")
                state = instance.get("State")
                if (
                    not isinstance(instance_id, str)
                    or not instance_id
                    or not isinstance(state, dict)
                ):
                    return {}
                name = state.get("Name")
                if not isinstance(name, str) or not name:
                    return {}
                states[instance_id] = name.lower()
        return states

    def start_instances(self, instance_ids: Sequence[str]) -> None:
        ids = self._validated_call_ids(instance_ids, require_allowed=True)
        if not ids:
            return
        completed = self._run(["start-instances", "--instance-ids", *ids])
        if getattr(completed, "returncode", 1) != 0:
            raise RuntimeError("aws ec2 start-instances failed")

    def stop_instances(self, instance_ids: Sequence[str]) -> None:
        ids = self._validated_call_ids(instance_ids, require_allowed=True)
        if not ids:
            return
        completed = self._run(["stop-instances", "--instance-ids", *ids])
        if getattr(completed, "returncode", 1) != 0:
            raise RuntimeError("aws ec2 stop-instances failed")


@dataclass(frozen=True)
class TickResult:
    plan: AutoscalePlan
    snapshot: ClusterSnapshot
    applied: bool = False

    @property
    def start_instance_ids(self) -> tuple[str, ...]:
        return self.plan.start_instance_ids

    @property
    def stop_instance_ids(self) -> tuple[str, ...]:
        return self.plan.stop_instance_ids

    @property
    def updated_state(self) -> AutoscalerState:
        return self.plan.updated_state

    @property
    def reasons(self) -> tuple[str, ...]:
        return self.plan.reasons

    def to_dict(self) -> dict[str, object]:
        return {
            "applied": self.applied,
            "start_instance_ids": list(self.plan.start_instance_ids),
            "stop_instance_ids": list(self.plan.stop_instance_ids),
            "reasons": list(self.plan.reasons),
            "metrics": dict(self.plan.metrics),
            "updated_state": self.plan.updated_state.to_dict(),
            "snapshot": {
                "queued_protected": self.snapshot.queued_protected,
                "gateway_telemetry_available": (
                    self.snapshot.gateway_telemetry_available
                ),
                "instances": [
                    {
                        "instance_id": instance.instance_id,
                        "ec2_state": instance.ec2_state,
                        "active_jobs": instance.active_jobs,
                        "has_active_lease": instance.has_active_lease,
                        "telemetry_known": instance.telemetry_known,
                    }
                    for instance in self.snapshot.instances
                ],
            },
        }


class _UnavailableGatewayAdapter:
    def fetch_telemetry(
        self, managed_instance_ids: Sequence[str]
    ) -> GatewayTelemetry:
        return GatewayTelemetry(queued_protected=0, hosts={}, available=False)


def run_autoscale_tick(
    config: AutoscalerConfig,
    *,
    ec2_adapter: Ec2Adapter,
    gateway_adapter: GatewayAdapter,
    state: AutoscalerState | None = None,
    now_s: float,
    apply: bool = False,
) -> TickResult:
    """Observe, plan, and optionally apply one autoscaler tick."""
    if not isinstance(config, AutoscalerConfig):
        raise TypeError("config must be an AutoscalerConfig")
    allowed = set(config.managed_instance_ids)

    raw_states = ec2_adapter.describe_instance_states(config.managed_instance_ids)
    if not isinstance(raw_states, Mapping):
        raw_states = {}

    try:
        telemetry = gateway_adapter.fetch_telemetry(config.managed_instance_ids)
    except Exception:
        telemetry = GatewayTelemetry(
            queued_protected=0,
            hosts={},
            available=False,
        )
    if not isinstance(telemetry, GatewayTelemetry):
        telemetry = GatewayTelemetry(
            queued_protected=0,
            hosts={},
            available=False,
        )

    instances: list[InstanceStatus] = []
    for instance_id in config.managed_instance_ids:
        raw_state = raw_states.get(instance_id, "unknown")
        if isinstance(raw_state, str) and raw_state:
            ec2_state = raw_state.lower()
        else:
            ec2_state = "unknown"
        host = telemetry.hosts.get(instance_id)
        if host is None:
            instances.append(
                InstanceStatus(instance_id=instance_id, ec2_state=ec2_state)
            )
        else:
            instances.append(
                InstanceStatus(
                    instance_id=instance_id,
                    ec2_state=ec2_state,
                    active_jobs=host.active_jobs,
                    has_active_lease=host.has_active_lease,
                    telemetry_known=host.telemetry_known,
                )
            )

    snapshot = ClusterSnapshot(
        queued_protected=telemetry.queued_protected,
        instances=tuple(instances),
        gateway_telemetry_available=telemetry.available,
    )
    plan = plan_autoscale_actions(snapshot, config, now_s=now_s, state=state)

    if not set(plan.start_instance_ids) <= allowed:
        raise ValueError("autoscale plan targeted an unmanaged instance")
    if not set(plan.stop_instance_ids) <= allowed:
        raise ValueError("autoscale plan targeted an unmanaged instance")

    if apply:
        if plan.start_instance_ids:
            ec2_adapter.start_instances(plan.start_instance_ids)
        if plan.stop_instance_ids:
            ec2_adapter.stop_instances(plan.stop_instance_ids)
    return TickResult(plan=plan, snapshot=snapshot, applied=apply)


def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autoscaler",
        description="Lease-safe queue-driven autoscaler for protected Nitro miners.",
    )
    parser.add_argument("--config", required=True, metavar="PATH")
    parser.add_argument("--state-file", default=None, metavar="PATH")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--json", action="store_true", dest="json_output")
    return parser


def _format_summary(result: TickResult) -> str:
    starts = ",".join(result.plan.start_instance_ids) or "-"
    stops = ",".join(result.plan.stop_instance_ids) or "-"
    reasons = ",".join(result.plan.reasons) or "no_action"
    return f"starts={starts} stops={stops} reasons={reasons}"


def main(
    argv: Sequence[str] | None = None,
    *,
    ec2_adapter: Ec2Adapter | None = None,
    gateway_adapter: GatewayAdapter | None = None,
    now_fn: typing.Callable[[], float] | None = None,
) -> int:
    """CLI entry point. Dry-run unless --apply is explicitly supplied."""
    parser = _build_argument_parser()
    args = parser.parse_args(argv)
    apply = bool(args.apply)

    try:
        config = load_config(args.config)
    except Exception:
        print("autoscaler: invalid configuration", file=sys.stderr)
        return 2

    if ec2_adapter is None:
        ec2_adapter = AwsCliEc2Adapter(
            region=config.aws_region,
            profile=config.aws_profile,
            allowed_instance_ids=config.managed_instance_ids,
        )
    if gateway_adapter is None:
        if config.gateway_status_url is not None:
            try:
                gateway_adapter = HttpGatewayAdapter(
                    config.gateway_status_url,
                    token_env=config.gateway_token_env,
                    timeout_s=config.gateway_timeout_s,
                )
            except Exception:
                gateway_adapter = _UnavailableGatewayAdapter()
        else:
            gateway_adapter = _UnavailableGatewayAdapter()

    try:
        state = (
            load_state(args.state_file)
            if args.state_file is not None
            else AutoscalerState()
        )
        now = now_fn() if now_fn is not None else time.time()
        result = run_autoscale_tick(
            config,
            ec2_adapter=ec2_adapter,
            gateway_adapter=gateway_adapter,
            state=state,
            now_s=now,
            apply=apply,
        )
        if args.state_file is not None and apply:
            save_state(args.state_file, result.plan.updated_state)
    except Exception:
        print("autoscaler: tick failed", file=sys.stderr)
        return 1

    if args.json_output:
        print(json.dumps(result.to_dict(), sort_keys=True, allow_nan=False))
    else:
        print(_format_summary(result))
    return 0


if _STANDALONE_MODULE:
    sys.modules[__name__].__dict__.update(globals())


if __name__ == "__main__":
    raise SystemExit(main())