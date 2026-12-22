"""Resolve privileged helper programs without trusting the service environment."""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path


class TrustedExecutableUnavailable(RuntimeError):
    """No executable with a service-immutable path is available."""


# Deliberately exclude inherited PATH and user package-manager locations.  The
# final entry supports the root-owned /usr/local layout used by BSD systems and
# some operator-built Linux images; the ownership checks below reject it when
# the service account can modify it.
_SYSTEM_EXECUTABLE_DIRS = (Path("/usr/bin"), Path("/bin"), Path("/usr/local/bin"))
_TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_CAP_SYS_ADMIN = 1 << 21
# Linux rootless user namespaces show unmapped host root as overflow UID 65534.
# Arbos's read-only /usr 9p mount has that ownership.
_UNMAPPED_HOST_ROOT_UID = 65534


def _lineage(path: Path):
    current = path
    while True:
        yield current
        if current.parent == current:
            return
        if _is_read_only_mount_boundary(current):
            return
        current = current.parent


def _mode_writable_by_service(info: os.stat_result) -> bool:
    uid = os.geteuid()
    groups = {os.getegid(), *os.getgroups()}
    if info.st_uid == uid:
        # The owner can chmod a read-only (e.g. 0555) file or directory back to writable.
        return True
    if info.st_gid in groups:
        return bool(info.st_mode & stat.S_IWGRP)
    return bool(info.st_mode & stat.S_IWOTH)


def _service_can_replace(path: Path) -> bool:
    """Best-effort check for mode, group, other, and ACL write authority."""
    try:
        info = path.stat()
    except OSError:
        return True
    if _mode_writable_by_service(info):
        return True
    try:
        return os.access(path, os.W_OK, effective_ids=True)
    except (NotImplementedError, TypeError):
        return os.access(path, os.W_OK)


def _service_can_manage_mounts() -> bool:
    """Return whether Linux capabilities permit mount changes, failing closed."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        with open("/proc/self/status", encoding="ascii") as status:
            cap_eff = [line for line in status if line.startswith("CapEff:")]
        if len(cap_eff) != 1:
            return True
        fields = cap_eff[0].split()
        if len(fields) != 2 or re.fullmatch(r"[0-9A-Fa-f]+", fields[1]) is None:
            return True
        return bool(int(fields[1], 16) & _CAP_SYS_ADMIN)
    except (OSError, UnicodeError, ValueError):
        return True


def _is_read_only_mount_boundary(path: Path) -> bool:
    """Return whether an unprivileged service can stop the lineage walk at ``/usr``.

    The caller still checks ``/usr`` and every descendant. Scoping the stop
    strictly to ``/usr`` ensures no enclosing directory above the active
    mountpoint can be renamed by the service account.
    """
    if os.geteuid() == 0 or path != Path("/usr"):
        return False
    if not hasattr(os, "statvfs") or not hasattr(os, "ST_RDONLY"):
        return False
    try:
        lstat_info = path.lstat()
        if stat.S_ISLNK(lstat_info.st_mode) or not stat.S_ISDIR(lstat_info.st_mode):
            return False
        resolved = path.resolve(strict=True)
        if resolved != path:
            return False
        st = resolved.stat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or (
                st.st_uid != 0
                and not (
                    sys.platform.startswith("linux")
                    and st.st_uid == _UNMAPPED_HOST_ROOT_UID
                )
            )
            or (st.st_mode & 0o022) != 0
            or _service_can_replace(resolved)
        ):
            return False
        parent_st = resolved.parent.stat()
        if st.st_dev == parent_st.st_dev or not os.path.ismount(resolved):
            return False
        vfs = os.statvfs(resolved)
        if not bool(vfs.f_flag & os.ST_RDONLY):
            return False
        return not _service_can_manage_mounts()
    except OSError:
        return False


def trusted_executable(name: str) -> Path:
    """Return an absolute, regular executable outside service-writable paths.

    Resolution uses only the fixed system search path above.  Both the lexical
    directory and a symlink's resolved target lineage must be immutable to the
    current service credentials, so a writable parent cannot swap the program
    between checks.  Unsupported layouts fail closed rather than falling back
    to inherited ``PATH``.
    """
    if not isinstance(name, str) or _TOOL_NAME.fullmatch(name) is None:
        raise TrustedExecutableUnavailable("trusted executable unavailable")

    for directory in _SYSTEM_EXECUTABLE_DIRS:
        candidate = directory / name
        try:
            resolved = candidate.resolve(strict=True)
            info = resolved.stat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
            continue

        # A symlink is replaceable through its lexical parent; its target is
        # replaceable through any writable target ancestor or the file itself.
        protected = (*_lineage(candidate.parent), *_lineage(resolved))
        if any(_service_can_replace(path) for path in protected):
            continue
        return resolved

    raise TrustedExecutableUnavailable(f"trusted {name} executable unavailable")


def trusted_path_directory_for(
    name: str,
    *,
    search_path: str | None = None,
    forbidden_shadows: tuple[str, ...] = (),
) -> Path | None:
    """Return the first service-immutable PATH directory providing ``name``.

    Used for operator-installed root-owned wrappers (such as a rootless Docker
    wrapper in ``/opt/.../docker-bin/docker``) placed ahead of system bins in
    ``PATH``.  Relative entries, ``..`` segments, service-writable directories
    or ancestors, symlinks with replaceable parents or targets, and non-system
    directories shadowing ``forbidden_shadows`` are skipped.
    """
    if not isinstance(name, str) or _TOOL_NAME.fullmatch(name) is None:
        return None
    raw_path = os.environ.get("PATH", "") if search_path is None else search_path
    if not raw_path:
        return None

    for entry in raw_path.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        directory = Path(entry)
        if ".." in directory.parts:
            continue
        try:
            resolved_dir = directory.resolve(strict=True)
            dir_info = resolved_dir.stat()
        except OSError:
            continue
        if not stat.S_ISDIR(dir_info.st_mode):
            continue
        candidate = directory / name
        try:
            resolved = candidate.resolve(strict=True)
            info = resolved.stat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
            continue

        protected = (*_lineage(directory), *_lineage(resolved_dir), *_lineage(resolved))
        if any(_service_can_replace(path) for path in protected):
            continue

        if (
            resolved_dir not in _SYSTEM_EXECUTABLE_DIRS
            and directory not in _SYSTEM_EXECUTABLE_DIRS
        ):
            if any(
                os.path.lexists(directory / shadow)
                or os.path.lexists(resolved_dir / shadow)
                for shadow in forbidden_shadows
            ):
                continue
        return resolved_dir
    return None
