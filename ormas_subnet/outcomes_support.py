"""Canonical public execution catalog, compiler and contract validation.

This standard-library module and verifier_runtime are mirrored in the public SDK.
No queue, model routing, available-capacity or settlement authority lives here.
"""
from __future__ import annotations

import base64
import copy
import errno
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from importlib import resources
from collections.abc import Mapping
from contextlib import ExitStack, suppress
from pathlib import Path
from urllib.parse import urlsplit

from ._trusted_tools import TrustedExecutableUnavailable, trusted_executable
from .verifier_runtime import (
    RuntimeRefusal,
    cargo_test_files,
    cargo_test_selectors,
    dependency_spec,
    go_test_files,
    go_test_selectors,
    structured_test_argv,
    validate_service,
    validate_repository_gitlinks,
)

PUBLIC_FIELDS = frozenset({'execution_environment', 'execution_requirements'})
GRADED_PUBLIC_PRIVATE_FIELDS = frozenset({
    'repo_credential', 'repository_credential', 'private_repository_access',
    'repository_access', 'sharing',
})

# Historical catalogs remain available for interpreting frozen evidence, but a
# compiler that lost execution approval must never become executable merely by
# selecting its old catalog digest.  Updating this allowlist requires review of
# the exact embedded verifier source and coordinated gateway/SDK rollout.
_ACTIVE_VERIFIER_COMPILERS = frozenset({
    # 32d29aa74: validate and pin miner-owned rootless Unix DOCKER_HOST endpoints.
    'b6e9ecff42ddc1beb26aed71fd4c88095f5fd353fe7cf7aece8f76be599ce4f1',
    # card 31: explicit umask 022 in candidate and verify commands
    '4ae28f0ab47f662b52db84a131fb6f69ca12e4efabea9cbcdb3cf19df3a0eb92',
    '5bc3da22728e0e7cd0c7b447194b36f77e273310f1c2ce822e4d1ce07348b4ac',
    # M5: opt-in verifier package cache; pre-cache qualified compilers stay active.
    '3b5db9e86f9fec5b94639648a812f29c5f05d04a79be33027d84710b67c87010',
    'be421a7acea27181fd8ba8e55419c22cce0d73c0999502fa7ea2ef958af95bee',
    # 7cdead20: Verified Git support and identity-only Graded baseline sync.
    '437943d01eab6012e560aeba1c00b003dc7a61d0367ece699917f709be472133',
    '622c7f9820213a010a66ff9974e91f362e2b60ca69a184beb3235c72e6de6349',
    # DRAFT 7cdead20: opt-in git pytest image; frozen e28c11a6 packets stay active.
    '00affaf06968d2f27c7ba7802da6ee4641913a9bb009b58d2d51bd4a08bbd1f1',
    # DRAFT e28c11a6: local Graded-only compiler; not served, issuance off.
    'd8d5af502989ee906978511b4d4435228de786fa56189aecc74c32f6160f495b',
    # 2026-10-14.2 security release. Still executable: 2026-10-14.3 is a reliability
    # change, not a revocation, so packets frozen on .2 keep running during rollout.
    'd609ed993b3bda292cc93e5e995699da1175ca995d4226d17cb8794a8ab89151',
    # 2026-10-14.3: dependency downloads reuse one connection per host and retry, on the
    # ea3806ce7 trusted-tool hardening. Archived by the 2026-10-18 combined release (dev and
    # Tuxedo packets frozen on it keep running); it returns as the served catalog with the
    # checker-image cut, whose checkers and workers can resolve it locally.
    'eacf5e445082d2d4738c5b4e117a04a043452dc334cf5ded1cdc4de81aece313',
    # 2026-10-14.4 (ff7c1e51…): surgical Protected release cut from gateway 88363d4ef =
    # the 2026-10-04.1 verifier plus the download-resilience fix. SERVED by the 2026-10-18
    # combined release because production qualifications bind this digest and the installed
    # checker image and un-rolled workers resolve only it; the ea3806ce7/86cbeb9ad verifier
    # hardening is deferred to the checker-image cut (release notes).
    '214eadfb183270c187f0dba07ad16123ea402a90dcd2e13d883b906d2060db1c',
    # DRAFT N8e/card 82: Nitro-gated downloads and short Graded bridge socket paths;
    # 5bc3da… above stays active for frozen 7fed8e1162fc packets. The never-served
    # 917d8eea… draft is superseded by this combined compiler.
    '52f474b5db845e5820a9dc41c4df64603ad0af2f1ff09e493fd42eac2f66e05e',
    # Unit 1b: Graded plain Node commands; 52f474… stays active for frozen Python catalogs.
    'cd0f811494e2a45541b53e88595a51c7e3f994736158626449ba50feabfadcc1',
    # Rootless Node candidates mount only their readable driver; prior Graded compilers stay active.
    '5ab81d70cf2ee7b4410208a90174817d34553e45cbf6dacf3a1590a5e22e2596',
    # 2026-12-14.1: served Node/TS pnpm lock v9, Go modules, Rust cargo and 128 MiB source caps.
    '11affe15327aad82f5f3df2aea9466d8b3a930e5b885fa0bb1fc70a33ecd4839',
    # DRAFT 2026-12-14: Graded Rust cargo compiler (archived for frozen 898d3327 packets).
    '847eb788e80fd5ba806b4e73b1c09dd2bfdec338d3801f949b274d18bd4aa05a',
    # 2026-12-27.1: Go module proxy redirect path validation fix (420ec3a37).
    '8efaef92f0e448c8fb775a8e6d4909d9a6a23894b8edaa57279870877fb7b929',
    # DRAFT 2026-12-27: Graded Go module proxy redirect path validation fix (420ec3a37).
    '324c8f8c5601c8d517ea343ce18360cde291a3b080fc1a0ed34c2304cbcb62d8',
    # 2027-01-01: 512 MiB repository source cap across OCI verifier profiles.
    'cbd698f3e42f1809b6ad170c8b892a169aaa566e50b4afd30b9e09e80c96fab3',
    '4ef4ea603b8585de3909c897e516f82a6c423ea40ce63e724c8fb91bd269d2ce',
})


def digest(value):
    return 'sha256:' + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def check_catalog_parity(*, local_digest: str, expected_digest: str | None) -> tuple[bool, str]:
    """Compare an advertised active catalog, accepting only absent/empty or equal."""
    if expected_digest and expected_digest != local_digest:
        return False, 'catalog_digest_mismatch'
    return True, 'ok'


# Catalog JSON is packaged, immutable input. Index every digest on the first
# read, then keep the canonical objects private to this module. The resource
# loader identity is part of the cache state because tests install older asset
# trees by monkeypatching resources.files.
_SUPPORT_CATALOG_CACHE = {}
_SUPPORT_CATALOG_RESOURCE_LOADER = None
_SUPPORT_CATALOG_LOCK = threading.RLock()


def _read_support_catalog_cache():
    assets = resources.files(__package__).joinpath('client_assets')
    verified = json.loads(assets.joinpath('outcomes_support.v1.json').read_text())
    graded = json.loads(assets.joinpath('outcomes_support_graded_draft.v1.json').read_text())
    history = []
    history_root = assets.joinpath('outcomes_support_history')
    if history_root.is_dir():
        for path in history_root.iterdir():
            if path.name.endswith('.json'):
                history.append(json.loads(path.read_text()))

    # Digest each asset once. setdefault preserves the old lookup order:
    # Verified current/history/Graded draft, or Graded current/history.
    verified_rows = [(verified, digest(verified))]
    graded_rows = [(graded, digest(graded))]
    history_rows = [(old, digest(old)) for old in history]
    cache = {}
    for graded_lookup, rows in (
            (False, [*verified_rows, *history_rows, *graded_rows]),
            (True, [*graded_rows, *history_rows])):
        for catalog, catalog_digest in rows:
            cache.setdefault((graded_lookup, catalog_digest), catalog)
    cache[(False, None)] = verified
    cache[(True, None)] = graded
    return cache


def _load_packaged_support_catalog(catalog_digest=None, *, graded=False):
    global _SUPPORT_CATALOG_RESOURCE_LOADER
    graded = bool(graded)
    resource_loader = resources.files
    with _SUPPORT_CATALOG_LOCK:
        if resource_loader is not _SUPPORT_CATALOG_RESOURCE_LOADER or not _SUPPORT_CATALOG_CACHE:
            loaded = _read_support_catalog_cache()
            _SUPPORT_CATALOG_CACHE.clear()
            _SUPPORT_CATALOG_CACHE.update(loaded)
            _SUPPORT_CATALOG_RESOURCE_LOADER = resource_loader
        try:
            return _SUPPORT_CATALOG_CACHE[(graded, catalog_digest)]
        except (KeyError, TypeError):
            raise ValueError('unsupported_catalog_version') from None


def _load_support_catalog_cached(catalog_digest=None, *, graded=False):
    # Internal historical-compiler tests replace the public loader. Honor that
    # seam without routing the original public wrapper back into this override.
    if load_support_catalog is not _PACKAGED_PUBLIC_CATALOG_LOADER:
        return (load_support_catalog(catalog_digest, graded=True) if graded
                else load_support_catalog(catalog_digest))
    return _load_packaged_support_catalog(catalog_digest, graded=graded)


def load_support_catalog(catalog_digest=None, *, graded=False):
    cached = _load_packaged_support_catalog(catalog_digest, graded=graded)
    return copy.deepcopy(cached)


def active_graded_catalog_digest() -> str:
    return digest(load_support_catalog(graded=True))


_PACKAGED_PUBLIC_CATALOG_LOADER = load_support_catalog


def _runtime_source():
    return Path(__file__).with_name('verifier_runtime.py').read_text()


def _resolve_graded_compiler_source(compiler_sha256: str) -> str | None:
    """Return approved compiler bytes from the live module or a verified archive."""
    if (not isinstance(compiler_sha256, str)
            or re.fullmatch('[0-9a-f]{64}', compiler_sha256) is None
            or compiler_sha256 not in _ACTIVE_VERIFIER_COMPILERS):
        return None

    def verified_source(path):
        try:
            source = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            return None
        return source if hashlib.sha256(source.encode()).hexdigest() == compiler_sha256 else None

    live = verified_source(Path(__file__).with_name('graded_verifier_runtime.py'))
    if live is not None:
        return live
    try:
        history = resources.files(__package__).joinpath(
            'client_assets', 'outcomes_support_history')
        archived_paths = sorted(history.iterdir(), key=lambda path: path.name) if history.is_dir() else []
    except OSError:
        return None
    for path in archived_paths:
        if re.fullmatch(r'graded_verifier_runtime\.[0-9a-f]{16}\.py', path.name) is None:
            continue
        archived = verified_source(path)
        if archived is not None:
            return archived
    return None


def _active_compiler(catalog):
    compiler = catalog.get('verifier_compiler_sha256') if isinstance(catalog, dict) else None
    if compiler not in _ACTIVE_VERIFIER_COMPILERS:
        raise ValueError('verifier_compiler_revoked')
    return compiler


def _frozen_compiler(catalog):
    """The compiler a frozen catalog names, whether or not it still holds approval."""
    compiler = catalog.get('verifier_compiler_sha256') if isinstance(catalog, dict) else None
    if not isinstance(compiler, str) or re.fullmatch('[0-9a-f]{64}', compiler) is None:
        raise ValueError('verifier_compiler_mismatch')
    return compiler


def _profile(profile_id, catalog_digest=None, *, graded=False):
    catalog = (_load_support_catalog_cached(catalog_digest, graded=True) if graded
               else _load_support_catalog_cached(catalog_digest))
    profile = next((p for p in catalog['profiles'] if p['profile_id'] == profile_id), None)
    if profile is None or profile['status'] == 'planned':
        raise ValueError('unsupported_execution_profile')
    return catalog, profile


def _lock_paths(profile):
    if profile['lock_format'] == 'pip-hashes-v1':
        return ['requirements.lock']
    if profile['lock_format'] == 'npm-lock-v3':
        return ['package-lock.json', 'package.json']
    if profile['lock_format'] == 'pnpm-lock-v9':
        return ['pnpm-lock.yaml', 'package.json']
    if profile['lock_format'] == 'go-sum-v1':
        return ['go.mod', 'go.sum']
    if profile['lock_format'] == 'cargo-lock-v3':
        return ['Cargo.toml', 'Cargo.lock']
    raise ValueError('unsupported_dependency_lock_layout')


def _lock_files_match(profile, locks):
    """Whether frozen lock names satisfy the profile (Go may omit an empty go.sum)."""
    if not isinstance(locks, dict):
        return False
    if profile['lock_format'] == 'go-sum-v1':
        return set(locks) in ({'go.mod'}, {'go.mod', 'go.sum'})
    if profile['lock_format'] == 'cargo-lock-v3':
        return set(locks) == {'Cargo.toml', 'Cargo.lock'}
    return set(locks) == set(_lock_paths(profile))


def _locked_file(root, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute() or any(p in ('', '.', '..', '.git') for p in name.split('/')) or '\\' in name:
        raise ValueError('invalid_dependency_lock_path')
    path = root
    for part in name.split('/'):
        path = path / part
        if path.is_symlink():
            raise ValueError('dependency_lock_symlink')
    if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('dependency_lock_unavailable')
    return path.read_bytes()


# These two historical acceptance cards delegated the verdict to pytest in the
# candidate container.  A candidate import could call os._exit(0) before the
# required assertions ran, and each card treated that status as acceptance.
# PR #37 changed their docstrings only, so both byte identities for each card
# remain revoked as immutable audit evidence.  The public SDK keeps this list in
# verifier_runtime.py; here it guards preparation and packet validation only,
# because the served embedded verifier is frozen by its catalog compiler hash
# (its copy arrives with the checker-image cut).
REVOKED_ACCEPTANCE_DRIVER_SHA256 = frozenset({
    # claim_refusal_backoff_external.py: original, then PR #37 docstring variant
    '545411aeba3d5ac8db574a733ed7d2cf21bec012b19a73a8de5c6a6cbbe6f442',
    'e032021de2cda990e4a8656376932efd2c9e48c565aab8a008688a9acb2f2b88',
    # validator_list_only_external.py: original, then PR #37 docstring variant
    'af06a6db0a155f703848d916f2fef53c22fec1ac2b3147fd5f1bf438744d404a',
    '36e853b3f76fbc41550404d731564091a7659d1a98f2d6871a30fc46a043b361',
})


def _validate_acceptance_files(files):
    if not isinstance(files, dict) or not files or len(files) > 1000 or any(
            not isinstance(name, str) or name.startswith(('/', '~')) or '\\' in name
            or any(p in ('', '.', '..', '.git', '.venv', 'node_modules')
                   for p in name.split('/'))
            or not isinstance(sha, str) or not re.fullmatch('[0-9a-f]{64}', sha)
            for name, sha in files.items()):
        raise ValueError('invalid_acceptance_files')
    if REVOKED_ACCEPTANCE_DRIVER_SHA256.intersection(files.values()):
        raise ValueError('acceptance_driver_revoked')
    return files


def _languages(value, profile):
    if not isinstance(value, list) or not value or any(not isinstance(v, str) for v in value):
        raise ValueError('invalid_execution_languages')
    kind = profile['runtime']['kind']
    allowed = ({'python'} if kind == 'python'
               else {'go'} if kind == 'go'
               else {'rust'} if kind == 'rust'
               else {'javascript', 'typescript'})
    if value != sorted(set(value)) or not set(value) <= allowed:
        raise ValueError('invalid_execution_languages')
    return list(value)


def _command(command, profile, toolchain, *, graded=False):
    if not isinstance(command, str) or not command or len(command) > 16384:
        raise ValueError('invalid_verify_command')
    argv = shlex.split(command)
    env = {}
    while argv and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', argv[0], re.DOTALL):
        name, value = argv.pop(0).split('=', 1)
        if name not in {'LANG', 'LC_ALL', 'TZ', 'PYTHONDONTWRITEBYTECODE'} or name in env:
            raise ValueError('unsupported_verifier_environment')
        env[name] = value
    if not argv:
        raise ValueError('verification_required')
    if '/' in argv[0] and not argv[0].startswith('/') and toolchain is None:
        raise ValueError('toolchain_required_for_relative_interpreter')
    if profile['runtime']['kind'] == 'python':
        if argv[0] not in {'python', 'python3', 'python3.12', '.venv/bin/python', '.venv/bin/pytest', 'pytest'}:
            raise ValueError('unsupported_profile_command')
        if toolchain is not None and (not isinstance(toolchain, dict) or toolchain.get('kind') != 'python' or toolchain.get('python') != '3.12'):
            raise ValueError('toolchain_profile_mismatch')
        if argv[0] in {'pytest', '.venv/bin/pytest'}:
            argv = ['/work/.venv/bin/python', '-m', 'pytest'] + argv[1:]
        elif argv[1:3] == ['-m', 'pytest']:
            argv[0] = '/work/.venv/bin/python'
        else:
            raise ValueError('unsupported_profile_command')
    elif profile['runtime']['kind'] == 'go':
        if toolchain is not None or argv[0] != 'go':
            raise ValueError('unsupported_profile_command')
    elif profile['runtime']['kind'] == 'rust':
        if toolchain is not None or argv[0] != 'cargo':
            raise ValueError('unsupported_profile_command')
    elif toolchain is not None:
        raise ValueError('unsupported_profile_command')
    elif argv[0] not in {'node', 'npm', 'npx'} and not (
            graded and profile['profile_id'] == 'linux-node-test-v1'
            and argv[0] in {'vitest', 'tsc', 'jest', 'tsx'}) and not (
            profile['profile_id'] == 'linux-node-pnpm-test-v1'
            and argv[0] in {'vitest', 'tsc', 'jest', 'tsx', 'pnpm'}):
        raise ValueError('unsupported_profile_command')
    if any(token.startswith(('/', '~')) or '..' in token.split('/') for token in argv[1:]):
        raise ValueError('verifier_external_source')
    return argv, env


def runtime_config(environment, *, command, timeout_s, toolchain=None, _graded=False):
    profile = environment['profile']
    limits = dict(profile['limits'])
    if type(timeout_s) not in (int, float) or not 1 <= timeout_s <= limits['timeout_s'] or int(timeout_s) != timeout_s:
        raise ValueError('unsupported_verification_timeout')
    limits['timeout_s'] = int(timeout_s)
    argv, env = _command(command, profile, toolchain, graded=_graded)
    return {'schema_version': 'ormas.oci-verifier.v2', 'image': profile['image'], 'platform': profile['platform'],
            'profile_id': profile['profile_id'], 'argv': argv, 'env': env, 'lock_files': environment['lock_files'],
            'acceptance_files': environment['acceptance_files'],
            'limits': limits, 'install_argv': list(profile['installer_argv']),
            **({'repository_gitlinks': validate_repository_gitlinks(environment['repository_gitlinks'])}
               if 'repository_gitlinks' in environment else {}),
            **({'service': _service(environment.get('service'))}
               if profile['profile_id'] == 'linux-node-browser-http-v1' else {})}


def graded_runtime_config(environment, *, command, timeout_s, toolchain=None):
    """Use the catalog-bound Graded mode; preserve legacy/Verified config bytes."""
    catalog = _load_support_catalog_cached(environment['catalog_digest'])
    graded = catalog.get('acceptance_level') == 'graded'
    config = runtime_config(
        environment, command=command, timeout_s=timeout_s, toolchain=toolchain, _graded=graded)
    if not graded:
        return config
    profile_id = config['profile_id']
    if profile_id not in {
            'linux-python-pytest-v1', 'linux-python-pytest-git-v1',
            'linux-node-test-v1', 'linux-node-pnpm-test-v1', 'linux-go-test-v1',
            'linux-cargo-test-v1'}:
        raise ValueError('graded_plain_command_requires_pytest')
    from .graded_verifier_runtime import RuntimeRefusal, structured_test_argv
    try:
        if profile_id in {'linux-node-test-v1', 'linux-node-pnpm-test-v1'} and (
                config['argv'][0] == 'npm'
                or config['argv'][:2] in (['pnpm', 'test'], ['pnpm', 'run'])):
            # package.json is projected only during preparation/execution. Its frozen
            # script is expanded there; here admit only the closed test shapes.
            argv = config['argv']
            manager = argv[0]
            if manager == 'pnpm' and profile_id != 'linux-node-pnpm-test-v1':
                raise RuntimeRefusal('unsupported_profile_command')
            if (argv[:2] not in ([manager, 'test'], [manager, 'run'])
                    or (argv[:2] == [manager, 'run'] and argv[2:3] != ['test'])):
                raise RuntimeRefusal('unsupported_profile_command')
            extra = argv[2:] if argv[:2] == [manager, 'test'] else argv[3:]
            if extra[:1] == ['--']:
                extra = extra[1:]

            def safe_path(value):
                return (bool(value) and not value.startswith(('-', '/', '~'))
                        and '..' not in value and '\\' not in value
                        and re.search(r'&&|\|\||[;|&<>`\r\n]|\$\(|\$\{', value) is None)

            index = 0
            while index < len(extra):
                argument = extra[index]
                if argument in {'-p', '--project'}:
                    if index + 1 >= len(extra) or not safe_path(extra[index + 1]):
                        raise RuntimeRefusal('unsupported_profile_command')
                    index += 2
                    continue
                if argument not in {'--silent', '--bail', '--run'} and not safe_path(argument):
                    raise RuntimeRefusal('unsupported_profile_command')
                index += 1
        else:
            report_path = ('/tmp/ormas-cargo-report.json'
                           if profile_id == 'linux-cargo-test-v1'
                           else '/tmp/ormas-go-report.json'
                           if profile_id == 'linux-go-test-v1'
                           else '/tmp/ormas-node-report.xml'
                           if profile_id in {'linux-node-test-v1', 'linux-node-pnpm-test-v1'}
                           else '/tmp/ormas-pytest-report.xml')
            argv, _ = structured_test_argv(config, None, report_path)
    except RuntimeRefusal as exc:
        raise ValueError(str(exc)) from None
    if len(argv) > 128:
        raise ValueError('invalid_candidate_argv')
    config['candidate_argv'] = list(config['argv'])
    return config


def _service(value):
    try:
        return validate_service(value)
    except RuntimeRefusal as exc:
        raise ValueError(str(exc)) from None


def graded_compiler_servable(catalog_digest=None):
    """Whether this release can serve the catalog's active Graded compiler."""
    catalog = (_load_support_catalog_cached(catalog_digest) if catalog_digest is not None
               else _load_support_catalog_cached(graded=True))
    if catalog.get('acceptance_level') != 'graded':
        return True
    try:
        compiler = _active_compiler(catalog)
    except ValueError:
        return False
    return _resolve_graded_compiler_source(compiler) is not None


# Linux MAX_ARG_STRLEN is 131_072 bytes per argument; half leaves 64 KiB of
# headroom while keeping the short -c commands used by unit tests unchanged.
_LINUX_ARG_STRLEN_SAFE_BYTES = 65_536


def prepare_python_c_stdin_handoff(argv, *, max_arg_bytes=_LINUX_ARG_STRLEN_SAFE_BYTES):
    """Move an oversized embedded Python -c source argument to standard input."""
    if (len(argv) >= 5
            and re.fullmatch(r'python(?:\d+(?:\.\d+)*[a-z]?)?',
                             os.path.basename(str(argv[0])), re.IGNORECASE) is not None
            and list(argv[1:4]) == ['-I', '-S', '-c']
            and len(str(argv[4]).encode('utf-8')) >= max_arg_bytes):
        return ([str(argv[0]), '-I', '-S', '-', *(str(x) for x in argv[5:])], str(argv[4]))
    return list(argv), None


def effective_command(config, *, catalog_digest=None):
    graded = 'candidate_argv' in config
    catalog = (_load_support_catalog_cached(catalog_digest, graded=True) if graded
               else _load_support_catalog_cached(catalog_digest))
    compiler = _active_compiler(catalog)
    source = _resolve_graded_compiler_source(compiler) if graded else _runtime_source()
    if source is None or hashlib.sha256(source.encode()).hexdigest() != compiler:
        raise ValueError('compiler_catalog_stale')
    encoded = base64.b64encode(json.dumps(config, sort_keys=True, separators=(',', ':')).encode()).decode()
    return shlex.join(['python3', '-I', '-S', '-c', source, encoded])


def _private_repository_access(access, catalog):
    if (not isinstance(access, dict)
            or access != {'visibility': 'private', 'sharing': 'shared-code-v1'}
            or 'private' not in catalog.get('repository_visibility', [])):
        raise ValueError('private_repository_sharing_required')


def execution_requirements(environment, config, *, languages, command_digest):
    profile = environment['profile']
    return {'schema_version': ('outcomes.execution-requirements.v2' if 'publication' in profile else 'outcomes.execution-requirements.v1'), 'catalog_digest': environment['catalog_digest'],
            'profile_id': profile['profile_id'], 'environment_digest': digest(environment),
            'verifier_profile_id': 'external-driver-v1', 'verifier_digest': command_digest,
            'protocol_versions': {'client': 2, 'miner': 2, 'validator': 2}, 'repository_visibility': environment.get('repository_access', {}).get('visibility', 'public'),
            'languages': _languages(languages, profile), **{key: profile[key] for key in
            ('os', 'arch', 'runtime', 'package_manager', 'browser', 'system_packages', 'services', 'network', 'workspace_mode')},
            'limits': config['limits'],
            **({'publication': dict(profile['publication'])} if 'publication' in profile else {}),
            **({'graded_custody': environment['graded_custody']} if 'graded_custody' in environment else {})}


def prepare_environment(selection, *, cwd, command, timeout_s, toolchain=None, graded=False, deadline=None):
    """Freeze a catalog profile and exact lock bytes; no installation or inference."""
    required = {'profile_id', 'lock_paths', 'languages'}
    if not isinstance(selection, dict) or not required <= selection.keys() or selection.keys() - required - {'acceptance_paths', 'service', 'repository_access', 'graded_custody', 'catalog_digest'}:
        raise ValueError('invalid_execution_environment')
    if 'graded_custody' in selection:
        custody = selection['graded_custody']
        if not isinstance(custody, str) or custody != 'operator_services':
            raise ValueError('invalid_execution_environment')
        if not graded or 'repository_access' not in selection:
            raise ValueError('graded_custody_scope_invalid')
    catalog_digest = selection.get('catalog_digest')
    if 'catalog_digest' in selection:
        if (not isinstance(catalog_digest, str)
                or re.fullmatch(r'sha256:[0-9a-f]{64}', catalog_digest) is None):
            raise ValueError('invalid_execution_environment')
        catalog = load_support_catalog(catalog_digest, graded=graded)
        if (digest(catalog) != catalog_digest
                or (catalog.get('acceptance_level') == 'graded') != bool(graded)):
            raise ValueError('unsupported_catalog_version')
        compiler = _active_compiler(catalog)
        if graded:
            servable = _resolve_graded_compiler_source(compiler) is not None
        else:
            servable = hashlib.sha256(_runtime_source().encode('utf-8')).hexdigest() == compiler
        if not servable:
            raise ValueError('compiler_catalog_stale')
    catalog, profile = _profile(selection['profile_id'], catalog_digest=catalog_digest, graded=graded)
    if 'repository_access' in selection:
        _private_repository_access(selection['repository_access'], catalog)
    if ('service' in selection) != (profile['profile_id'] == 'linux-node-browser-http-v1'):
        raise ValueError('invalid_candidate_service')
    if not isinstance(cwd, str) or not cwd:
        raise ValueError('public_base_preflight_required')
    languages = _languages(selection['languages'], profile)
    if selection['lock_paths'] != _lock_paths(profile):
        raise ValueError('unsupported_dependency_lock_layout')
    root = Path(cwd).resolve()
    locks = {}
    for name in _lock_paths(profile):
        try:
            locks[name] = _locked_file(root, name)
        except ValueError as exc:
            if (profile['lock_format'] == 'go-sum-v1' and name == 'go.sum'
                    and str(exc) == 'dependency_lock_unavailable'):
                lock_path = root / name
                if lock_path.exists() or lock_path.is_symlink():
                    raise
                try:
                    spec, _ = dependency_spec(profile['profile_id'], {'go.mod': locks['go.mod']})
                except RuntimeRefusal as parse_exc:
                    if str(parse_exc) == 'missing_go_checksum':
                        raise ValueError('dependency_lock_unavailable') from None
                    raise ValueError(str(parse_exc)) from None
                if spec:
                    raise ValueError('dependency_lock_unavailable') from None
                continue
            raise
    environment = {'schema_version': 'outcomes.execution-environment.v1', 'catalog_digest': digest(catalog),
                   'profile': copy.deepcopy(profile),
                   'lock_files': {name: hashlib.sha256(raw).hexdigest() for name, raw in locks.items()},
                   'acceptance_files': {}}
    if 'repository_access' in selection:
        environment['repository_access'] = dict(selection['repository_access'])
    if 'graded_custody' in selection:
        environment['graded_custody'] = selection['graded_custody']
    if 'service' in selection:
        environment['service'] = _service(selection['service'])
    build_config = graded_runtime_config if graded else runtime_config
    config = build_config(environment, command=command, timeout_s=timeout_s, toolchain=toolchain)
    # The draft's sibling profiles use only the Graded runtime's closed handlers.
    # Never expand the served runtime or alter Verified preparation.
    if graded:
        from .graded_verifier_runtime import (
            dependency_spec as parse_dependencies, structured_test_argv as test_arguments,
            RuntimeRefusal as runtime_refusal,
        )
    else:
        parse_dependencies, test_arguments, runtime_refusal = dependency_spec, structured_test_argv, RuntimeRefusal
    try:
        spec, _ = parse_dependencies(profile['profile_id'], locks)
        if toolchain is not None:
            pins = {p['name'].lower().replace('_', '-') + '==' + p['version'] for p in spec}
            if any(pin.lower().replace('_', '-') not in pins for pin in toolchain['pip_install']):
                raise ValueError('toolchain_profile_mismatch')
        if profile['browser']:
            lock = json.loads(locks['package-lock.json'])
            if lock['packages'].get('node_modules/@playwright/test', {}).get('version') != profile['browser']['driver_version']:
                raise ValueError('browser_driver_lock_mismatch')
        test_argv, kind = test_arguments(config, root, '/tmp/ormas-preflight.xml')
        # The ordinary case needs no new client ceremony: the named test paths
        # become the frozen driver. Support/config files can be named explicitly.
        if kind == 'tsc-noemit':
            project = test_argv[5:]
            selected = project[1:2] if project[:1] in (['-p'], ['--project']) else []
        elif kind == 'go-json':
            selected = go_test_selectors(test_argv)
        elif kind == 'cargo-json':
            selected = cargo_test_selectors(test_argv)
        else:
            offset = {
                'junit-file': 9, 'node-junit': 3, 'vitest-junit': 5,
                'jest-json': 5, 'playwright-json': 5,
            }[kind]
            if kind == 'node-junit' and test_argv[1:3] == ['--import', 'tsx']:
                offset = 5
            if profile['profile_id'] == 'linux-node-browser-http-v1':
                offset += 1
            selected = [p.split('::')[0] for p in test_argv[offset:]]
        paths = selection.get('acceptance_paths', selected)
        if kind == 'go-json' and 'acceptance_paths' not in selection:
            paths = go_test_files(root, paths)
        if kind == 'cargo-json' and 'acceptance_paths' not in selection:
            paths = cargo_test_files(root, paths)
        if kind == 'tsc-noemit' and 'acceptance_paths' not in selection and not paths:
            # Whole-project TypeScript checks have no test selectors. Freeze the
            # guaranteed manifest rather than inventing a source-file selection.
            paths = ['package.json']
        if not isinstance(paths, list) or not paths or any(not isinstance(p, str) or not p for p in paths):
            raise ValueError('acceptance_paths_required')
        names = set()
        for name in paths:
            if name.startswith(('/', '~')) or any(p in ('', '.', '..', '.git', '.venv', 'node_modules') for p in name.split('/')) or '\\' in name:
                raise ValueError('invalid_acceptance_path')
            target = root / name
            if target.is_symlink():
                raise ValueError('acceptance_symlink')
            if target.is_dir():
                for child in target.rglob('*'):
                    if child.is_symlink():
                        raise ValueError('acceptance_symlink')
                    if child.is_file():
                        names.add(child.relative_to(root).as_posix())
            else:
                names.add(name)
        coverage = paths if kind == 'go-json' else selected
        if not names or len(names) > 1000 or not all(any(n == p or n.startswith(p.rstrip('/') + '/') for n in names) for p in coverage):
            raise ValueError('named_tests_must_be_frozen')
        environment['acceptance_files'] = _validate_acceptance_files({
            name: hashlib.sha256(_locked_file(root, name)).hexdigest()
            for name in sorted(names)
        })
        config['acceptance_files'] = environment['acceptance_files']
    except runtime_refusal as exc:
        raise ValueError(str(exc)) from None
    # Reject unsafe frozen driver bytes before resolving or invoking a host Git
    # executable. Only accepted material proceeds to repository inspection.
    # Freeze only pointers in this repository's committed tree. No submodule
    # URL is consulted, and no recursively owned repository is fetched.
    # A symlinks-False profile refuses any tracked symlink before anything is frozen.
    features = profile.get('repository_features', {})
    pointers = features.get('submodules') == 'uninitialized-pointers-v1'
    if pointers or features.get('symlinks') is False:
        links = {}
        git_timeout = 120.0
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise ValueError('verification_timeout')
            git_timeout = min(120.0, remaining)
        try:
            ls_out = (
                public_git(['ls-tree', '-rz', '--full-tree', 'HEAD'], cwd=root, timeout_s=git_timeout)
                if deadline is not None
                else public_git(['ls-tree', '-rz', '--full-tree', 'HEAD'], cwd=root)
            )
        except subprocess.TimeoutExpired:
            raise ValueError('verification_timeout') from None
        for entry in ls_out.split(b'\0'):
            if entry:
                metadata, path = entry.split(b'\t', 1)
                mode, kind, oid = metadata.decode('ascii').split()
                if mode == '120000' and features.get('symlinks') is False:
                    raise ValueError('tracked_symlink_unsupported')
                if pointers and mode == '160000':
                    if kind != 'commit':
                        raise ValueError('invalid_repository_gitlinks')
                    links[path.decode('utf-8')] = oid
        if links:
            environment['repository_gitlinks'] = validate_repository_gitlinks(links)
            # The frozen pointers are part of the runtime config.
            config = build_config(environment, command=command, timeout_s=timeout_s, toolchain=toolchain)
    # Local AND deferred preparation refuse a base the runtime's
    # snapshot would refuse, by its own cause, without Docker or the base test.
    refusal = (
        source_fit_refusal(config, cwd=str(root), deadline=deadline)
        if deadline is not None
        else source_fit_refusal(config, cwd=str(root))
    )
    if refusal is not None:
        raise ValueError(refusal)
    requirements = execution_requirements(environment, config, languages=languages, command_digest='sha256:' + '0' * 64)
    return environment, config, requirements


# The runtime's installed-artifact roots (``_snapshot``); parity is pinned by
# tests/mcp_server/test_prepare_source_fit.py against both runtime copies.
_RUNTIME_INSTALLED_ROOTS = frozenset({'.venv', 'venv', 'node_modules', '.ormas-install', '.ormas-cache'})


_PUBLIC_GIT_HARDENING_FLAGS = (
    '-c', 'core.symlinks=false',
    '-c', 'core.autocrlf=false',
    '-c', 'core.eol=lf',
    '-c', 'filter.lfs.smudge=',
    '-c', 'filter.lfs.process=',
    '-c', 'http.followRedirects=false',
    '-c', 'protocol.file.allow=never',
    '-c', 'protocol.ext.allow=never',
)


def _kill_posix_process_group(proc):
    """Terminate a POSIX session group (SIGTERM -> SIGKILL) including surviving helpers."""
    pgid = proc.pid
    with suppress(OSError):
        os.killpg(pgid, signal.SIGTERM)
    grace_end = time.monotonic() + 0.3
    while time.monotonic() < grace_end:
        if proc.poll() is None:
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=0.02)
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            if proc.poll() is not None:
                break
        except OSError:
            break
        time.sleep(0.02)
    with suppress(OSError):
        os.killpg(pgid, signal.SIGKILL)
    with suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=2.0)


def _run_git_with_group_cleanup(argv, *, cwd, env, timeout_s, merge_stderr=False, input_bytes=None):
    """Run Git with bounded timeout; on POSIX isolate and reap the whole process group."""
    if timeout_s <= 0:
        raise subprocess.TimeoutExpired(argv, 0)
    stderr_target = subprocess.STDOUT if merge_stderr else subprocess.PIPE
    if os.name == 'nt':
        kwargs = {
            'cwd': cwd, 'env': env,
            'stdout': subprocess.PIPE, 'stderr': stderr_target,
            'timeout': timeout_s, 'check': False,
        }
        if input_bytes is None:
            kwargs['stdin'] = subprocess.DEVNULL
        else:
            kwargs['input'] = input_bytes
        return subprocess.run(argv, **kwargs)
    stdin_target = subprocess.DEVNULL if input_bytes is None else subprocess.PIPE
    proc = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=stdin_target,
        stdout=subprocess.PIPE, stderr=stderr_target,
        start_new_session=True,
    )
    try:
        stdout_bytes, stderr_bytes = proc.communicate(input=input_bytes, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_posix_process_group(proc)
        raise
    except BaseException:
        _kill_posix_process_group(proc)
        raise
    return subprocess.CompletedProcess(
        argv, proc.returncode, stdout=stdout_bytes, stderr=stderr_bytes,
    )


def source_fit_refusal(config, *, cwd, deadline=None):
    """The runtime ``_snapshot`` refusal this clean base would hit, else None.

    Inspects the checkout's Git top-level (the tree the verifier copies), not a
    subdirectory the client named. Mirrors ``_snapshot`` membership and limits
    in its order (exclusion overrides, ``ls-files --cached --others
    --exclude-standard``, frozen gitlinks, file limit, installed artifacts,
    regular files, the profile's ``source_max_bytes``/``max_bytes``, frozen
    locks present and unchanged) with the runtime's cause names. Portable:
    plain ``subprocess.run`` on Windows and process-group cleanup on POSIX,
    no pipe selectors or descriptor-relative opens, so native Windows deferred
    preparation works. Copies nothing and starts no container.
    """
    if 'candidate_argv' in config:
        from . import graded_verifier_runtime as runtime
    else:
        from . import verifier_runtime as runtime
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(Path.home()),
           "LANG": "C.UTF-8", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    if os.name == 'nt':
        env.update({k: os.environ[k] for k in ('SYSTEMROOT', 'PATHEXT', 'USERPROFILE') if k in os.environ})
    source_deadline = time.monotonic() + config['limits']['timeout_s']
    effective_deadline = min(source_deadline, deadline) if deadline is not None else source_deadline
    try:
        code, top = _inventory_git(runtime, ['rev-parse', '--show-toplevel'],
                                   cwd=Path(cwd).resolve(), deadline=effective_deadline, cap=4096, env=env)
        if code or not top.strip():
            return 'source_inventory_unavailable'
        _inspect_snapshot(runtime, Path(os.fsdecode(top.strip())).resolve(), config, effective_deadline, env)
    except runtime.RuntimeRefusal as exc:
        return str(exc)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return 'source_inventory_unavailable'
    return None


def _inventory_git(runtime, args, *, cwd, deadline, cap, env, warnings=None):
    """Portable stand-in for the runtime's ``_bounded`` git reads (stderr merged).

    With ``warnings`` (a list), stderr is kept apart and appended there instead.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise runtime.RuntimeRefusal('verification_timeout')
    base_argv = list(runtime.safe_git_argv(*args))
    argv = [base_argv[0], *_PUBLIC_GIT_HARDENING_FLAGS, *base_argv[1:]]
    try:
        completed = _run_git_with_group_cleanup(
            argv, cwd=cwd, env=env, timeout_s=remaining, merge_stderr=(warnings is None),
        )
    except subprocess.TimeoutExpired:
        raise runtime.RuntimeRefusal('verification_timeout') from None
    if len(completed.stdout) + len(completed.stderr or b'') > cap:
        raise runtime.RuntimeRefusal('verification_output_limit')
    if warnings is not None and completed.stderr:
        warnings.append(completed.stderr)
    return completed.returncode, completed.stdout


def _source_entry(source, name, refuse, readable_dirs):
    """``lstat`` of a listed path, refusing what the runtime's ``_source_file`` refuses.

    FileNotFoundError (absent) propagates; a non-directory parent raises
    NotADirectoryError, and an unreadable parent raises PermissionError, as the
    runtime's readable no-follow directory open would fail. Each directory is
    probed once with ``os.scandir``, which also works on Windows.
    """
    parts = name.split('/')
    if not name or any(p in ('', '.', '..', '.git') for p in parts) or '\\' in name:
        raise refuse('unsupported_source_path')
    path = source
    for part in parts[:-1]:
        path = path / part
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            raise NotADirectoryError(name)
        if path not in readable_dirs:
            with os.scandir(path):
                pass
            readable_dirs.add(path)
    return path / parts[-1], os.lstat(path / parts[-1])


def _inspect_snapshot(runtime, source, cfg, deadline, env):
    refuse = runtime.RuntimeRefusal
    code, local_excludes = _inventory_git(
        runtime, ['config', '--local', '--includes', '--get', 'core.excludesFile'],
        cwd=source, deadline=deadline, cap=4096, env=env)
    if code == 0 and local_excludes.strip():
        raise refuse('repository_exclusion_override_unsupported')
    code, exclude_path = _inventory_git(runtime, ['rev-parse', '--git-path', 'info/exclude'],
                                        cwd=source, deadline=deadline, cap=4096, env=env)
    if code:
        raise refuse('source_inventory_unavailable')
    path = Path(os.fsdecode(exclude_path.strip()))
    if not path.is_absolute():
        path = source / path
    if path.exists():
        if path.is_symlink() or path.stat().st_size > 65536:
            raise refuse('repository_exclusion_override_unsupported')
        if any(line.strip() and not line.lstrip().startswith('#') for line in path.read_text().splitlines()):
            raise refuse('repository_exclusion_override_unsupported')
    listing_warnings = []
    code, raw = _inventory_git(runtime, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
                               cwd=source, deadline=deadline, cap=4 * 1024 * 1024, env=env,
                               warnings=listing_warnings)
    if code:
        raise refuse('source_inventory_unavailable')
    if listing_warnings:
        # Git could not read part of the tree (for example an unreadable
        # directory). The runtime merges this text into its file list and then
        # fails or silently drops a file; neither is a faithful copy.
        raise refuse('unsupported_source_file')
    names = sorted(set(os.fsdecode(n) for n in raw.split(b'\0') if n))
    gitlinks = runtime.validate_repository_gitlinks(cfg.get('repository_gitlinks', {}))
    if _indexed_gitlinks(runtime, source, deadline, env) != gitlinks:
        raise refuse('repository_gitlink_changed')
    if len(names) > cfg['limits']['max_files']:
        raise refuse('source_file_limit')
    byte_limit = cfg['limits'].get('source_max_bytes', cfg['limits']['max_bytes'])
    locks = cfg.get('lock_files', {})
    fingerprints = {}
    readable_dirs = {source}
    total = 0
    for name in names:
        if name.split('/')[0] in _RUNTIME_INSTALLED_ROOTS:
            raise refuse('source_installed_artifacts_refused')
        if time.monotonic() >= deadline:
            raise refuse('verification_timeout')
        if name in gitlinks:
            _empty_gitlink(source, name, refuse, readable_dirs)
            fingerprints[name] = 'gitlink:' + gitlinks[name]
            continue
        try:
            path, info = _source_entry(source, name, refuse, readable_dirs)
        except FileNotFoundError:
            continue  # A deleted file is absent in the runtime's copy too.
        except OSError:
            raise refuse('unsupported_source_file') from None
        if not stat.S_ISREG(info.st_mode):
            raise refuse('unsupported_source_file')
        try:
            with open(path, 'rb'):
                pass  # The runtime opens every file for reading before copying.
        except OSError:
            raise refuse('unsupported_source_file') from None
        total += info.st_size
        if total > byte_limit:
            raise refuse('source_byte_limit')
        if name in locks:
            fingerprints[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    for name in gitlinks:
        _empty_gitlink(source, name, refuse, readable_dirs)
    # The runtime fingerprints every copied file; a frozen lock that is
    # ignored, untracked, absent or changed is not in its copy.
    for name, expected in locks.items():
        if fingerprints.get(name) != expected:
            raise refuse('dependency_lock_changed')


def _indexed_gitlinks(runtime, source, deadline, env):
    code, raw = _inventory_git(runtime, ['ls-files', '--stage', '-z'],
                               cwd=source, deadline=deadline, cap=4 * 1024 * 1024, env=env)
    if code:
        raise runtime.RuntimeRefusal('source_inventory_unavailable')
    links = {}
    for entry in raw.split(b'\0'):
        if not entry:
            continue
        metadata, path = entry.split(b'\t', 1)
        mode, oid, stage = metadata.split()
        if mode == b'160000':
            if stage != b'0':
                raise runtime.RuntimeRefusal('repository_gitlink_changed')
            links[os.fsdecode(path)] = oid.decode('ascii')
    return runtime.validate_repository_gitlinks(links)


def _empty_gitlink(source, name, refuse, readable_dirs):
    try:
        path, info = _source_entry(source, name, refuse, readable_dirs)
    except FileNotFoundError:
        return
    except OSError:
        raise refuse('repository_gitlink_materialized') from None
    if not stat.S_ISDIR(info.st_mode):
        raise refuse('repository_gitlink_materialized')
    try:
        with os.scandir(path) as entries:
            if next(entries, None) is not None:
                raise refuse('repository_gitlink_materialized')
    except OSError:
        raise refuse('repository_gitlink_materialized') from None


def has_public_execution(packet):
    return isinstance(packet, dict) and (bool(PUBLIC_FIELDS & packet.keys()) or
        isinstance(packet.get('verifier_profile'), dict) and packet['verifier_profile'].get('execution_mode') == 'oci-v1')


def validate_gitlink_scope(environment, allowed_paths):
    """Opaque repository pointers cannot be delivered, read as locks, or tested.

    A glob's fixed directory prefix bounds its possible matches. Broad patterns
    are refused when that prefix overlaps a pointer; no repository traversal is
    needed to decide whether a task could address unavailable source.
    """
    links = environment.get('repository_gitlinks', {})
    if not links:
        return
    if not isinstance(allowed_paths, list) or any(not isinstance(p, str) for p in allowed_paths):
        raise ValueError('invalid_allowed_paths')
    paths = [*allowed_paths, *environment['lock_files'], *environment['acceptance_files']]
    for path in paths:
        components = []
        for part in path.split('/'):
            if any(char in part for char in '*?['):
                break
            if part not in ('', '.'):
                components.append(part)
        prefix = '/'.join(components)
        if any(not prefix or prefix == link or prefix.startswith(link + '/')
               or link.startswith(prefix + '/') for link in links):
            raise ValueError('repository_gitlink_scope_unsupported')


def validate_public_execution_packet(packet, *, allow_revoked_compiler=False):
    """Recompile, don't trust client-supplied executable or preflight identities.

    ``allow_revoked_compiler`` binds the packet to the compiler its frozen catalog
    names whether or not that compiler still holds execution approval; every other
    check runs unchanged. Only settled-job accounting reads use it (the reward
    scorer judging a paid receipt against its frozen acceptance); anything that
    claims, leases, executes or repairs keeps the default and stays refused.
    """
    if not isinstance(packet, dict) or not PUBLIC_FIELDS <= packet.keys():
        raise ValueError('public_execution_contract_required')
    environment = packet['execution_environment']
    fields = {'schema_version', 'catalog_digest', 'profile', 'lock_files', 'acceptance_files'}
    if isinstance(environment, dict) and isinstance(environment.get('profile'), dict) and environment['profile'].get('profile_id') == 'linux-node-browser-http-v1':
        fields.add('service')
    if isinstance(environment, dict) and 'repository_access' in environment:
        fields.add('repository_access')
    if isinstance(environment, dict) and 'repository_gitlinks' in environment:
        fields.add('repository_gitlinks')
    if isinstance(environment, dict) and 'graded_custody' in environment:
        fields.add('graded_custody')
    if not isinstance(environment, dict) or set(environment) != fields:
        raise ValueError('invalid_execution_environment')
    if environment['schema_version'] != 'outcomes.execution-environment.v1' or not isinstance(environment['profile'], dict):
        raise ValueError('invalid_execution_environment')
    if 'graded_custody' in environment:
        custody = environment['graded_custody']
        if not isinstance(custody, str) or custody != 'operator_services':
            raise ValueError('invalid_execution_environment')
        if 'repository_access' not in environment or not (
                packet.get('acceptance_level') == 'graded' or 'graded_contract' in packet):
            raise ValueError('graded_custody_scope_invalid')
    catalog, profile = _profile(environment['profile'].get('profile_id'), environment['catalog_digest'])
    if environment['catalog_digest'] != digest(catalog) or environment['profile'] != profile:
        raise ValueError('execution_catalog_changed')
    compiler = _frozen_compiler(catalog) if allow_revoked_compiler else _active_compiler(catalog)
    if 'repository_access' in environment:
        _private_repository_access(environment['repository_access'], catalog)
    if 'repository_gitlinks' in environment:
        if profile.get('repository_features', {}).get('submodules') != 'uninitialized-pointers-v1':
            raise ValueError('repository_gitlinks_unsupported')
        try:
            validate_repository_gitlinks(environment['repository_gitlinks'])
        except RuntimeRefusal as exc:
            raise ValueError(str(exc)) from None
    locks = environment['lock_files']
    if not _lock_files_match(profile, locks) or any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in locks.values()):
        raise ValueError('invalid_dependency_locks')
    files = _validate_acceptance_files(environment['acceptance_files'])
    vp, req, policy = packet.get('verifier_profile'), packet.get('execution_requirements'), packet.get('execution_policy')
    if not isinstance(vp, dict) or not isinstance(req, dict) or not isinstance(policy, dict):
        raise ValueError('public_execution_contract_required')
    validate_gitlink_scope(environment, policy.get('allowed_paths'))
    limits = req.get('limits')
    if not isinstance(limits, dict) or type(limits.get('timeout_s')) is not int:
        raise ValueError('invalid_runtime_limits')
    graded = packet.get('acceptance_level') == 'graded' or 'graded_contract' in packet
    if catalog.get('acceptance_level') == 'graded' and not graded:
        raise ValueError('graded_compiler_requires_graded_packet')
    build_config = graded_runtime_config if catalog.get('acceptance_level') == 'graded' else runtime_config
    config = build_config(environment, command=vp.get('original_command'), timeout_s=limits['timeout_s'], toolchain=packet.get('toolchain'))
    expected_command = packet.get('verification_command')
    if not isinstance(expected_command, str):
        raise ValueError('verifier_compiler_mismatch')
    encoded = base64.b64encode(json.dumps(config, sort_keys=True, separators=(',', ':')).encode()).decode()
    try:
        source = (_resolve_graded_compiler_source(compiler)
                  if 'candidate_argv' in config else _runtime_source())
    except (OSError, UnicodeDecodeError):
        source = None
    candidate = (shlex.join(['python3', '-I', '-S', '-c', source, encoded])
                 if source is not None and hashlib.sha256(source.encode()).hexdigest() == compiler else None)
    if candidate != expected_command:
        prefix = 'python3 -I -S -c '
        suffix = ' ' + shlex.quote(encoded)
        if (len(expected_command) < len(prefix) + len(suffix)
                or not expected_command.startswith(prefix) or not expected_command.endswith(suffix)):
            raise ValueError('verifier_compiler_mismatch')
        quoted_source = expected_command[len(prefix):len(expected_command) - len(suffix)]
        if len(quoted_source) >= 2 and quoted_source[0] == "'" and quoted_source[-1] == "'":
            candidate_source = quoted_source[1:-1].replace("'\"'\"'", "'")
        else:
            candidate_source = quoted_source
        if (shlex.join(['python3', '-I', '-S', '-c', candidate_source, encoded]) != expected_command
                or hashlib.sha256(candidate_source.encode()).hexdigest() != compiler):
            raise ValueError('verifier_compiler_mismatch')
    sha = hashlib.sha256(expected_command.encode()).hexdigest()
    # int == float in Python, so packets written as 600.0 (pre-2026-10-09 clients) and 600 both pass.
    if vp != {'schema_version': 'outcomes.verifier-profile.v1', 'profile_id': 'external-driver-v1',
              'original_command': vp['original_command'], 'generated_command_sha256': sha,
              'timeout_s': config['limits']['timeout_s'], 'max_files': config['limits']['max_files'],
              'max_bytes': config['limits']['max_bytes'], 'execution_mode': 'oci-v1', 'assertion_failure_exit_code': 86}:
        raise ValueError('verifier_profile_mismatch')
    expected = execution_requirements(environment, config, languages=req.get('languages'), command_digest='sha256:' + sha)
    if req != expected or not isinstance(packet.get('task_features'), dict) or packet['task_features'].get('languages') != req['languages']:
        raise ValueError('execution_requirements_mismatch')
    if (graded and expected['repository_visibility'] == 'public'
            and GRADED_PUBLIC_PRIVATE_FIELDS & packet.keys()):
        raise ValueError('graded_public_form_private_binding')
    immutable = policy.get('immutable_paths')
    if not isinstance(immutable, list) or any(not isinstance(p, str) for p in immutable):
        raise ValueError('invalid_immutable_paths')
    if any(not any(path == rule or path.startswith(rule.rstrip('/') + '/') for rule in immutable) for path in locks):
        raise ValueError('dependency_locks_must_be_immutable')
    if any(not any(path == rule or path.startswith(rule.rstrip('/') + '/') for rule in immutable) for path in files):
        raise ValueError('acceptance_files_must_be_immutable')
    # v2 (proven locally by the preparer) is byte-compatible with the
    # original closed shape; v3's remote/deferred
    # preflight) is a SEPARATE closed shape asserting only that the miner has
    # not yet run the base — never treated as red/failing evidence, and never
    # accepted with any extra, missing, or mismatched key.
    verify_base = packet.get('verify_base')
    v2 = {'schema_version': 'outcomes.base-preflight.v2', 'source': 'packet',
          'outcome': 'assertion_failed', 'verifier_digest': expected['verifier_digest'],
          'environment_digest': expected['environment_digest'], 'base_sha': policy.get('repo_base_sha')}
    v3 = {'schema_version': 'outcomes.base-preflight.v3', 'source': 'deferred',
          'outcome': 'not_run', 'reason': 'client_preflight_deferred',
          'verifier_digest': expected['verifier_digest'],
          'environment_digest': expected['environment_digest'], 'base_sha': policy.get('repo_base_sha')}
    if graded:
        # Graded freezes regression observations, not proof of an acceptance
        # assertion. Keep the Verified v2/v3 preimages and compiler unchanged.
        contract = packet.get('graded_contract')
        if (packet.get('acceptance_level') != 'graded' or not isinstance(contract, dict)
                or not isinstance(contract.get('digest'), str)
                or re.fullmatch('[0-9a-f]{64}', contract['digest']) is None
                or contract.get('base_sha') != policy.get('repo_base_sha')
                or contract.get('immutable_paths') != immutable
                or contract.get('regression_commands') != [vp['original_command']]):
            raise ValueError('graded_base_preflight_required')
        statuses = contract.get('regression_base_status')
        if (not isinstance(statuses, dict) or set(statuses) != {vp['original_command']}
                or any(status not in ('green', 'red', 'unknown') for status in statuses.values())):
            raise ValueError('graded_base_preflight_required')
        deferred = isinstance(verify_base, dict) and verify_base.get('source') == 'deferred'
        if any(status not in (('unknown',) if deferred else ('green', 'red')) for status in statuses.values()):
            raise ValueError('graded_base_preflight_required')
        # Commit the whole contract mapping, including its canonical contract
        # digest. The gateway independently validates GradedContract semantics;
        # this stdlib wire validator must also detect body/digest substitution.
        evidence = {
            'schema_version': 'outcomes.graded-base-preflight.v1',
            'source': 'deferred' if deferred else 'packet',
            'outcome': 'not_run' if deferred else 'observed',
            **({'reason': 'client_preflight_deferred'} if deferred else {}),
            'verifier_digest': expected['verifier_digest'],
            'environment_digest': expected['environment_digest'],
            'base_sha': policy.get('repo_base_sha'), 'contract_digest': digest(contract),
            'regression_base_status': statuses,
        }
        if verify_base != evidence:
            raise ValueError('graded_base_preflight_required')
    elif verify_base != v2 and verify_base != v3:
        raise ValueError('public_base_preflight_required')
    return expected


def _trusted_tool(name):
    try:
        return trusted_executable(name)
    except TrustedExecutableUnavailable as exc:
        raise ValueError(f'trusted {name} executable unavailable') from exc


def _git_environment():
    git = _trusted_tool('git')
    environment = {'PATH': str(git.parent), 'HOME': '/nonexistent',
                   'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_SYSTEM': os.devnull,
                   'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0',
                   'GIT_NO_REPLACE_OBJECTS': '1'}
    gate = os.environ.get('ORMAS_NITRO_GATE_URL')
    if gate is not None:
        environment['https_proxy'] = gate
    return environment


def _isolated_git(args, *, cwd, env, timeout_s=120, input_bytes=None):
    git = _trusted_tool('git')
    argv = [str(git), '--literal-pathspecs', '-c', 'credential.helper=', '-c', 'core.hooksPath=' + os.devnull,
        '-c', 'core.fsmonitor=false', '-c', 'protocol.ext.allow=never',
        '-c', 'protocol.file.allow=never', *args]
    run_kwargs = {'cwd': str(cwd), 'env': env, 'timeout_s': timeout_s}
    if input_bytes is not None:
        run_kwargs['input_bytes'] = input_bytes
    proc = _run_git_with_group_cleanup(argv, **run_kwargs)
    if proc.returncode != 0:
        raise ValueError('public Git operation failed') from subprocess.CalledProcessError(
            proc.returncode, 'git', stderr=proc.stderr)
    return proc.stdout


def public_git(args, *, cwd, index_file=None, timeout_s=120, input_bytes=None, extra_env=None):
    """Credential-free Git never borrows host config, hooks or URL rewrites."""
    env = _git_environment()
    env['GIT_LFS_SKIP_SMUDGE'] = '1'
    if index_file is not None:
        env['GIT_INDEX_FILE'] = str(index_file)
    if extra_env is not None:
        env.update(extra_env)
    return _isolated_git(
        [*_PUBLIC_GIT_HARDENING_FLAGS, *args],
        cwd=cwd, env=env, timeout_s=timeout_s, input_bytes=input_bytes,
    )


# api.github.com/meta, 2026-09-25. Rotation requires a reviewed runtime update.
_GITHUB_HOST_KEY = 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n'


_APP_READ_FIELDS = frozenset({'kind', 'scope', 'repository_url', 'repository_id', 'token', 'expires_at'})


def _app_read_expiry(credential):
    try:
        expiry = datetime.fromisoformat(credential['expires_at'])
    except (TypeError, ValueError):
        expiry = None
    if expiry is None or expiry.tzinfo is None:
        raise ValueError('private_repository_read_access_required')
    return expiry


def _validate_app_read(repo_url, credential):
    """A GitHub App read token binds one frozen repository URL and id until its expiry."""
    repository_id, token = credential.get('repository_id'), credential.get('token')
    if (set(credential) != _APP_READ_FIELDS or credential.get('scope') != 'read'
            or credential.get('repository_url') != repo_url
            or type(repository_id) is not int or repository_id <= 0
            or not isinstance(token, str) or not re.fullmatch(r'[\x21-\x7e]+', token)):
        raise ValueError('private_repository_read_access_required')
    if _app_read_expiry(credential) <= datetime.now(timezone.utc):
        # Refresh belongs to the authenticated lease; never fall back to an anonymous read.
        raise ValueError('private_repository_read_access_expired')


def validate_repository_credential(visibility, repo_url, credential):
    if (not isinstance(repo_url, str) or not re.fullmatch(
            r'https://github\.com/[a-z0-9-]+/[a-z0-9_.-]+\.git', repo_url)):
        raise ValueError('repository_url_invalid')
    if visibility == 'public':
        if credential is not None:
            raise ValueError('public repository credential forbidden')
    elif visibility == 'private':
        if isinstance(credential, Mapping) and credential.get('kind') == 'github_app_read_token':
            _validate_app_read(repo_url, credential)
        elif (not isinstance(credential, Mapping)
                or set(credential) != {'kind', 'scope', 'private_key', 'fingerprint', 'repository_url'}
                or credential.get('kind') != 'ssh_deploy_key' or credential.get('scope') != 'read'
                or credential.get('repository_url') != repo_url
                or not isinstance(credential.get('private_key'), str)
                or not credential['private_key'].startswith('-----BEGIN OPENSSH PRIVATE KEY-----')
                or len(credential['private_key']) > 32768
                or not isinstance(credential.get('fingerprint'), str)
                or not credential['fingerprint'].startswith('SHA256:')):
            raise ValueError('private_repository_read_access_required')
    else:
        raise ValueError('repository_visibility_invalid')


# Forwards one Git credential request to the parent's private channel. It never
# holds the token between calls and ignores store/erase.
_APP_READ_HELPER = """import socket, sys
if sys.argv[2:] == ['get']:
    with socket.socket(socket.AF_UNIX) as channel:
        channel.connect(sys.argv[1])
        channel.sendall(sys.stdin.buffer.read())
        channel.shutdown(socket.SHUT_WR)
        sys.stdout.buffer.write(channel.makefile('rb').read())
"""
# The only HTTP settings allowed to reach the authenticated repository URL.
_APP_READ_HTTP = {('http.extraheader', ''), ('http.followredirects', 'false')}


def _app_read_flags(repo_url, helper):
    # URL-specific keys outrank general ones, so reset extraHeader and redirects at
    # the exact repository URL too. The empty helper in _isolated_git runs first.
    flags = ['core.askPass=', 'credential.helper=' + helper, 'credential.useHttpPath=true']
    for prefix in ('http.', 'http.' + repo_url + '.'):
        flags += [prefix + 'followRedirects=false', prefix + 'extraHeader=']
    return [part for flag in flags for part in ('-c', flag)]


def _app_read_http_is_exact(flags, *, cwd, env, repo_url):
    """Local config may not add a proxy, TLS or other HTTP setting for the authenticated URL."""
    try:
        output = _isolated_git([*flags, 'config', '--get-urlmatch', 'http', repo_url], cwd=cwd, env=env)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return {line.partition(' ')[::2] for line in output.decode().splitlines()} == _APP_READ_HTTP


def _app_read_url_is_exact(flags, *, cwd, env, repo_url):
    """No insteadOf rule may rewrite the frozen URL; Git applies any rule whose value prefixes it."""
    # credential.useHttpPath is always set, so Git exits 0 even when no rule exists.
    output = _isolated_git([*flags, 'config', '--null', '--get-regexp',
                            r'^(url\..*\.insteadof|credential\.usehttppath)$'], cwd=cwd, env=env)
    for entry in output.decode('utf-8', 'surrogateescape').split('\0'):
        key, _, prefix = entry.partition('\n')
        if key.startswith('url.') and repo_url.startswith(prefix):
            return False
    return True


def _release_app_read(listener, wake, binding, token, expiry, exact):
    """Answer helper requests; release only for the exact protocol, host and path."""
    while True:
        ready, _, _ = select.select([listener, wake], [], [])
        if wake in ready:
            return
        channel, _ = listener.accept()
        # A helper that exits early costs only its own request.
        with channel, suppress(OSError):
            request = channel.makefile('rb').read().decode('utf-8', 'replace')
            fields = dict(line.partition('=')[::2] for line in request.splitlines())
            if ((fields.get('protocol'), fields.get('host'), fields.get('path')) == binding
                    and datetime.now(timezone.utc) < expiry and exact()):
                channel.sendall(f'username=x-access-token\npassword={token}\n'.encode())


def _app_read_git(args, *, cwd, repo_url, token, expiry):
    """Run Git with a per-call credential helper backed by an in-process channel."""
    parts = urlsplit(repo_url)
    nitro = 'ORMAS_NITRO_GATE_URL' in os.environ
    repository_path = parts.path.lstrip('/')
    binding = (parts.scheme, parts.netloc, repository_path.rstrip('/') if nitro else repository_path)
    env = _git_environment()
    with tempfile.TemporaryDirectory(prefix='ormas-read-') as directory, ExitStack() as cleanup:
        helper = Path(directory) / 'helper.py'
        endpoint_path = Path(directory) / 'channel'
        if len(os.fsencode(endpoint_path)) >= 108:
            base = '/tmp' if os.path.isdir('/tmp') and os.access('/tmp', os.W_OK) else directory
            socket_directory = tempfile.mkdtemp(prefix='ormas-read-channel-', dir=base)
            cleanup.callback(shutil.rmtree, socket_directory)
            endpoint_path = Path(socket_directory) / 'channel'
        if len(os.fsencode(endpoint_path)) >= 108:
            raise OSError(errno.ENAMETOOLONG, 'AF_UNIX path too long')
        endpoint = str(endpoint_path)
        fd = os.open(helper, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(_APP_READ_HELPER)
        flags = _app_read_flags(repo_url, '!' + shlex.join([sys.executable, '-I', str(helper), endpoint]))
        if nitro:
            try:
                url_exact = _app_read_url_is_exact(flags, cwd=cwd, env=env, repo_url=repo_url)
            except (OSError, ValueError, subprocess.SubprocessError):
                url_exact = None
            if url_exact is None:
                raise ValueError('private_repository_http_config')
        else:
            url_exact = _app_read_url_is_exact(flags, cwd=cwd, env=env, repo_url=repo_url)
        if not url_exact:
            raise ValueError('private_repository_url_rewritten')
        def http_exact():
            if not _app_read_http_is_exact(flags, cwd=cwd, env=env, repo_url=repo_url):
                return False
            transport_root = repo_url.rstrip('/') + '/'
            return not nitro or _app_read_http_is_exact(
                flags, cwd=cwd, env=env, repo_url=transport_root)

        if nitro:
            try:
                output = _isolated_git([*flags, 'config', '--null', '--list'], cwd=cwd, env=env)
                entries = output.split(b'\0')
            except (OSError, ValueError, subprocess.SubprocessError):
                entries = None
            if entries is None:
                raise ValueError('private_repository_http_config')
            for entry in entries:
                key, _, _ = entry.partition(b'\n')
                if key.startswith(b'remote.'):
                    subsection, separator, _ = key.removeprefix(b'remote.').rpartition(b'.')
                    if separator and subsection == repo_url.encode():
                        raise ValueError('private_repository_url_rewritten')
            try:
                exact = http_exact()
            except (OSError, ValueError, subprocess.SubprocessError):
                exact = False
            if not exact:
                raise ValueError('private_repository_http_config')
        if nitro and args[0] == 'fetch':
            args = ['fetch', '--no-recurse-submodules', *args[1:]]
        wake, woken = os.pipe()
        try:
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(endpoint)
                listener.listen()
                release = threading.Thread(target=_release_app_read, daemon=True, args=(
                    listener, wake, binding, token, expiry, http_exact))
                release.start()
                try:
                    return _isolated_git([*flags, *args], cwd=cwd, env=env)
                finally:
                    os.write(woken, b'\0')
                    release.join()
        finally:
            os.close(wake)
            os.close(woken)


def protected_repository_git(args, *, cwd, repo_url, token, expires_at):
    """Read one frozen repository with an attested token, never a wire credential."""
    validate_repository_credential('public', repo_url, None)  # canonical URL only
    if not isinstance(token, str) or not re.fullmatch(r'[\x21-\x7e]+', token):
        raise ValueError('private_repository_read_access_required')
    try:
        if not isinstance(expires_at, str):
            raise ValueError()
        expiry = datetime.fromisoformat(expires_at.removesuffix('Z') +
                                       ('+00:00' if expires_at.endswith('Z') else ''))
    except (TypeError, ValueError):
        raise ValueError('private_repository_read_access_required') from None
    if expiry.tzinfo is None or expiry.utcoffset() is None:
        raise ValueError('private_repository_read_access_required')
    if expiry <= datetime.now(timezone.utc):
        raise ValueError('private_repository_read_access_expired')
    if (not isinstance(args, (list, tuple)) or not args or not isinstance(args[0], str)
            or args[0] not in {'clone', 'fetch'} or args.count(repo_url) != 1):
        raise ValueError('private_repository_read_operation_required')
    return _app_read_git(args, cwd=cwd, repo_url=repo_url, token=token, expiry=expiry)


def repository_git(args, *, cwd, repo_url, credential):
    """A private network read with one temporary credential and no ambient authority."""
    validate_repository_credential('private', repo_url, credential)
    # Callers supply the canonical repository explicitly, never a saved remote.
    if not args or args[0] not in {'clone', 'fetch'} or args.count(repo_url) != 1:
        raise ValueError('private_repository_read_operation_required')
    if credential['kind'] == 'github_app_read_token':
        return _app_read_git(args, cwd=cwd, repo_url=repo_url, token=credential['token'],
                             expiry=_app_read_expiry(credential))
    ssh_url = 'git@github.com:' + repo_url.removeprefix('https://github.com/')
    args = [ssh_url if arg == repo_url else arg for arg in args]
    with tempfile.TemporaryDirectory(prefix='ormas-read-key-') as directory:
        key = Path(directory) / 'id_read'
        hosts = Path(directory) / 'known_hosts'
        for path, body in ((key, credential['private_key']), (hosts, _GITHUB_HOST_KEY)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(body if body.endswith('\n') else body + '\n')
        env = _git_environment()
        env['GIT_SSH_COMMAND'] = shlex.join([str(_trusted_tool('ssh')), '-F', os.devnull, '-i', str(key),
            '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(hosts),
            '-o', 'GlobalKnownHostsFile=' + os.devnull, '-o', 'HostKeyAlgorithms=ssh-ed25519',
            '-o', 'BatchMode=yes'])
        return _isolated_git(args, cwd=cwd, env=env)



def public_result_scope(packet, workdir, result_commit):
    """Return the authoritative public result scope decision and changed paths.

    The decision uses the same frozen allowed/immutable rules the artifact
    serializer and the gateway apply (``_validate_raw_file_paths``).
    """
    validate_public_execution_packet(packet)
    if 'publication' not in packet['execution_requirements'] or not re.fullmatch('[0-9a-f]{40}', result_commit):
        raise ValueError('public artifact contract required')
    policy = packet['execution_policy']
    allowed, immutable = policy.get('allowed_paths'), policy.get('immutable_paths')
    if not isinstance(allowed, list) or any(not isinstance(path, str) for path in allowed):
        raise ValueError('invalid_allowed_paths')
    if not isinstance(immutable, list) or any(not isinstance(path, str) for path in immutable):
        raise ValueError('invalid_immutable_paths')
    raw = public_git(['diff', '--name-only', '--no-renames', '-z', policy['repo_base_sha'],
        result_commit, '--'], cwd=workdir)
    if raw and not raw.endswith(b'\0'):
        raise ValueError('public artifact path list is not NUL terminated')
    try:
        changed = tuple(sorted(raw[:-1].decode('utf-8').split('\0'))) if raw else ()
    except UnicodeDecodeError:
        raise ValueError('public artifact path is not valid UTF-8') from None
    try:
        _validate_raw_file_paths(changed, policy)
    except ValueError:
        return False, changed
    return True, changed


def build_public_artifact(packet, workdir, result_commit, target):
    """Serialize committed regular files as bounded raw bytes, never a Git pack.

    Scope refusals (``public_artifact_out_of_scope``, ``public_artifact_immutable``,
    secret paths) are raised by ``_validate_raw_file_paths`` before any blob is read.
    """
    validate_public_execution_packet(packet)
    if 'publication' not in packet['execution_requirements'] or not re.fullmatch('[0-9a-f]{40}', result_commit):
        raise ValueError('public artifact contract required')
    return build_raw_file_artifact(packet['execution_policy'], workdir, result_commit, target,
        max_bytes=packet['execution_requirements']['limits']['max_bytes'],
        max_files=packet['execution_requirements']['publication']['max_changed_files'])


MAX_GRADED_DELIVERY_BYTES = 64 * 1024 * 1024
RUNNER_RECEIPTS_MAX_PAGE_LIMIT = 100


def graded_delivery_limits(value):
    """Explicit packet bounds; never borrow scratch or public-execution defaults."""
    if (not isinstance(value, Mapping) or set(value) != {'max_bytes', 'max_files'}
            or any(type(value[key]) is not int or value[key] <= 0 for key in value)
            or value['max_bytes'] > MAX_GRADED_DELIVERY_BYTES):
        raise ValueError('graded_delivery_limits_required')
    return dict(value)


def build_graded_artifact(packet, workdir, result_commit, target):
    """Graded custody uses the raw-file wire, not public-execution authority."""
    if packet.get('acceptance_level') != 'graded' or not isinstance(packet.get('graded_contract'), Mapping):
        raise ValueError('graded_contract_required')
    limits = graded_delivery_limits(packet.get('delivery_limits'))
    return build_raw_file_artifact(packet['execution_policy'], workdir, result_commit, target,
                                  **limits, enforce_allowed_paths=False)


def _validate_raw_file_paths(paths, policy, *, enforce_allowed_paths=True):
    import unicodedata
    from ._raw_file_paths import _root_covering

    root_scope = any(_root_covering(rule) for rule in policy.get('allowed_paths') or ())
    if root_scope:
        import fnmatch
        from ._raw_file_paths import (
            PatchIntakeError, SECRET_PATH_PATTERNS, _filesystem_key, _path, _path_is_allowed,
            _patterns,
        )

        immutable = list(policy.get('immutable_paths', []))
        # Preserve publication's literal-subtree bounds as well as S8's glob
        # and filesystem-alias refusals, just as the root material selector does.
        immutable += [rule.rstrip('/') + '/**' for rule in immutable
                      if not any(character in rule for character in '*?[')]
        immutable_keys = _patterns([_filesystem_key(rule) for rule in immutable], 'immutable_path')

    def covers(path, permission):
        return path == permission.rstrip('/') or path.startswith(permission.rstrip('/') + '/')

    seen = set()
    for path in paths:
        if (len(path.encode('utf-8')) > 4096 or path != unicodedata.normalize('NFC', path)
                or '\\' in path or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
                or any(part in ('', '.', '..') or part.casefold() == '.git'
                       for part in path.split('/'))):
            raise ValueError('public_artifact_path_invalid')
        if path.casefold() in seen:
            raise ValueError('public_artifact_path_collision')
        seen.add(path.casefold())
        if root_scope:
            _path(path)  # S8's repository-control and unsafe-path refusals.
            key = _filesystem_key(path)
            if _path_is_allowed(key, immutable_keys):
                raise ValueError('public_artifact_immutable')
            if any(fnmatch.fnmatchcase(component, pattern) for component in key.split('/')
                   for pattern in SECRET_PATH_PATTERNS):
                raise PatchIntakeError('secret_path')
        if enforce_allowed_paths and not root_scope and not any(covers(path, rule) for rule in policy['allowed_paths']):
            raise ValueError('public_artifact_out_of_scope')
        if any(covers(path, rule) or covers(rule, path) for rule in policy.get('immutable_paths', [])):
            raise ValueError('public_artifact_immutable')


def build_raw_file_artifact(policy, workdir, result_commit, target, *, max_bytes, max_files,
                            enforce_allowed_paths=True):
    """Serialize the same raw-file bundle without requiring v2 execution authority."""
    if any(type(value) is not int or value <= 0 for value in (max_bytes, max_files)):
        raise ValueError('graded_delivery_limits_required')
    if not isinstance(result_commit, str) or not re.fullmatch('[0-9a-f]{40}', result_commit):
        raise ValueError('public artifact contract required')
    changed = public_git(['diff', '--name-only', '--no-renames', '-z', policy['repo_base_sha'],
        result_commit, '--'], cwd=workdir).decode('utf-8').split('\0')
    changed = sorted(p for p in changed if p)
    if not 0 < len(changed) <= max_files:
        raise ValueError('public artifact file limit')
    _validate_raw_file_paths(changed, policy, enforce_allowed_paths=enforce_allowed_paths)
    tree = {}
    # The immutable tree supplies blob sizes too; avoid a Git process per size.
    # Limit size lookups to changed paths, using public_git's literal pathspecs.
    listing = ['ls-tree', '-rlz', '--full-tree', result_commit]
    try:
        records = public_git([*listing, '--', *changed], cwd=workdir)
    except OSError as exc:
        import errno

        if exc.errno != errno.E2BIG:
            raise
        # Preserve large, explicitly bounded deliveries beyond the OS argv limit.
        records = public_git(listing, cwd=workdir)
    for record in records.split(b'\0'):
        if record:
            metadata, path = record.split(b'\t', 1)
            mode, kind, sha, length = metadata.decode('ascii').split()
            tree[path.decode('utf-8')] = (mode, kind, sha, length)
    tree_sha = public_git(['rev-parse', result_commit + '^{tree}'], cwd=workdir).decode().strip()
    entries = []
    size = 0
    with tempfile.TemporaryFile() as bodies:
        for path in changed:
            item = tree.get(path)
            if item is None:
                entries.append({'path': path, 'op': 'delete', 'mode': None, 'byte_len': 0, 'sha256': None})
                continue
            mode, kind, sha, raw_length = item
            if mode not in ('100644', '100755') or kind != 'blob':
                raise ValueError('public artifact file mode unsupported')
            if re.fullmatch('[0-9]+', raw_length) is None:
                raise ValueError('public artifact blob mismatch')
            length = int(raw_length)
            size += length
            if size > max_bytes:
                raise ValueError('public artifact byte limit')
            raw = public_git(['cat-file', 'blob', sha], cwd=workdir)
            if len(raw) != length:
                raise ValueError('public artifact blob mismatch')
            bodies.write(raw)
            entries.append({'path': path, 'op': 'upsert', 'mode': mode,
                'byte_len': length, 'sha256': hashlib.sha256(raw).hexdigest()})
        header = json.dumps({'schema_version': 'ormas.public-artifact.v1',
            'base_commit': policy['repo_base_sha'], 'tree_sha': tree_sha, 'files': entries},
            sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
        if len(header) > 1_048_576:
            raise ValueError('public artifact header limit')
        target.write(len(header).to_bytes(8, 'big'))
        target.write(header)
        bodies.seek(0)
        shutil.copyfileobj(bodies, target, 65536)
    length = target.tell()
    target.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: target.read(65536), b''):
        digest.update(chunk)
    target.seek(0)
    return length, digest.hexdigest(), tree_sha


def public_artifact_candidate_commit_sha(*, job_id, commit_timestamp, base_commit, tree_sha):
    """Deterministic local Git commit SHA matching the gateway's ``candidate_commit_sha``."""
    if not isinstance(job_id, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', job_id) is None:
        raise ValueError('public_artifact_job_invalid')
    if type(commit_timestamp) is not int or commit_timestamp < 0:
        raise ValueError('public_artifact_binding_mismatch')
    if not isinstance(base_commit, str) or re.fullmatch(r'[0-9a-f]{40}', base_commit) is None:
        raise ValueError('public_artifact_base_mismatch')
    if not isinstance(tree_sha, str) or re.fullmatch(r'[0-9a-f]{40}', tree_sha) is None:
        raise ValueError('public_artifact_tree_invalid')
    identity = f'Ormas <outcomes@ormas.ai> {commit_timestamp} +0000'
    raw = (
        f'tree {tree_sha}\n'
        f'parent {base_commit}\n'
        f'author {identity}\n'
        f'committer {identity}\n\n'
        f'ormas: job {job_id}\n'
    ).encode('utf-8')
    return hashlib.sha1(f'commit {len(raw)}\0'.encode('ascii') + raw).hexdigest()


def materialize_public_artifact_commit(
    *,
    packet,
    workdir,
    artifact_bytes,
    expected_artifact_sha256,
    expected_tree_sha,
    expected_result_commit,
    job_id,
    commit_timestamp,
):
    """Validate raw ``ormas.public-artifact.v1`` bytes and materialize ``expected_result_commit`` locally."""
    validate_public_execution_packet(packet)
    reqs = packet['execution_requirements']
    if reqs.get('repository_visibility') != 'public' or 'publication' not in reqs:
        raise ValueError('public artifact contract required')
    base_commit = packet['execution_policy']['repo_base_sha']
    if not isinstance(base_commit, str) or re.fullmatch(r'[0-9a-f]{40}', base_commit) is None:
        raise ValueError('public_artifact_base_mismatch')
    if (
        not isinstance(expected_artifact_sha256, str)
        or re.fullmatch(r'[0-9a-f]{64}', expected_artifact_sha256) is None
    ):
        raise ValueError('public_artifact_digest_invalid')
    if not isinstance(expected_tree_sha, str) or re.fullmatch(r'[0-9a-f]{40}', expected_tree_sha) is None:
        raise ValueError('public_artifact_tree_invalid')
    if (
        not isinstance(expected_result_commit, str)
        or re.fullmatch(r'[0-9a-f]{40}', expected_result_commit) is None
    ):
        raise ValueError('public_artifact_commit_invalid')
    expected_from_meta = public_artifact_candidate_commit_sha(
        job_id=job_id,
        commit_timestamp=commit_timestamp,
        base_commit=base_commit,
        tree_sha=expected_tree_sha,
    )
    if expected_from_meta != expected_result_commit:
        raise ValueError('public_artifact_binding_mismatch')

    if not isinstance(artifact_bytes, (bytes, bytearray)) or len(artifact_bytes) <= 8:
        raise ValueError('public_artifact_length_invalid')
    raw_bytes = bytes(artifact_bytes)
    if hashlib.sha256(raw_bytes).hexdigest() != expected_artifact_sha256:
        raise ValueError('public_artifact_hash_mismatch')

    header_len = int.from_bytes(raw_bytes[:8], 'big')
    if header_len <= 0 or header_len > 1_048_576 or 8 + header_len > len(raw_bytes):
        raise ValueError('public_artifact_header_invalid')
    try:
        header = json.loads(raw_bytes[8:8 + header_len].decode('ascii'))
    except (UnicodeDecodeError, ValueError):
        raise ValueError('public_artifact_header_invalid') from None
    if (
        not isinstance(header, dict)
        or set(header.keys()) != {'schema_version', 'base_commit', 'tree_sha', 'files'}
        or header.get('schema_version') != 'ormas.public-artifact.v1'
        or header.get('base_commit') != base_commit
        or header.get('tree_sha') != expected_tree_sha
    ):
        raise ValueError('public_artifact_header_invalid')

    max_bytes = reqs['limits']['max_bytes']
    max_files = reqs['publication']['max_changed_files']
    entries = header['files']
    if not isinstance(entries, list) or not (0 < len(entries) <= max_files):
        raise ValueError('public_artifact_file_limit')

    paths = []
    parsed_entries = []
    offset = 8 + header_len
    total_bytes = 0
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or set(entry.keys()) != {'path', 'op', 'mode', 'byte_len', 'sha256'}
            or not isinstance(entry.get('path'), str)
        ):
            raise ValueError('public_artifact_entry_invalid')
        path = entry['path']
        op = entry['op']
        mode = entry['mode']
        byte_len = entry['byte_len']
        sha256_hex = entry['sha256']
        paths.append(path)
        if op == 'delete':
            if mode is not None or type(byte_len) is not int or byte_len != 0 or sha256_hex is not None:
                raise ValueError('public_artifact_entry_invalid')
            parsed_entries.append((path, 'delete', None, None))
        elif op == 'upsert':
            if (
                mode not in ('100644', '100755')
                or type(byte_len) is not int
                or byte_len < 0
                or not isinstance(sha256_hex, str)
                or re.fullmatch(r'[0-9a-f]{64}', sha256_hex) is None
            ):
                raise ValueError('public_artifact_entry_invalid')
            total_bytes += byte_len
            if total_bytes > max_bytes or offset + byte_len > len(raw_bytes):
                raise ValueError('public_artifact_byte_limit')
            blob = raw_bytes[offset:offset + byte_len]
            offset += byte_len
            if hashlib.sha256(blob).hexdigest() != sha256_hex:
                raise ValueError('public_artifact_blob_hash_mismatch')
            parsed_entries.append((path, 'upsert', mode, blob))
        else:
            raise ValueError('public_artifact_entry_invalid')

    if offset != len(raw_bytes):
        raise ValueError('public_artifact_length_invalid')
    if paths != sorted(paths):
        raise ValueError('public_artifact_order_invalid')
    _validate_raw_file_paths(paths, packet['execution_policy'])

    def _covers(path, prefix):
        norm = prefix.rstrip('/')
        return path == norm or path.startswith(norm + '/')

    gitlinks = packet.get('execution_environment', {}).get('repository_gitlinks') or {}
    if isinstance(gitlinks, Mapping):
        for path in paths:
            if any(_covers(path, link) or _covers(link, path) for link in gitlinks):
                raise ValueError('public_artifact_gitlink_immutable')

    resolved_base = public_git(
        ['rev-parse', '--verify', f'{base_commit}^{{commit}}'], cwd=workdir,
    ).decode('ascii').strip()
    if resolved_base != base_commit:
        raise ValueError('public_artifact_base_mismatch')

    with tempfile.TemporaryDirectory(prefix='ormas-artifact-idx-') as idx_dir:
        index_file = Path(idx_dir) / 'index'
        public_git(['read-tree', base_commit], cwd=workdir, index_file=index_file)

        staged = public_git(['ls-files', '--stage', '-z'], cwd=workdir, index_file=index_file)
        base_modes = {}
        base_gitlinks = []
        for record in staged.split(b'\0'):
            if not record:
                continue
            meta, sep, raw_path = record.partition(b'\t')
            if not sep:
                continue
            mode = meta.decode('ascii', errors='ignore').split(' ', 1)[0]
            decoded_path = raw_path.decode('utf-8', errors='replace')
            base_modes[decoded_path] = mode
            if mode == '160000':
                base_gitlinks.append(decoded_path)
        if base_gitlinks:
            for path in paths:
                if any(_covers(path, link) or _covers(link, path) for link in base_gitlinks):
                    raise ValueError('public_artifact_gitlink_immutable')

        index_info = bytearray()
        for path, op, mode, blob in parsed_entries:
            if op == 'delete':
                if base_modes.get(path) not in ('100644', '100755'):
                    raise ValueError('public_artifact_delete_missing')
                index_info.extend(f"0 {'0' * 40}\t{path}\0".encode('utf-8'))
            else:
                if path in base_modes and base_modes[path] not in ('100644', '100755'):
                    raise ValueError('public_artifact_file_mode_unsupported')
                oid = public_git(
                    ['hash-object', '-w', '--stdin'], cwd=workdir, input_bytes=blob,
                ).decode('ascii').strip()
                if re.fullmatch(r'[0-9a-f]{40}', oid) is None:
                    raise ValueError('public_artifact_blob_hash_mismatch')
                index_info.extend(f'{mode} {oid}\t{path}\0'.encode('utf-8'))

        public_git(
            ['update-index', '-z', '--index-info'],
            cwd=workdir,
            index_file=index_file,
            input_bytes=bytes(index_info),
        )
        actual_tree = public_git(['write-tree'], cwd=workdir, index_file=index_file).decode('ascii').strip()
        if actual_tree != expected_tree_sha:
            raise ValueError('public_artifact_tree_mismatch')

        identity_date = f'{commit_timestamp} +0000'
        commit_env = {
            'GIT_AUTHOR_NAME': 'Ormas',
            'GIT_AUTHOR_EMAIL': 'outcomes@ormas.ai',
            'GIT_AUTHOR_DATE': identity_date,
            'GIT_COMMITTER_NAME': 'Ormas',
            'GIT_COMMITTER_EMAIL': 'outcomes@ormas.ai',
            'GIT_COMMITTER_DATE': identity_date,
        }
        actual_commit = public_git(
            ['commit-tree', actual_tree, '-p', base_commit],
            cwd=workdir,
            input_bytes=f'ormas: job {job_id}\n'.encode('utf-8'),
            extra_env=commit_env,
        ).decode('ascii').strip()
        if actual_commit != expected_result_commit:
            raise ValueError('public_artifact_commit_mismatch')
        public_git(['update-ref', 'refs/ormas/result', actual_commit], cwd=workdir)
        return actual_commit
