"""Independent validators enforce the compiled public contract before execution."""
from __future__ import annotations

import copy
import hashlib
import json

import pytest

from ormas_subnet import outcomes_support as support
from ormas_subnet import validator as module


def build_public_assignment(tmp_path):
    package = {'name': 'acceptance-fixture', 'version': '1.0.0', 'private': True}
    (tmp_path / 'package.json').write_text(json.dumps(package))
    (tmp_path / 'package-lock.json').write_text(json.dumps({
        'name': package['name'], 'version': '1.0.0', 'lockfileVersion': 3,
        'packages': {'': {'name': package['name'], 'version': '1.0.0'}},
    }))
    (tmp_path / 'value.test.cjs').write_text("require('node:test')('value',()=>{});\n")
    # Environment preparation inspects committed paths for repository features.
    for args in (['init'], ['add', '.'], ['commit', '-m', 'acceptance fixture']):
        support.public_git(
            ['-c', 'user.name=Ormas tests', '-c', 'user.email=tests@ormas.invalid', *args],
            cwd=tmp_path,
        )
    original = 'node --test value.test.cjs'
    environment, config, _ = support.prepare_environment(
        {'profile_id': 'linux-node-test-v1', 'lock_paths': ['package-lock.json', 'package.json'],
         'languages': ['javascript']}, cwd=str(tmp_path), command=original, timeout_s=30,
    )
    command = support.effective_command(config)
    command_sha = hashlib.sha256(command.encode()).hexdigest()
    requirements = support.execution_requirements(environment, config,
        languages=['javascript'], command_digest='sha256:' + command_sha)
    contract = {
        'schema_version': 'outcomes.validation-contract.v2', 'work_packet_sha256': 'f' * 64,
        'execution_environment': environment, 'execution_requirements': requirements,
        'verifier_profile': {'schema_version': 'outcomes.verifier-profile.v1',
            'profile_id': 'external-driver-v1', 'original_command': original,
            'generated_command_sha256': command_sha, 'timeout_s': 30.0,
            'max_files': config['limits']['max_files'], 'max_bytes': config['limits']['max_bytes'],
            'execution_mode': 'oci-v1', 'assertion_failure_exit_code': 86},
        'verify_base': {'schema_version': 'outcomes.base-preflight.v2', 'source': 'packet',
            'outcome': 'assertion_failed', 'verifier_digest': requirements['verifier_digest'],
            'environment_digest': requirements['environment_digest'], 'base_sha': 'a' * 40},
    }
    fields = module.canonical_evidence_fields(job_id='job_public', miner_id='miner:public',
        base_commit='a' * 40, result_commit='b' * 40, repo_url='https://github.com/example/public.git',
        verify_command=command, allowed_paths=['cli.cjs'],
        immutable_paths=['package.json', 'package-lock.json', 'value.test.cjs'],
        execution_contract=contract)
    return {'assignment_id': 'asgn_public', **fields,
            'evidence_digest_sha256': module.evidence_digest_hex(fields)}


@pytest.fixture
def assignment(tmp_path):
    return build_public_assignment(tmp_path)


def daemon(tmp_path):
    return module.ValidatorDaemon(None, module.ValidatorConfig(tmp_path / 'checkouts'), lambda digest: digest)


@pytest.mark.parametrize('base_exit,result_exit,expected', [
    (86, 0, 'accept'), (86, 86, 'reject'),
    (98, 0, 'error'), (124, 0, 'error'), (127, 0, 'error'), (1, 0, 'error'),
    (0, 0, 'error'), (86, 98, 'reject'), (86, 124, 'reject'), (86, 127, 'reject'),
])
def test_public_decision_distinguishes_assertion_from_environment_failure(
        tmp_path, monkeypatch, assignment, base_exit, result_exit, expected):
    exits = iter([base_exit, result_exit])
    calls = []
    monkeypatch.setattr(module, '_run_git', lambda argv, **kw: 'cli.cjs\0' if argv[0] == 'diff' else '')
    def verify(command, **kwargs):
        assert command == assignment['verify_command']
        assert kwargs.get('path_prefix') is None
        assert kwargs.get('trusted_public_python') is True
        calls.append(command)
        return next(exits)
    monkeypatch.setattr(module, '_run_verify_command', verify)
    assert daemon(tmp_path)._decide(assignment, tmp_path) == expected
    assert len(calls) == (2 if base_exit == 86 else 1)


@pytest.mark.parametrize('result_exit,expected', [(0, 'accept'), (86, 'reject'), (98, 'reject')])
def test_packet_turn_metadata_does_not_change_validator_grade(
        tmp_path, monkeypatch, assignment, result_exit, expected):
    # The gateway owns packet -> assignment projection. Like protocol parity,
    # this cross-repo check runs in the monorepo, not the standalone public package.
    gateway = pytest.importorskip('tensorbox_spec.customer_api.outcomes_validators')
    preparer = pytest.importorskip('tensorbox_spec.outcomes_prep')
    instance = daemon(tmp_path)
    checked_out = None
    calls = []

    def git(argv, **kwargs):
        nonlocal checked_out
        assert kwargs['cwd'] == tmp_path
        if argv[0] == 'diff':
            assert argv[-3:-1] == [assignment['base_commit'], assignment['result_commit']]
            return 'cli.cjs\0'
        assert argv[0] == 'checkout'
        checked_out = argv[1]
        return ''

    def verify(command, **kwargs):
        assert command == assignment['verify_command']
        assert kwargs['trusted_public_python'] is True
        assert checked_out in (assignment['base_commit'], assignment['result_commit'])
        calls.append(checked_out)
        return 86 if checked_out == assignment['base_commit'] else result_exit

    monkeypatch.setattr(module, '_run_git', git)
    monkeypatch.setattr(module, '_run_verify_command', verify)
    contracts = []
    for turns in (12, 60):  # Two existing packet metadata values, not new limits.
        packet = {name: copy.deepcopy(assignment['execution_contract'][name]) for name in (
            'execution_environment', 'execution_requirements', 'verifier_profile', 'verify_base',
        )}
        packet.update(
            verification_command=assignment['verify_command'],
            task_features={'languages': packet['execution_requirements']['languages']},
            execution_policy=preparer.build_execution_policy_v1(
                allowed_paths=assignment['allowed_paths'],
                immutable_paths=assignment['immutable_paths'], allowed_tools=['terminal'],
                max_attempts=1, max_turns=turns, continuation_cost_authorization_ticks=0,
                repo_base_sha=assignment['base_commit'],
            ),
        )
        support.validate_public_execution_packet(packet)
        contract = gateway.packet_validation_contract(packet)
        assert contract['work_packet_sha256'] == preparer.canonical_inner_packet_sha256(packet)
        contracts.append(contract)
        fields = {name: copy.deepcopy(value) for name, value in assignment.items()
                  if name not in ('assignment_id', 'evidence_digest_sha256')}
        fields['execution_contract'] = contract
        value = {'assignment_id': assignment['assignment_id'], **fields,
                 'evidence_digest_sha256': module.evidence_digest_hex(fields)}
        assert instance._preface(value) == ('review', value['evidence_digest_sha256'])
        assert instance._decide(value, tmp_path) == expected

        # Advisory metadata remains hash-bound, not permission to tamper with evidence.
        tampered = copy.deepcopy(value)
        tampered['execution_contract']['work_packet_sha256'] = '0' * 64
        assert instance._preface(tampered) == ('error', value['evidence_digest_sha256'])

    assert calls == [assignment['base_commit'], assignment['result_commit']] * 2
    assert contracts[0]['work_packet_sha256'] != contracts[1]['work_packet_sha256']
    assert {key: value for key, value in contracts[0].items() if key != 'work_packet_sha256'} == {
        key: value for key, value in contracts[1].items() if key != 'work_packet_sha256'
    }


def test_public_contract_never_provisions_an_ambient_host_toolchain(tmp_path, monkeypatch, assignment):
    def forbidden(*args, **kwargs):
        pytest.fail('public OCI assignment attempted legacy host provisioning')
    monkeypatch.setattr(module, 'provision_toolchain', forbidden)
    monkeypatch.setattr(module, '_run_git', lambda argv, **kw: 'cli.cjs\0' if argv[0] == 'diff' else '')
    exits = iter([86, 0])
    monkeypatch.setattr(module, '_run_verify_command', lambda *args, **kw: next(exits))
    assert daemon(tmp_path)._decide(assignment, tmp_path) == 'accept'


@pytest.mark.parametrize(('previous_digest', 'revision'), [
    ('sha256:e4511421b6b2d459810e31cf50338c12bd91b02cee054a98d69d602cd9b0717f',
     '2026-10-04.1'),
    ('sha256:aebcdc4a64d54b94c27a1eae933144290abe82f0062626f0187ad33d7a8195e7',
     '2026-10-14.1'),
])
def test_historical_catalog_loads_but_revoked_compiler_cannot_execute(
        assignment, previous_digest, revision):
    previous = support.load_support_catalog(previous_digest)
    value = copy.deepcopy(assignment)
    environment = value['execution_contract']['execution_environment']
    profile_id = environment['profile']['profile_id']
    environment['catalog_digest'] = previous_digest
    environment['profile'] = next(
        profile for profile in previous['profiles'] if profile['profile_id'] == profile_id
    )

    assert previous['revision'] == revision
    with pytest.raises(ValueError, match='verifier_compiler_revoked'):
        module.validate_assignment_execution(value)


@pytest.mark.parametrize('field', ['verify_command', 'environment', 'base', 'compiler', 'contract_shape'])
def test_invalid_public_contract_never_executes(tmp_path, monkeypatch, assignment, field):
    value = copy.deepcopy(assignment)
    if field == 'verify_command':
        value['verify_command'] = 'python3 -c "raise SystemExit(0)"'
    elif field == 'environment':
        value['execution_contract']['execution_environment']['profile']['limits']['cpus'] = 99
    elif field == 'base':
        value['base_commit'] = 'c' * 40
    elif field == 'compiler':
        value['execution_contract']['verifier_profile']['generated_command_sha256'] = '0' * 64
    else:
        value['execution_contract']['unbound_extra'] = 'forbidden'
    def forbidden(*args, **kwargs):
        pytest.fail('invalid contract reached host provisioning, Git or executable')
    for symbol in ('provision_toolchain', '_run_git', '_run_verify_command'):
        monkeypatch.setattr(module, symbol, forbidden)
    assert daemon(tmp_path)._decide(value, tmp_path) == 'error'


@pytest.mark.parametrize('changed', ['value.test.cjs', 'outside.cjs', 'package-lock.json'])
def test_public_scope_violation_refuses_before_verification(tmp_path, monkeypatch, assignment, changed):
    monkeypatch.setattr(module, '_run_git', lambda argv, **kw: changed + '\0' if argv[0] == 'diff' else '')
    def forbidden(*args, **kwargs):
        pytest.fail('out-of-scope candidate was executed')
    monkeypatch.setattr(module, '_run_verify_command', forbidden)
    assert daemon(tmp_path)._decide(assignment, tmp_path) == 'reject'


def test_legacy_scope_violation_refuses_before_editable_toolchain_install(
        tmp_path, monkeypatch, assignment):
    """Legacy ``pip install -e .`` can execute repository build hooks.

    An out-of-scope result must be rejected before provisioning reaches any of
    that result-controlled code.
    """
    value = copy.deepcopy(assignment)
    value.pop('execution_contract')
    value['toolchain'] = {
        'kind': 'python', 'python': '3.12', 'pip_install': ['-e', '.'], 'lock_paths': [],
    }
    monkeypatch.setattr(
        module, '_run_git',
        lambda argv, **kw: 'outside.cjs\0' if argv[0] == 'diff' else '',
    )

    def forbidden(*args, **kwargs):
        pytest.fail('out-of-scope candidate reached result-controlled toolchain install')

    monkeypatch.setattr(module, 'provision_toolchain', forbidden)
    monkeypatch.setattr(module, '_run_verify_command', forbidden)
    assert daemon(tmp_path)._decide(value, tmp_path) == 'reject'


def test_invalid_utf8_git_path_is_review_error_before_execution(
        tmp_path, monkeypatch, assignment):
    monkeypatch.setattr(
        module, '_run_git',
        lambda argv, **kw: '\udcff\0' if argv[0] == 'diff' else '',
    )

    def forbidden(*args, **kwargs):
        pytest.fail('undecodable scope path reached execution')

    monkeypatch.setattr(module, 'provision_toolchain', forbidden)
    monkeypatch.setattr(module, '_run_verify_command', forbidden)
    assert daemon(tmp_path)._decide(assignment, tmp_path) == 'error'


def test_run_once_checks_contract_and_evidence_before_cloning(tmp_path, monkeypatch, assignment):
    class Client:
        def list_assignments(self): return [assignment]
        def post_decision(self, assignment_id, **kwargs): self.result = kwargs
    client = Client()
    instance = module.ValidatorDaemon(client, module.ValidatorConfig(tmp_path), lambda digest: digest)
    assignment['verify_command'] = 'python3 -c "raise SystemExit(0)"'
    def forbidden(*args, **kwargs):
        pytest.fail('unvalidated public assignment reached repository credential/clone')
    monkeypatch.setattr(instance, '_clone', forbidden)
    assert instance.run_once()
    assert client.result['decision'] == 'error'
