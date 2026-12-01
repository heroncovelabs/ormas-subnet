"""Verified Graded completions identify the artifact held by the gateway."""
from __future__ import annotations

import hashlib
import json

import pytest

from ormas_subnet.skeleton import MinerSkeleton
from tests import test_graded_artifact_hold as hold


@pytest.fixture(name='run')
def _run(tmp_path, monkeypatch):
    return hold.run.__wrapped__(tmp_path, monkeypatch)


def _remove_frozen_digest(store):
    """Simulate a checksummed completion journal written by the old miner."""
    envelope = json.loads(store.path.read_text(encoding='utf-8'))
    record = envelope['record']
    record['completion']['capture'].pop('graded_artifact_digest', None)
    encoded = json.dumps(
        record, sort_keys=True, separators=(',', ':'), allow_nan=False,
    ).encode()
    envelope['sha256'] = hashlib.sha256(encoded).hexdigest()
    store.path.write_text(
        json.dumps(envelope, sort_keys=True, separators=(',', ':'), allow_nan=False),
        encoding='utf-8',
    )


def test_live_verified_graded_completion_carries_held_digest(run):
    miner, state, _ = run
    assert miner.run_once() is True
    hold._assert_held(state)
    digest = hashlib.sha256(state['uploads'][0]).hexdigest()
    capture = state['completions'][0]['capture']
    assert capture.get('graded_artifact_digest') == digest


@pytest.mark.parametrize('legacy', [False, True], ids=['frozen', 'legacy-without-field'])
def test_recovered_graded_completion_carries_held_digest(run, legacy):
    miner, state, _ = run
    state['completion_refusal'] = 'restart'
    with pytest.raises(KeyboardInterrupt, match='after failed completion'):
        miner.run_once()

    digest = hashlib.sha256(state['uploads'][0]).hexdigest()
    store = hold._store(miner)
    pending = store.pending()
    assert pending['stage'] == 'completion'
    assert pending['artifact_sha256'] == digest
    if legacy:
        _remove_frozen_digest(store)
        assert 'graded_artifact_digest' not in store.pending()['completion']['capture']

    state['completions'].clear()
    state['completion_refusal'] = None
    miner = MinerSkeleton(miner.client, miner.config, miner.solve_fn)
    assert miner.run_once() is True
    hold._assert_held(state)
    assert len(state['uploads']) == 1, 'a frozen completion must not upload again'
    assert state['solves'] == 1
    capture = state['completions'][0]['capture']
    assert capture.get('graded_artifact_digest') == digest


@pytest.mark.parametrize('scenario', ['non_graded', 'failed', 'aborted', 'publish_failed'])
def test_other_completions_omit_graded_artifact_digest(run, scenario):
    miner, state, draft = run
    if scenario == 'non_graded':
        object.__setattr__(draft, 'work_packet', {})
    elif scenario == 'failed':
        object.__setattr__(draft, 'verify_command', 'exit 1')
    elif scenario == 'aborted':
        def abort(_draft, _workdir):
            raise RuntimeError('solver interrupted')

        miner.solve_fn = abort
    else:
        state['refusal'] = (400, 'public_artifact_header_invalid')

    assert miner.run_once() is True
    assert len(state['completions']) == 1
    body = state['completions'][0]
    expected_state = 'verified' if scenario == 'non_graded' else scenario
    assert body['terminal']['verification_state'] == expected_state
    assert 'graded_artifact_digest' not in body['capture']
