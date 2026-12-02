"""Local receipt-first AUTH experiment, with real threshold/lineage and synthetic IO."""
from contextlib import closing
from copy import deepcopy
from datetime import timedelta
import json
import sqlite3
from unittest.mock import Mock, patch

import pytest

from cloud_soc.detection import early
from cloud_soc.detection.__main__ import main as detector_main
from cloud_soc.detection.engine import detect_rule
from cloud_soc.detection.incremental import run_incremental, utc
from cloud_soc.detection.retrospective import run_retrospective
from cloud_soc.detection.telemetry import EXCLUSIONS
from cloud_soc.detection.worker import ALERTS, approved_rules
from cloud_soc.main import make_alert_id
from cloud_soc.portal.log_query import LogQueryError
from cloud_soc.portal.notices import NoticeReader
from cloud_soc.portal.operations import Operations
from cloud_soc.processing.__main__ import main as normalizer_main
from cloud_soc.processing.contract import NORMALIZED
from cloud_soc.processing.worker import run_once
from test_early_notices import BASE, Fixture, samples
from test_linux_ssh_live_formats import raw


def at(seconds):
    return BASE + timedelta(seconds=seconds)


def cycle(fixture, state, seconds, *, fast=True, **options):
    options.setdefault('scanner', fixture.scan)
    return run_incremental(fixture.client, state_path=state, start=at(0), now=at(seconds),
                           lateness_seconds=60, fast_auth_final=fast, **options)


def alerts(fixture):
    return {identifier: body for (index, identifier), body in fixture.docs.items() if index == ALERTS}


def records(hits):
    return [dict(deepcopy(hit['_source']), _cloud_soc_meta={'index': NORMALIZED, 'document_id': hit['_id']})
            for hit in hits]


def saved(path, table='runtime'):
    # Test tables are selected by the test code.
    with closing(sqlite3.connect(path)) as db:
        row = db.execute(f'SELECT body FROM {table} WHERE id=1').fetchone()
        return json.loads(row[0]) if row else None


def test_same_input_confirms_early_via_existing_evidence_id_and_notice(tmp_path):
    hits = samples()
    normal, fast = Fixture(hits), Fixture(hits)
    baseline, experiment = tmp_path / 'normal.sqlite', tmp_path / 'fast.sqlite'
    assert cycle(normal, baseline, 20, fast=False, early_auth=True)['created'] == 0
    assert cycle(fast, experiment, 20, early_auth=True)['created'] == 1
    assert cycle(normal, baseline, 99, fast=False, early_auth=True)['created'] == 0
    assert cycle(normal, baseline, 100, fast=False, early_auth=True)['created'] == 1
    expected_id = make_alert_id(detect_rule(records(hits), approved_rules()[0])[0])
    assert list(alerts(fast)) == list(alerts(normal)) == [expected_id]
    assert alerts(fast) == alerts(normal)
    final = alerts(fast)[expected_id]
    assert final['cloud_soc']['event_count'] == 10
    assert len(final['cloud_soc']['provenance']['evidence']) == 10
    links = [d for (index, _), d in fast.docs.items()
             if index == early.NOTICES and d['notice']['state'] == 'confirmed']
    assert [row['body']['final_alert_id'] for row in links] == [expected_id]
    revisions = [doc['notice'] for (index, _), doc in fast.docs.items() if index == early.NOTICES]
    assert [doc['state'] for doc in revisions] == ['initial', 'verifying', 'confirmed']
    assert len({doc['id'] for doc in revisions}) == 1


def test_reordered_and_late_receipt_repair_preserves_first_evidence_and_tenant(tmp_path):
    state = tmp_path / 'fast.sqlite'
    hits = samples()
    second = samples(org='team-b')
    f = Fixture(hits[1:] + second[1:])
    assert cycle(f, state, 20)['created'] == 0
    # The oldest event normalized at exactly the 60-second allowance. It
    # becomes searchable later, when the legacy frontier has passed it.
    hits[0]['_source']['cloud_soc']['normalized_at'] = at(60).isoformat()
    cycle(f, state, 165)
    assert utc(saved(state)['frontier']) > at(0)
    f.hits += hits[:1]
    assert cycle(f, state, 170)['created'] == 1
    first = deepcopy(alerts(f))
    assert {row['organization']['id'] for row in first.values()} == {'team-a'}
    # Earlier evidence shifts an event-order recomputation. It must not
    # replace the confirmed evidence or create another same-cooldown alert.
    late = samples(1, seconds=-1)
    late[0]['_source']['cloud_soc']['normalized_at'] = at(59).isoformat()
    f.hits += late
    shifted = make_alert_id(detect_rule(records(hits + late), approved_rules()[0])[0])
    assert shifted not in first
    replay = deepcopy(hits[1])
    replay['_id'] += '-renormalized'
    replay['_source']['cloud_soc']['normalized_at'] = at(171).isoformat()
    f.hits += [replay, deepcopy(hits[0])]
    assert cycle(f, state, 180)['created'] == 0
    assert alerts(f) == first
    f.hits += second[:1]
    assert cycle(f, state, 185)['created'] == 1
    assert {row['organization']['id'] for row in alerts(f).values()} == {'team-a', 'team-b'}
    assert cycle(f, state, 190)['events'] == 0
    assert len(alerts(f)) == 2


def test_near_overlap_edge_repairs_while_beyond_lateness_is_audited(tmp_path):
    state = tmp_path / 'fast.sqlite'
    hits = samples()
    hidden = hits.pop()
    hidden['_source']['cloud_soc']['normalized_at'] = at(69).isoformat()
    f = Fixture(hits)
    for seconds in (20, 320, 620, 920, 960):
        assert cycle(f, state, seconds)['created'] == 0
    f.hits += [hidden]
    assert cycle(f, state, 966)['created'] == 1  # lower bound is 58s
    too_late = samples(1, seconds=10)
    too_late[0]['_source']['cloud_soc']['normalized_at'] = at(71).isoformat()
    f.hits += too_late
    result = cycle(f, state, 973)
    assert result['late'] == 1 and result['created'] == 0
    assert [doc['reason'] for (index, _), doc in f.docs.items() if index == EXCLUSIONS] == ['late_event']
    assert len(alerts(f)) == 1


def test_replay_and_mirror_do_not_reach_threshold_and_new_cooldown_can_confirm(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples(9) + samples(9, origin='rfc3339'))
    repeat = deepcopy(f.hits[0])
    repeat['_id'] += '-retry'
    f.hits += [repeat]
    assert cycle(f, state, 20)['created'] == 0
    tenth = samples(10)[9:10]
    f.hits += tenth
    assert cycle(f, state, 25)['created'] == 1
    f.hits += samples(seconds=300)
    # Window and cooldown remain inclusive/exclusive, respectively. The next
    # crossing is exactly 300s after the first, even after a restart.
    result = cycle(f, state, 315)
    assert result['created'] == 1
    starts = sorted(utc(doc['@timestamp']) for doc in alerts(f).values())
    assert starts[1] - starts[0] == timedelta(seconds=300)


def test_partial_receipts_and_capacity_cannot_publish_a_fast_alert(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    assert cycle(f, state, 22, max_documents=5)['input_pending'] == 5
    assert cycle(f, state, 24, max_documents=5)['input_pending'] == 10
    assert not alerts(f) and saved(state) is None
    with pytest.raises(RuntimeError, match='checkpoint retained'):
        cycle(f, state, 26, max_active_events=10)
    assert not alerts(f) and saved(state) is None
    assert cycle(f, state, 29, max_active_events=11)['created'] == 1
    assert len(alerts(f)) == 1


def test_sealed_pit_retries_exact_evidence_after_es_write_then_failed_status(tmp_path):
    state = tmp_path / 'fast.sqlite'
    hits = samples()
    f = Fixture(hits)
    opened = iter(('first-pit', 'second-pit'))
    snapshots = {}
    def open_pit(**kw):
        assert kw['index'] == NORMALIZED and kw['allow_partial_search_results'] is False
        key = next(opened)
        snapshots[key] = deepcopy(f.hits)
        return {'id': key}
    def search(**kw):
        assert kw['allow_partial_search_results'] is False and kw['sort'] == ['_shard_doc']
        rows = snapshots[kw['pit']['id']]
        return {'hits': {'hits': [] if kw['search_after'] else [
            dict(row, sort=[i]) for i, row in enumerate(rows)]}}
    f.client.open_point_in_time.side_effect = open_pit
    f.client.search.side_effect = search
    def fail_success(*, id, document, **_):
        if id == 'detector' and document['state'] == 'success':
            raise RuntimeError('status write')
    f.client.index.side_effect = fail_success
    with pytest.raises(RuntimeError, match='checkpoint retained'):
        cycle(f, state, 22, scanner=None)
    assert saved(state) is None
    assert saved(state, 'input_scan')['sealed_at'] == at(22).isoformat()
    written = deepcopy(alerts(f))
    assert len(written) == 1
    # Change the source snapshot before restart so recomputing the failed scan
    # would yield a different evidence set and immutable alert ID.
    changed = samples(1, seconds=-2)
    changed[0]['_source']['cloud_soc']['normalized_at'] = at(5).isoformat()
    f.hits += changed
    f.client.index.side_effect = None
    result = cycle(f, state, 28, scanner=None, early_auth=False)
    assert result['existing'] == 1 and result['created'] == 0
    assert alerts(f) == written
    assert saved(state)['checkpoint'] == at(20).isoformat()
    assert f.client.open_point_in_time.call_count == 1
    assert cycle(f, state, 32, scanner=None)['created'] == 0
    assert f.client.open_point_in_time.call_count == 2
    assert alerts(f) == written


def test_delayed_notice_outbox_retries_once_and_links_to_existing_final(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    write = f.create
    def lose_confirmed_ack(**kwargs):
        response = write(**kwargs)
        if kwargs['index'] == early.NOTICES and kwargs['document']['notice']['state'] == 'confirmed':
            raise RuntimeError('lost acknowledgement')
        return response
    f.client.create.side_effect = lose_confirmed_ack
    assert cycle(f, state, 22, early_auth=True)['early_final_link_pending'] == 1
    written = deepcopy(alerts(f))
    f.client.create.side_effect = write
    assert cycle(f, state, 30, early_auth=True)['created'] == 0
    assert alerts(f) == written
    confirmed = [doc for (index, _), doc in f.docs.items()
                 if index == early.NOTICES and doc['notice']['state'] == 'confirmed']
    assert [doc['body']['final_alert_id'] for doc in confirmed] == list(written)
    with closing(sqlite3.connect(early.location(state))) as db:
        assert db.execute('SELECT count(*) FROM early_outbox').fetchone()[0] == 0


def reveal_late_tenth(f, state):
    oldest = f.hits.pop(0)
    assert cycle(f, state, 20, early_auth=True)['early_initials'] == 0
    assert cycle(f, state, 165, early_auth=True)['created'] == 0
    assert utc(saved(state)['frontier']) > at(0)
    oldest['_source']['cloud_soc']['normalized_at'] = at(60).isoformat()
    f.hits.append(oldest)


def test_late_without_provisional_confirms_from_immutable_alert_in_scoped_portal(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    reveal_late_tenth(f, state)
    assert not any(index == early.NOTICES for index, _ in f.docs)
    assert cycle(f, state, 170, early_auth=True)['created'] == 1
    [(identifier, alert)] = alerts(f).items()
    [document] = [doc for (index, _), doc in f.docs.items() if index == early.NOTICES]
    assert document['notice']['revision'] == 1
    assert document['body']['evidence'] == alert['cloud_soc']['provenance']['evidence']
    assert document['body']['rule_version'] == alert['cloud_soc']['provenance']['rule_version']

    operations = Operations(f.client, organizations={'team-a'})
    reader = NoticeReader(operations)
    [row] = reader.listing([])['rows']
    assert row['id'] == row['final_alert_id'] == identifier
    assert row['effective_state'] == 'confirmed' and row['reason'] == early.FINAL_ONLY_REASON
    assert row['evidence_count'] == row['final_observed_count'] == 10
    assert row['first_received_at'] is None and row['normalization_to_initial_seconds'] is None
    assert 'evidence' not in row
    with patch.object(operations, 'evidence', return_value={'state': 'exact_reference'}) as read:
        detail = reader.detail([('id', identifier), ('evidence', '0')])
        assert detail['evidence']['state'] == 'exact_reference'
        read.assert_called_once_with(document['body']['evidence'][0], organization='team-a')
    stranger = NoticeReader(Operations(f.client, organizations={'team-b'}))
    assert stranger.listing([])['rows'] == []
    with pytest.raises(LogQueryError) as error:
        stranger.detail([('id', identifier)])
    assert error.value.status == 404

    # A would-be early candidate is now within the same cooldown, even though
    # its event window can lie after the immutable alert's evidence window.
    first_documents = {key: deepcopy(value) for key, value in f.docs.items()
                       if key[0] in (ALERTS, early.NOTICES)}
    f.hits += samples(seconds=175) + samples(seconds=175, origin='rfc3339')
    assert cycle(f, state, 190, early_auth=True)['early_initials'] == 0
    assert cycle(f, state, 198, early_auth=True)['created'] == 0
    assert {key: value for key, value in f.docs.items() if key[0] in (ALERTS, early.NOTICES)} == first_documents


def test_late_final_notice_outbox_recovers_lost_ack_across_restart(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    reveal_late_tenth(f, state)
    write = f.create

    def lose_notice_ack(**kwargs):
        key = kwargs['index'], kwargs['id']
        if kwargs['index'] == early.NOTICES:
            assert kwargs['document']['notice']['state'] == 'confirmed'
            if key not in f.docs:
                write(**kwargs)
            raise RuntimeError('lost confirmed acknowledgement')
        return write(**kwargs)

    f.client.create.side_effect = lose_notice_ack
    assert cycle(f, state, 170, early_auth=True)['early_final_link_pending'] == 1
    [(identifier, alert)] = alerts(f).items()
    first_notice = deepcopy(f.docs[(early.NOTICES, identifier + ':1')])
    with closing(sqlite3.connect(early.location(state))) as db:
        assert db.execute('SELECT count(*) FROM early_outbox').fetchone()[0] == 1

    f.client.create.side_effect = write
    f.hits += deepcopy(f.hits)
    for second in (180, 190):
        assert cycle(f, state, second, early_auth=True)['created'] == 0
    assert alerts(f) == {identifier: alert}
    assert [doc for (index, _), doc in f.docs.items() if index == early.NOTICES] == [first_notice]
    with closing(sqlite3.connect(early.location(state))) as db:
        assert db.execute('SELECT count(*) FROM early_outbox').fetchone()[0] == 0


def test_confirmed_only_capacity_retains_final_intent_for_a_retry(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    reveal_late_tenth(f, state)
    with patch.object(early, 'NOTICE_CAPACITY', 0):
        outcome = cycle(f, state, 170, early_auth=True)
    assert outcome['created'] == outcome['early_final_link_pending'] == 1
    assert not any(index == early.NOTICES for index, _ in f.docs)
    with closing(sqlite3.connect(state)) as db:
        assert db.execute("SELECT count(*) FROM early_final_outbox WHERE id != 'frontier'").fetchone()[0] == 1
    assert cycle(f, state, 180, early_auth=True)['created'] == 0
    [document] = [doc for (index, _), doc in f.docs.items() if index == early.NOTICES]
    assert document['body']['final_alert_id'] in alerts(f)


def test_legacy_link_intent_cannot_invent_confirmed_only_evidence(tmp_path):
    f = Fixture(samples())
    with closing(sqlite3.connect(tmp_path / 'old.sqlite')) as db:
        match = detect_rule(records(f.hits), approved_rules()[0])[0]
        early.queue_final(db, [(match, make_alert_id(match))], at(20).isoformat())
        db.commit()
        early.finalize(f.client, final_db=db, path=tmp_path / 'early.sqlite', standalone_final=True)
    assert not f.docs


def test_failed_final_write_cannot_emit_confirmed_then_retries_same_late_input(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    reveal_late_tenth(f, state)
    write = f.create

    def deny_final(**kwargs):
        if kwargs['index'] == ALERTS:
            raise RuntimeError('final write refused')
        return write(**kwargs)

    f.client.create.side_effect = deny_final
    with pytest.raises(RuntimeError, match='checkpoint retained'):
        cycle(f, state, 170, early_auth=True)
    assert not alerts(f) and not any(index == early.NOTICES for index, _ in f.docs)
    f.client.create.side_effect = write
    assert cycle(f, state, 180, early_auth=True)['created'] == 1
    [notice] = NoticeReader(Operations(f.client, organizations={'team-a'})).listing([])['rows']
    assert notice['final_alert_id'] in alerts(f) and notice['effective_state'] == 'confirmed'


def test_notice_created_after_final_links_to_retained_alert(tmp_path):
    state = tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    mapping = f.client.indices.get_mapping.side_effect

    def unavailable_early_mapping(**kwargs):
        if kwargs['index'] == early.NOTICES:
            raise RuntimeError('notice index unavailable')
        return mapping(**kwargs)

    f.client.indices.get_mapping.side_effect = unavailable_early_mapping
    result = cycle(f, state, 22, early_auth=True)
    assert result['early_failed'] == 1 and result['created'] == 1
    written = deepcopy(alerts(f))
    assert result['early_final_link_pending'] == 1
    assert not any(index == early.NOTICES for index, _ in f.docs)
    f.client.indices.get_mapping.side_effect = mapping
    outcome = cycle(f, state, 30, early_auth=True)
    assert outcome['created'] == outcome['early_initials'] == 0
    [confirmed] = [doc for (index, _), doc in f.docs.items() if index == early.NOTICES]
    assert confirmed['notice']['state'] == 'confirmed'
    assert confirmed['body']['final_alert_id'] in written
    assert alerts(f) == written


def test_beyond_receipt_overlap_is_not_implicitly_replayed(tmp_path):
    state = tmp_path / 'fast.sqlite'
    events = samples()
    f = Fixture(events[:-1])
    for seconds in (20, 320, 620, 920):
        cycle(f, state, seconds)
    f.hits += events[-1:]
    result = cycle(f, state, 930)
    assert result['events'] == 0
    assert not alerts(f)


def test_legacy_normalizer_state_rejects_opt_in_before_schema_changes(tmp_path):
    path = tmp_path / 'normal.sqlite'
    with closing(sqlite3.connect(path)) as db:
        db.execute('CREATE TABLE config (id INTEGER PRIMARY KEY, initial_start TEXT)')
        db.execute('INSERT INTO config VALUES (1, ?)', (at(0).isoformat(),))
        db.commit()
    before = path.read_bytes()
    with pytest.raises(ValueError, match='Receipt policy changes'):
        run_once(Mock(), path, at(0).isoformat(), now=at(30), receipt_lag_seconds=2)
    assert path.read_bytes() == before


def test_state_modes_are_pinned_and_retrospective_keeps_existing_id(tmp_path):
    normal, fast = tmp_path / 'normal.sqlite', tmp_path / 'fast.sqlite'
    f = Fixture(samples())
    for hit in f.hits:
        hit['_source']['cloud_soc']['normalized_at'] = at(95).isoformat()
    assert cycle(f, fast, 100)['created'] == 1
    immutable = deepcopy(alerts(f))
    assert cycle(f, normal, 140, fast=False)['existing'] == 1
    prior = saved(normal)
    with pytest.raises(ValueError, match='requires_new_state'):
        cycle(f, normal, 150)
    assert saved(normal) == prior
    prior = saved(fast)
    with pytest.raises(ValueError, match='requires_new_state'):
        cycle(f, fast, 150, fast=False)
    assert saved(fast) == prior
    with pytest.raises(ValueError, match='independent_state'):
        run_retrospective(f.client, state_path=fast, start=at(0), now=at(200), lateness_seconds=60)
    # A sequential exact-evidence comparison on the same mock index. Distinct
    # workers with different evidence occupy different IDs; never co-run them.
    result = run_retrospective(f.client, state_path=tmp_path / 'retro.sqlite', start=at(0),
        now=at(140), lateness_seconds=60, scanner=f.scan, context_scanner=lambda *_args, **_kw: f.hits)
    assert result['existing'] == 1 and result['created'] == 0
    assert alerts(f) == immutable


def test_normalizer_short_receipt_grace_revisits_refresh_window_once(tmp_path):
    state = tmp_path / 'fast.sqlite'
    client = Mock()
    client.options.return_value = client
    hit = raw(9, 'journald')
    hit['_source']['@timestamp'] = at(8).isoformat()
    hit['_source']['event']['ingested'] = at(10).isoformat()
    docs, windows = {}, []
    def bulk(**kw):
        results = []
        for op, body in zip(kw['operations'][::2], kw['operations'][1::2]):
            ref = op['create']
            key = ref['_index'], ref['_id']
            if key in docs:
                results.append({'create': {'status': 409, 'error': {'type': 'version_conflict_engine_exception'}}})
            else:
                docs[key] = deepcopy(body)
                results.append({'create': {'status': 201}})
        return {'items': results}
    client.bulk.side_effect = bulk
    def scan(_client, lower, upper):
        windows.append((utc(lower), utc(upper)))
        assert utc(lower) <= at(10) < utc(upper)
        return [] if len(windows) == 1 else [hit]
    for seconds in (13, 15, 25):
        run_once(client, state, at(0).isoformat(), now=at(seconds), scanner=scan, receipt_lag_seconds=2)
    assert windows == [(at(0), at(11)), (at(0), at(13)), (at(0), at(23))]
    assert len(docs) == 2
    event, = [doc for (index, _), doc in docs.items() if index == NORMALIZED]
    assert utc(event['cloud_soc']['normalized_at']) == at(15)
    with pytest.raises(ValueError, match='Receipt policy changes'):
        run_once(client, state, at(0).isoformat(), now=at(40), scanner=scan)


@pytest.mark.parametrize(('module', 'main', 'option', 'worker'), [
    ('processing', normalizer_main, '--fast-receipts', 'run_once'),
    ('detection', detector_main, '--fast-auth-final', 'run_incremental'),
])
def test_production_cli_opt_in_routes_to_real_worker_without_changing_defaults(tmp_path, module, main, option, worker):
    ca = tmp_path / 'ca'
    ca.touch()
    args = ['--run', '--once', '--start', at(0).isoformat(), '--es-url', 'https://127.0.0.1:9200',
            '--state', str(tmp_path / 'state.sqlite'), '--ca-file', str(ca), '--api-key-file', 'fixture']
    prefix = f'cloud_soc.{module}.__main__'
    with patch(prefix + '.Elasticsearch') as es, patch(prefix + '.protected_key', return_value='fixture'), \
            patch(prefix + '.' + worker, return_value={'state': 'success', 'checkpoint': 'fixture'}) as run:
        policy, value = ('receipt_lag_seconds', 2) if module == 'processing' else ('fast_auth_final', True)
        assert main(args + [option]) == 0
        assert run.call_args.kwargs[policy] == value
        assert main(args) == 0
        assert policy not in run.call_args.kwargs
        es.reset_mock()
        args[args.index('--es-url') + 1] = 'https://example.invalid:9200'
        assert main(args + [option]) == 1
        es.assert_not_called()
