"""Transactional incremental threshold detection; ES writes precede local commit."""
from cloud_soc.processing.errors import WorkerFailure, error_code
from copy import deepcopy
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
from uuid import uuid4

from cloud_soc.detection.engine import detect_rule, event_fingerprint, parse_event_timestamp, event_evidence, build_group_key, get_field_value, rule_revision
from cloud_soc.detection.worker import approved_rules, ALERTS
from cloud_soc.detection import fast_auth, staging
from cloud_soc.detection import early
from cloud_soc.elastic.repository import ensure_provenance_mapping, save_security_alert
from cloud_soc.main import make_alert_id, build_security_alert
from cloud_soc.processing.contract import NORMALIZED, STATUS
from cloud_soc.detection.telemetry import evaluate, exclusion, stats_for, runs, queue_committed_runs, flush_outbox, runtime_manifest
from cloud_soc.detection.profiles import source_observed, SCENARIO_RULE_IDS
from cloud_soc.detection.sequence import retention_seconds


def utc(value):
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00')) if isinstance(value, str) else value
    if not isinstance(stamp, datetime) or stamp.tzinfo is None:
        raise ValueError('timezone_required')
    return stamp.astimezone(timezone.utc)


def run_incremental(client, *, state_path, start, now=None, max_documents=20000, max_active_events=20000,
                    lateness_seconds=900, scanner=None, source_id='local', accept_legacy_exclusion=False, include_cloud=False, include_sequence=False, include_attacks=False, include_patterns=False, early_auth=False,
                    isolated_all=False, rule_ids=None, additional_rule_ids=None, status_id=None, fast_auth_final=False):
    """Late events beyond the finalized frontier are counted, never silently replayed.

    A 15-minute normalization receipt overlap handles bounded refresh/write delays.
    Rule/source identity is pinned; changing it requires a new explicit state file.
    """
    now, start = utc(now or datetime.now(timezone.utc)), utc(start)
    expected_status = 'detector-additional' if additional_rule_ids is not None else 'detector'
    scenario_owner = status_id == 'detector-security-scenarios'
    if scenario_owner and (not isinstance(additional_rule_ids, (list, tuple))
                           or len(additional_rule_ids) != len(SCENARIO_RULE_IDS)
                           or set(additional_rule_ids) != set(SCENARIO_RULE_IDS)
                           or early_auth or rule_ids is not None
                           or any((include_cloud, include_sequence, include_attacks, include_patterns, isolated_all))):
        raise ValueError('Scenario status requires only the separate nine-scenario worker')
    mall_owner = status_id == 'detector-mall-login'
    if mall_owner and (additional_rule_ids != ['WEB-AUTH-01'] or early_auth
                       or any((include_cloud, include_sequence, include_attacks, include_patterns, isolated_all))
                       or rule_ids is not None):
        raise ValueError('Mall status requires only the separate WEB-AUTH-01 worker')
    if (status_id not in (None, expected_status, 'detector-priority', 'detector-mall-login', 'detector-security-scenarios')
            or status_id == 'detector-priority' and (additional_rule_ids is not None or early_auth)):
        raise ValueError('Invalid status ownership')
    if fast_auth_final and status_id is not None:
        raise ValueError('Fast finalization owns only the default AUTH status')
    status_id = status_id or expected_status
    if (type(max_documents) is not int or type(max_active_events) is not int
            or not 1 <= max_documents <= 100000 or not 1 <= max_active_events <= 1_000_000
            or not 60 <= lateness_seconds <= 86400 or start > now):
        raise ValueError('invalid_incremental_options')
    if additional_rule_ids is not None and early_auth:
        raise ValueError('Additional profile cannot own AUTH early notices')
    rules = approved_rules(include_cloud=include_cloud, include_sequence=include_sequence,
                           include_attacks=include_attacks, include_patterns=include_patterns,
                           isolated_all=isolated_all, rule_ids=rule_ids, additional_rule_ids=additional_rule_ids)
    if fast_auth_final and (len(rules) != 1 or not fast_auth.supports(rules[0])):
        raise ValueError('Fast finalization requires the AUTH-001 threshold')
    path = Path(state_path)
    if path.is_symlink():
        raise ValueError('unsafe_state_path')
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
    except FileExistsError:
        if not path.is_file() or (os.name != 'nt' and stat.S_IMODE(path.stat().st_mode) & 0o077):
            raise ValueError('state_file_must_be_private_and_regular')
    identity = event_fingerprint({'rules': rules, 'start': start.isoformat(), 'lateness': lateness_seconds,
                                  'index': NORMALIZED, 'source': source_id, 'legacy_exclusion': accept_legacy_exclusion,
                                  'runtime_contract': 2, 'rule_versions': [rule_revision(rule) for rule in rules],
                                  **({'auth_finalization': fast_auth.CONTRACT} if fast_auth_final else {})})
    with closing(sqlite3.connect(path, timeout=0)) as db:
        if fast_auth_final and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                         "AND name IN ('state','review_state','early_runtime')").fetchone():
            raise ValueError('Fast finalization requires independent state')
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS runtime (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS telemetry_outbox (id TEXT PRIMARY KEY, body TEXT NOT NULL)')
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT body FROM runtime WHERE id=1').fetchone()
        saved = json.loads(row[0]) if row else {'identity': identity, 'checkpoint': start.isoformat(),
            'frontier': (start - timedelta(seconds=lateness_seconds)).isoformat(),
            'pending': {}, 'seen': {}, 'groups': {}, 'last_success': None, 'late_total': 0}
        if saved['identity'] != identity:
            raise ValueError('rule_or_scope_changed_requires_new_state')
        state = deepcopy(saved)
        checkpoint = utc(state['checkpoint'])
        if checkpoint > now:
            raise ValueError('clock_regression')
        receipt_grace = fast_auth.RECEIPT_GRACE if fast_auth_final else 30
        end = min(now - timedelta(seconds=receipt_grace), checkpoint + timedelta(minutes=5))
        receipt_overlap = timedelta(minutes=15)
        lateness = timedelta(seconds=lateness_seconds)
        lower = max(start, checkpoint - receipt_overlap)
        scan_state = staging.prepare(db, identity, checkpoint.isoformat(), lower.isoformat(), end.isoformat())
        lower, end = utc(scan_state['lower']), utc(scan_state['end'])
        counts = {'events': 0, 'created': 0, 'existing': 0, 'late': 0}
        if fast_auth_final:
            counts['fast_auth_final'] = 1
        rule_stats = stats_for(rules)
        run_id = str(uuid4())
        early_path = early.location(path)

        def reconcile_early(*, commit_final=True):
            counts.update(early.finalize(client, final_db=db, path=early_path, commit_final=commit_final,
                retained_matches=fast_auth.retained_matches(state) if fast_auth_final else (),
                standalone_final=fast_auth_final))

        if early_auth:
            try:
                has_final_queue = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='early_final_outbox'").fetchone()
                if fast_auth_final and has_final_queue:
                    # A final committed before a crash already owns this episode.
                    reconcile_early(commit_final=False)
                counts.update(early.run(client, path=early_path, rule=rules[0], identity=identity,
                    start=start, now=now, frontier=state['frontier'], budget=max_documents,
                    capacity=max_active_events, scanner=scanner))
                if not fast_auth_final and has_final_queue:
                    reconcile_early(commit_final=False)
            except Exception:
                # Provisional delivery must not disable the existing final detector.
                counts['early_failed'] = 1
                try:
                    early.delayed(client, early_path, verify_mapping=fast_auth_final)
                except Exception:
                    pass

        def publish(kind, error=None):
            history_pending = db.execute('SELECT count(*) FROM telemetry_outbox').fetchone()[0]
            health = 'failed' if kind == 'failed' else 'delayed' if (now - utc(state['checkpoint'])).total_seconds() > 1200 else 'warning' if history_pending or state.get('excluded_total') or state['late_total'] or state.get('legacy_excluded') or counts.get('early_failed') or counts.get('early_final_reconcile_required') else 'healthy'
            client.index(index=STATUS, id=status_id, document={'@timestamp': now.isoformat(),
                'runtime': runtime_manifest(rules, 'continuous'),
                'state': kind, 'detection': ','.join(rule['id'] for rule in rules), 'checkpoint': state['checkpoint'],
                'last_success': state['last_success'], 'error': error,
                'health': health, 'legacy_excluded': state.get('legacy_excluded', 0),
                'lag_seconds': max(0, int((now - utc(state['checkpoint'])).total_seconds())),
                'late_total': state['late_total'], 'excluded_total': state.get('excluded_total', 0),
                'history_pending': history_pending, 'counts': counts}, refresh=False)

        try:
            publish('running')
            flush_outbox(client, db)
            if end <= checkpoint:
                runs(client, rules, rule_stats, run_id=run_id, stamp=now.isoformat(), start=lower.isoformat(),
                     end=checkpoint.isoformat(), state='waiting')
                publish('waiting')
                db.commit()
                return counts
            resolved = client.indices.resolve_index(name=NORMALIZED)
            if resolved.get('aliases') or resolved.get('data_streams') or [r['name'] for r in resolved.get('indices', [])] != [NORMALIZED]:
                raise ValueError('unexpected_normalized_index')
            caps = client.field_caps(index=NORMALIZED, fields=['cloud_soc.normalized_at'])['fields'].get('cloud_soc.normalized_at', {})
            if set(caps) != {'date'}:
                raise ValueError('normalization_time_mapping_required')
            if not row:
                legacy = client.count(index=NORMALIZED, query={'bool': {'must_not': [{'exists': {'field': 'cloud_soc.normalized_at'}}]}})
                if legacy.get('_shards', {}).get('failed', 0) or type(legacy.get('count')) is not int:
                    raise ValueError('legacy_scope_check_failed')
                if legacy['count'] and not accept_legacy_exclusion:
                    raise ValueError('legacy_missing_normalization_time_requires_explicit_exclusion')
                state['legacy_excluded'] = legacy['count']
            if fast_auth_final and set(client.indices.get_mapping(index=ALERTS)) != {ALERTS}:
                raise ValueError('unexpected_alert_scope')
            ensure_provenance_mapping(client, ALERTS)
            if not staging.read_window(client, db, scan_state, budget=max_documents, seen=state['seen'], scanner=scanner):
                counts['input_pending'] = db.execute('SELECT count(*) FROM input_hits').fetchone()[0]
                publish('running', 'input_scan_pending')
                db.commit()
                return counts
            if fast_auth_final and not fast_auth.seal_scan(db, scan_state, row, now):
                return counts  # The state owner completed or replaced this scan during handoff.
            as_of = utc(scan_state['sealed_at']) if fast_auth_final else now
            frontier = utc(state['frontier'])
            added = set()
            for hit in staging.staged_hits(db):
                if hit.get('_index') != NORMALIZED or not hit.get('_id'):
                    raise ValueError('invalid_reference')
                event = deepcopy(hit['_source'])
                received = utc(event['cloud_soc']['normalized_at'])
                if not lower <= received < end:
                    raise ValueError('outside_receipt_range')
                key = hit['_id']
                if key in state['seen']:
                    continue
                event['_cloud_soc_meta'] = {'index': NORMALIZED, 'document_id': key}
                if not event_evidence(event)['complete']:
                    raise ValueError('incomplete_evidence')
                state['seen'][key] = received.isoformat()
                counts['events'] += 1
                try:
                    stamp = parse_event_timestamp(event)
                    late_stamp = stamp < frontier and (
                        not fast_auth_final or received - stamp > lateness)
                    time_reason = ('late_event' if late_stamp else
                                   'future_event_clock' if stamp > as_of + timedelta(minutes=5) else None)
                except (ValueError, TypeError):
                    time_reason = 'invalid_event_time'
                eligible = False
                late = False
                for rule in rules:
                    metrics = rule_stats[rule['id']]
                    metrics['input_events'] += 1
                    metrics['source_events'] += int(source_observed(event, rule['id']))
                    outcome, missing = evaluate(event, rule)
                    if outcome == 'excluded':
                        metrics['policy_excluded'] += 1
                        exclusion(client, event, rule, 'approved_policy_exception', [], now.isoformat(), run_id)
                        continue
                    metrics[outcome] += 1
                    if outcome == 'not_matched':
                        continue
                    group_fields = list(dict.fromkeys(['organization.id', *rule['group_by']]))
                    group_missing = [f for f in group_fields if get_field_value(event, f) in (None, '')]
                    organization = event.get('organization', {}).get('id')
                    reason = ('missing_condition_fields' if outcome == 'unknown' else
                              'missing_group_fields' if group_missing or not isinstance(organization, str) or not organization.strip() or build_group_key(event, group_fields) is None else time_reason)
                    if reason:
                        metrics['excluded'] += 1
                        if reason == 'late_event':
                            metrics['late'] += 1
                            late = True
                        exclusion(client, event, rule, reason, missing or group_missing, now.isoformat(), run_id)
                    else:
                        eligible = True
                if late:
                    counts['late'] += 1
                    state['late_total'] += 1
                if eligible:
                    state['pending'][key] = event
                    if fast_auth_final:
                        added.add(key)
            # Retain the legacy lateness frontier independently of fast positive decisions.
            settled_end = min(end, as_of - timedelta(seconds=30)) if fast_auth_final else end
            final = max(frontier, settled_end - lateness)
            ready = [] if fast_auth_final else [e for e in state['pending'].values() if parse_event_timestamp(e) < final]
            # Stateful engine preserves the same event ordering and cooldown as batch detection.
            extra_groups = state.setdefault('rule_groups', {})
            runtimes = {rule['id']: state['groups'] if i == 0 else extra_groups.setdefault(rule['id'], {})
                        for i, rule in enumerate(rules) if rule.get('type', 'threshold') in ('threshold', 'sequence', 'ordered', 'diversity', 'cardinality')}
            detections = []
            for rule in rules:
                if fast_auth_final:
                    detections, evaluated = fast_auth.detect(state, rule, added, end)
                    rule_stats[rule['id']].update(evaluated_events=evaluated, detection_matches=len(detections))
                    continue
                eligible_ready = [e for e in ready if evaluate(e, rule)[0] == 'matched' and
                                  build_group_key(e, list(dict.fromkeys(['organization.id', *rule['group_by']]))) is not None and
                                  all(get_field_value(e, f) not in (None, '') for f in ['organization.id', *rule['group_by']]) and
                                  isinstance(get_field_value(e, 'organization.id'), str) and get_field_value(e, 'organization.id').strip()]
                rule_stats[rule['id']]['evaluated_events'] = len(eligible_ready)
                found = detect_rule(eligible_ready, rule, runtime=runtimes.get(rule['id']))
                rule_stats[rule['id']]['detection_matches'] = len(found)
                detections.extend(found)
            final_links = [(detection, make_alert_id(detection)) for detection in detections]
            if fast_auth_final:
                fast_auth.retain(state, rules[0], final_links, end, final, lateness, receipt_overlap)
                active = len(state['pending']) + sum(len(matches) for matches in state['fast_matches'].values())
                if active > max_active_events:
                    raise ValueError('active_state_limit')
            for detection, identifier in final_links:
                result = save_security_alert(client, build_security_alert(detection), index_name=ALERTS,
                    document_id=identifier, refresh=False, index_prepared=True)
                if result['result'] not in ('created', 'existing'):
                    raise RuntimeError('unexpected_alert_write')
                counts[result['result']] += 1
                rule_stats[detection['rule_id']]['alerts_' + result['result']] += 1
            if not fast_auth_final:
                state['pending'] = {k: e for k, e in state['pending'].items() if parse_event_timestamp(e) >= final}
                for rule in rules:
                    groups = runtimes.get(rule['id'], {})
                    window = timedelta(seconds=retention_seconds(rule) if rule.get('type') == 'sequence'
                                       else rule['time_window']['seconds'])
                    cooldown = timedelta(seconds=rule.get('cooldown', {}).get('seconds', 0))
                    for key, group in list(groups.items()):
                        slot = 'failures' if rule.get('type') == 'sequence' else 'window'
                        group[slot] = [e for e in group[slot] if parse_event_timestamp(e) >= final - window]
                        if not group[slot] and (not group.get('last_alert') or utc(group['last_alert']) < final - cooldown):
                            del groups[key]
                active = len(state['pending']) + sum(len(g.get('window', g.get('failures', [])))
                    for groups in runtimes.values() for g in groups.values())
                if active > max_active_events:
                    raise ValueError('active_state_limit')
            state['seen'] = {k: t for k, t in state['seen'].items() if utc(t) >= end - receipt_overlap}
            state.update(checkpoint=end.isoformat(), frontier=final.isoformat(), last_success=now.isoformat())
            state['excluded_total'] = state.get('excluded_total', 0) + sum(c['excluded'] for c in rule_stats.values())
            runs(client, rules, rule_stats, run_id=run_id, stamp=now.isoformat(), start=lower.isoformat(),
                 end=end.isoformat(), state='evaluated')
            # Publish before commit: a status/write failure must not advance the checkpoint.
            publish('success')
            db.execute('INSERT OR REPLACE INTO runtime VALUES(1,?)', (json.dumps(state),))
            queue_committed_runs(db, rules, rule_stats, run_id=run_id, stamp=now.isoformat(),
                                 start=lower.isoformat(), end=end.isoformat())
            if early_auth:
                if not early.queue_final(db, final_links, final.isoformat(), standalone_final=fast_auth_final):
                    counts['early_final_reconcile_required'] = 1
            staging.clear(db)
            db.commit()
            if early_auth:
                try:
                    reconcile_early()
                except Exception:
                    counts['early_final_link_pending'] = 1
                    try:
                        early.delayed(client, early_path, verify_mapping=fast_auth_final)
                    except Exception:
                        pass
            # Checkpoint and delivery intent are now committed together. A later ES
            # failure must not rewind them or label this completed run as failed.
            try:
                db.execute('BEGIN IMMEDIATE')
                flush_outbox(client, db)
                db.commit()
            except Exception:
                db.rollback()
                try:
                    publish('success', 'history_delivery_pending')
                except Exception:
                    pass
            return counts
        except Exception as error:
            code = error_code(error, 'incremental_cycle_failed')
            db.rollback()
            if early_auth:
                try:
                    early.delayed(client, early_path, verify_mapping=fast_auth_final)
                except Exception:
                    pass
            if scan_state.get('pit'):
                try:
                    client.close_point_in_time(id=scan_state['pit'])
                except Exception:
                    pass
            state = saved
            try:
                runs(client, rules, rule_stats, run_id=run_id, stamp=now.isoformat(), start=lower.isoformat(),
                     end=end.isoformat(), state='failed', error=code)
            except Exception:
                pass
            try:
                publish('failed', code)
            except Exception:
                pass
            raise WorkerFailure('incremental_cycle_failed; checkpoint retained', code) from None
