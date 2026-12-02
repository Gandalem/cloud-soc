"""Receipt-first confirmation and bounded late repair for isolated AUTH-001."""
from collections import defaultdict
from datetime import datetime, timedelta
import json
import sqlite3

from cloud_soc.detection import staging
from cloud_soc.detection.engine import _detect_threshold, build_group_key, parse_event_timestamp

CONTRACT = 'auth-receipt-final-v1'
RECEIPT_GRACE = 2
GROUP_FIELDS = ['organization.id', 'source.ip']


def supports(rule):
    return (rule['id'] == 'AUTH-001' and rule.get('type', 'threshold') == 'threshold'
            and 'waf_sqli' not in rule and rule['group_by'] == GROUP_FIELDS
            and rule['time_window']['seconds'] == rule['cooldown']['seconds'] == 300)


def seal_scan(db, meta, runtime_row, now):
    """Persist the complete PIT input before any immutable alert can escape SQLite."""
    if 'sealed_at' in meta:
        return True
    meta['sealed_at'] = now.isoformat()
    staging.remember(db, meta)
    db.commit()
    # Another process could have acquired the lock after the seal. Never apply
    # cached runtime or a receipt scan that has since been consumed.
    try:
        db.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return False
        raise
    current = db.execute('SELECT body FROM runtime WHERE id=1').fetchone()
    scan = db.execute('SELECT body FROM input_scan WHERE id=1').fetchone()
    if current == runtime_row and scan and json.loads(scan[0]) == meta:
        return True
    db.rollback()
    return False


def detect(state, rule, added, end):
    """Re-evaluate changed groups in event order against already confirmed episodes."""
    prior_end = datetime.fromisoformat(state['checkpoint'])
    episodes = state.get('fast_matches', {})
    grouped = defaultdict(list)
    changed = set()
    for identifier, event in state['pending'].items():
        stamp = parse_event_timestamp(event)
        if stamp >= end:
            continue
        group = build_group_key(event, GROUP_FIELDS)
        grouped[group].append(event)
        if identifier in added or stamp >= prior_end:
            changed.add(group)

    matches, evaluated = [], 0
    cooldown = timedelta(seconds=rule['cooldown']['seconds'])
    for group in sorted(changed):
        candidates = grouped[group]
        finalized = [datetime.fromisoformat(m['window_end'])
                     for m in episodes.get(json.dumps(group, ensure_ascii=True), {}).values()]

        def available(_group, stamp):
            return all(abs(stamp - previous) >= cooldown for previous in finalized)

        matches.extend(_detect_threshold(candidates, rule, _accept_match=available))
        evaluated += len(candidates)
    return matches, evaluated


def retain(state, rule, final_links, end, frontier, lateness, receipt_overlap):
    episodes = state.setdefault('fast_matches', {})
    for match, identifier in final_links:
        group = json.dumps(tuple(match['group'][field] for field in GROUP_FIELDS), ensure_ascii=True)
        episodes.setdefault(group, {})[identifier] = {key: match[key] for key in
            ('group', 'rule_version', 'window_start', 'window_end', 'event_count')}

    # A timely normalization may first become visible in any overlapping scan.
    # Keep its full event-time context and all episodes that could suppress it.
    earliest = min(frontier, end - receipt_overlap - lateness)
    oldest_context = earliest - timedelta(seconds=rule['time_window']['seconds'])
    oldest_episode = oldest_context - timedelta(seconds=rule['cooldown']['seconds'])
    state['pending'] = {key: event for key, event in state['pending'].items()
                        if parse_event_timestamp(event) >= oldest_context}
    for group, matches in list(episodes.items()):
        episodes[group] = {key: match for key, match in matches.items()
                           if datetime.fromisoformat(match['window_end']) >= oldest_episode}
        if not episodes[group]:
            del episodes[group]


def retained_matches(state):
    return [item for group in state.get('fast_matches', {}).values() for item in group.items()]
