"""Read actual local capture order, including delayed inbox persistence."""

import json


def _turn_evidence_sql(session, turn, projection):
    """SQL expressions are fixed caller-owned columns/placeholders, never input."""
    return f'''SELECT {projection} FROM events o JOIN events e ON e.session=o.session
        LEFT JOIN meta om ON om.key='hook-ingress:'||o.id
        LEFT JOIN meta em ON em.key='hook-ingress:'||e.id
        WHERE o.id=(SELECT id FROM events WHERE session={session} AND turn={turn}
                    AND kind='UserPromptSubmit' ORDER BY created,rowid LIMIT 1)
        AND ((e.turn=o.turn AND e.kind IN ('Stop','Interrupt','SessionEnd'))
             OR (e.kind='SessionEnd' AND e.turn='')
             OR (e.kind='UserPromptSubmit' AND e.turn<>'' AND e.turn<>o.turn))
        AND CASE WHEN json_extract(om.value,'$.sequence') IS NOT NULL
                       AND json_extract(em.value,'$.sequence') IS NOT NULL
                 THEN json_extract(em.value,'$.sequence')>json_extract(om.value,'$.sequence')
                 ELSE (e.created>o.created OR (e.created=o.created AND e.rowid>o.rowid)) END'''


def ended_turn_sql(session, turn):
    return 'EXISTS (' + _turn_evidence_sql(session, turn, '1') + ')'


def open_job_turn_evidence(db):
    """Choose one existing witness and its source for each open turn."""
    pair_sql = _turn_evidence_sql('j.session', 'j.turn', 'json_array(o.id,e.id)')
    pairs = db.execute("SELECT (" + pair_sql + " LIMIT 1) FROM jobs j "
        "WHERE j.closed IS NULL AND j.turn<>'' GROUP BY j.session,j.turn")
    return {event_id for pair, in pairs if pair is not None for event_id in json.loads(pair)}


def ready_turn(state, session, turn):
    if not isinstance(session, str) or not session or not isinstance(turn, str) or not turn:
        return False
    with state.db() as db:
        return bool(db.execute('SELECT ' + ended_turn_sql('?', '?'), (session, turn)).fetchone()[0])
