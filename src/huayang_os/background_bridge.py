"""Local event registration plus an optional explicit administrative wake API."""
import json
from urllib.request import Request, build_opener, ProxyHandler

from .flow_state import canonical

TRIGGER_CREDENTIAL = 'knowledge-maintenance-trigger'
CONTROL = 'background-maintenance:control'


def enabled(state):
    with state.db() as db:
        row = db.execute('SELECT value FROM meta WHERE key=?', (CONTROL,)).fetchone()
    if not row:
        return False
    try:
        return json.loads(row[0]).get('enabled') is True
    except (ValueError, AttributeError):
        return False


def control(state, status, *, event_id):
    if status not in ('running', 'paused', 'cancelled'):
        raise ValueError('invalid maintenance control')
    with state.db() as db:
        db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (CONTROL, canonical({'enabled': True, 'status': status, 'event_id': event_id})))


def enqueue_event(state, event):
    # Tool hooks remain captured in FlowState for the service to observe, but are
    # not independent global maintenance jobs. Tool IDs otherwise produce
    # durable tasks much faster than a maintenance batch can consume them.
    if event['kind'] == 'PostToolUse':
        return {'status': 'recorded_only', 'duplicate': False}
    from .background_tasks import BackgroundTasks
    queue = BackgroundTasks(state.directory / 'background', lambda _: {'status': 'deferred'})
    try:
        return queue.enqueue(event['id'], {key: event[key] for key in ('id', 'session', 'turn', 'kind')}
                             | {'event_id': event['id']})
    finally:
        queue.close()


def wake_runtime(runtime):
    """No redirects or environment proxies; failure leaves the original queue item."""
    try:
        vault = runtime.vault()
        row = vault.get(TRIGGER_CREDENTIAL)
        target = runtime.url('workbench')
        if (row.get('enabled') is not True or row.get('kind') != 'application'
                or row.get('service') != 'Huayang Knowledge Trigger' or row.get('address') != target):
            return False
        secret = vault.reveal(TRIGGER_CREDENTIAL, actor='knowledge-hook-wake')
        request = Request(target + '/internal/knowledge/wake', data=b'{}', method='POST',
                          headers={'Authorization': 'Bearer ' + secret, 'Content-Type': 'application/json'})
        from .knowledge import NoRedirect
        opener = build_opener(ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=.25) as response:
            return response.status == 202
    except Exception:
        return False
