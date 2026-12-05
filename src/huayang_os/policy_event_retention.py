"""Bounded retention references, never authorization or control decisions.

The container sees its own policies and the last verified host references.
No registration history is kept; replacing/turning off a policy releases its ID.
"""
from contextlib import closing, contextmanager
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
import time


HOST_REFRESH_SECONDS = 30
HOST_REFERENCE_FILE = 'policy-event-retention.json'
DIRECT_POLICIES = (
    ('config/engineering-rsi.json', 'authorizing_event_id'),
    ('config/knowledge-health.json', 'authorization_event_id'),
    ('config/knowledge-organization.json', 'authorization_event_id'),
    ('config/knowledge-disposition.json', 'authorizing_event_id'),
    ('model-settings/native-knowledge.json', 'authorizing_event_id'),
)


def _object(path, maximum=65536):
    try:
        if path.is_symlink() or path.stat().st_size > maximum:
            return {}
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _event(value):
    return isinstance(value, str) and re.fullmatch(r'evt-[a-f0-9]{32}', value) is not None


def host_references(config, directory):
    """Only existing enabled host lanes whose real gates depend on the event."""
    result = {}
    if config.get('native_knowledge_enabled') is True:
        value = config.get('native_knowledge_authorizing_event_id')
        if _event(value):
            result['native_knowledge'] = value
    bridge = config.get('feedback_bridge', {})
    if not isinstance(bridge, dict) or bridge.get('enabled') is not True:
        return result
    try:
        if Path(bridge['flow_state_dir']).resolve() != Path(directory).resolve():
            return result
        path = Path(bridge['policy_file'])
        policy = _object(path)
        if (policy.get('schema_version') == 1
                and _event(policy.get('authorizing_event_id'))
                and hashlib.sha256(path.read_bytes()).hexdigest() == bridge.get('policy_sha256')):
            result['feedback'] = policy['authorizing_event_id']
    except (OSError, TypeError, KeyError, ValueError):
        pass
    return result


def current_event_ids(directory, now):
    """Return at most seven current IDs; callers still check original events."""
    directory = Path(directory)
    work = directory.parent
    result = set()
    for name, field in DIRECT_POLICIES:
        policy = _object(work / name)
        if policy.get('schema_version') == 1 and policy.get('enabled') is True and _event(policy.get(field)):
            result.add(policy[field])
    snapshot = _object(work / 'cli-worker' / HOST_REFERENCE_FILE, 4096)
    refs = snapshot.get('references')
    if (snapshot.get('schema_version') == 1
            and isinstance(refs, dict) and set(refs) <= {'feedback', 'native_knowledge'}
            and all(_event(event) for event in refs.values())):
        # A stopped host is not a revocation. Only a verified new host config
        # replaces these references; there is no heartbeat-based expiry.
        result.update(refs.values())
    else:
        # Existing installations can protect identities before the first host
        # publication; containers do not have access to this host configuration.
        config = _object(work / 'config/cli-worker.json')
        result.update(host_references(config, directory).values())
    return result


def publish_host_references(config_path, work_root, *, now=None):
    """Atomically replace two IDs after successful config reads; no DB writes."""
    from .cli_executor import save_json
    work = Path(work_root)
    config_path = Path(config_path)
    # Only the canonical host config for this instance may publish references.
    if config_path.resolve() != (work / 'config/cli-worker.json').resolve():
        return
    # Read failure/mid-replacement must not revoke the last good authorization.
    if config_path.is_symlink() or config_path.stat().st_size > 65536:
        return
    config = json.loads(config_path.read_text(encoding='utf-8-sig'))
    if (not isinstance(config, dict) or not isinstance(config.get('state_dir'), str)
            or Path(config['state_dir']).resolve() != (work / 'cli-worker').resolve()
            or not isinstance(config.get('authorized_repositories'), dict)):
        return
    bridge = config.get('feedback_bridge', {})
    if not isinstance(bridge, dict):
        return
    refs = host_references(config, work / 'knowledge-flow')
    if bridge.get('enabled') is True and 'feedback' not in refs:
        return  # Changed/unreadable/unverified policy is not a revocation.
    if config.get('native_knowledge_enabled') is True and 'native_knowledge' not in refs:
        return
    if refs:
        # Check identities only, including paused sessions. No permission gate
        # is changed and no event or prompt is synthesized from the policy.
        path = (work / 'knowledge-flow/state.sqlite3').resolve()
        try:
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
                for event in set(refs.values()):
                    row = db.execute('SELECT kind,session,turn FROM events WHERE id=?', (event,)).fetchone()
                    if not row or row[0] != 'UserPromptSubmit' or not row[1] or not row[2]:
                        return
        except sqlite3.Error:
            return
    destination = work / 'cli-worker' / HOST_REFERENCE_FILE
    previous = _object(destination, 4096)
    if previous.get('schema_version') == 1 and previous.get('references') == refs:
        return
    stamp = time.time() if now is None else now
    destination.parent.mkdir(parents=True, exist_ok=True)
    save_json(destination, {
        'schema_version': 1, 'updated_at': stamp, 'references': refs})


@contextmanager
def host_retention_references(config_path, work_root):
    """Refresh on host start and config change, independent of gate/authority."""
    stop = threading.Event()

    def refresh():
        while not stop.wait(HOST_REFRESH_SECONDS):
            try:
                publish_host_references(config_path, work_root)
            except (OSError, ValueError):
                pass  # Preserve last verified IDs; this cannot authorize work.

    try:
        publish_host_references(config_path, work_root)
    except (OSError, ValueError):
        pass
    thread = threading.Thread(target=refresh, name='policy-event-retention', daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=2)
