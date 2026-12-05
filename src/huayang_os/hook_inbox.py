"""Local durable ingress for real Hook deliveries; never reads transcripts.

The shared Flow database is deliberately outside the receiving critical section.
Only bounded, already redacted event fields are retained until the existing
background consumer records them under their original identity and timestamp.
"""
from bisect import bisect_right
from contextlib import contextmanager, suppress
import json
import errno
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from uuid import uuid4

from .cli_executor import real_path, save_json
from .flow_state import EVENTS, FlowError, bounded, canonical, fingerprint, redact
from .knowledge_lock import shared_database_lock, writer_lock
from .locking import LockBusy, is_sqlite_busy

MAX_RECEIPT_BYTES = 65536
MAX_INDEX_BYTES = MAX_RECEIPT_BYTES + 1024
FIELDS = ('id', 'event_key', 'session', 'turn', 'project', 'kind', 'tool_id',
          'created', 'updated', 'state', 'reason', 'reference', 'excerpt', 'evidence_complete')
RECEIPT = re.compile(r'hki-([0-9a-f]{32})-([0-9]{20})\Z')
_SESSION_NAME = re.compile('[0-9a-f]{32}')
_LEGACY_PAGE = 256
_LEGACY_INTERVAL = 60
_legacy_listing = None


def prepare_event(payload, *, clock=time.time):
    """Freeze the same event identity, completeness and timestamp as capture."""
    if not isinstance(payload, dict) or payload.get('hook_event_name') not in EVENTS:
        raise FlowError('不支持的事件')
    kind = payload['hook_event_name']
    session = bounded(payload.get('session_id', ''), 200)
    turn = bounded(payload.get('turn_id', ''), 200)
    tool_id = bounded(payload.get('tool_use_id', ''), 200)
    if not session:
        raise FlowError('缺少会话身份')
    text = payload.get('prompt', '') if kind == 'UserPromptSubmit' else ''
    if not isinstance(text, str):
        raise FlowError('文本字段类型无效')
    clean = redact(text)
    excerpt = bounded(clean, 8192, truncate=True)
    source_event = bounded(payload.get('source_event_id', payload.get('event_id', '')), 200)
    discriminator = tool_id or turn or source_event or uuid4().hex
    if kind == 'UserPromptSubmit':
        discriminator = source_event or ('prompt:' + fingerprint(clean))
    key = fingerprint(canonical([kind, session, turn, discriminator]))
    reference = {'transcript_path': payload.get('transcript_path'), 'turn_id': turn,
                 'tool_use_id': tool_id, 'format_is_not_stable': True}
    if source_event:
        reference['source_event_id'] = source_event
    encoded_reference = bounded(canonical(reference), 4096)
    now = clock()
    return dict(zip(FIELDS, ('evt-' + key[:32], key, session, turn,
                            bounded(payload.get('cwd', ''), 2048), kind, tool_id,
                            now, now, 'captured', '', encoded_reference, excerpt,
                            int(clean == text and excerpt == clean))))


def _material(event):
    return fingerprint(canonical({key: value for key, value in event.items()
                                  if key not in {'created', 'updated', 'state', 'reason'}}))


def _root(directory):
    path = real_path(Path(directory) / 'hook-inbox')
    if os.name == 'nt' and not str(path).startswith('\\\\?\\'):
        return Path('\\\\?\\' + str(path))
    return path


@contextmanager
def _session_gate(folder):
    folder.mkdir(parents=True, exist_ok=True)
    _ready_lock(folder / '.ingress.lock')
    with shared_database_lock(folder / '.ingress.lock', timeout=.25):
        yield


def _ready_lock(path):
    """Publish the lock byte once, before any process can lock that byte.

    Existing file_lock initializes an empty file before acquiring its byte lock.
    Concurrent initializers can otherwise flush onto an already locked byte on
    Windows. Only this inbox's new lock files use this bounded bootstrap.
    """
    if path.exists() and path.stat().st_size:
        return
    deadline = time.monotonic() + .25
    with path.open('a+b') as stream:
        while True:
            stream.seek(0)
            try:
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                if time.monotonic() >= deadline:
                    raise LockBusy('Hook本地锁初始化尚未完成') from None
                time.sleep(.005)
        try:
            if os.fstat(stream.fileno()).st_size == 0:
                stream.write(b'0')
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def _index(folder):
    path = folder / '.state.json'
    return _read(path, limit=MAX_INDEX_BYTES) if path.exists() else {'next': 1, 'cursor': 0}


def _plain(path, mode):
    status = path.lstat()
    return mode(status.st_mode) and not (
        getattr(status,'st_file_attributes',0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _pending_directory(root, *, create=False):
    directory = root/'.pending'
    try:
        valid = _plain(directory,stat.S_ISDIR)
    except FileNotFoundError:
        if not create:
            return None
        try:
            directory.mkdir()
            _sync_directory(root)
        except FileExistsError:
            pass
        valid = _plain(directory,stat.S_ISDIR)
    if not valid:
        raise FlowError('Hook待收提示目录无效')
    return directory


def _sync_directory(path):
    if os.name == 'nt':
        return
    descriptor = os.open(path,os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            os.fsync(descriptor)
        except OSError as error:
            if error.errno not in (errno.EINVAL,errno.ENOTSUP):
                raise
    finally:
        os.close(descriptor)


def _mark_pending(folder):
    """Publish an empty hint while holding this session's ingress gate."""
    directory = _pending_directory(folder.parent,create=True)
    marker = directory/folder.name
    try:
        with marker.open('xb') as stream:
            os.fsync(stream.fileno())
    except FileExistsError:
        if not _plain(marker,stat.S_ISREG) or marker.stat().st_size:
            raise FlowError('Hook待收提示无效')
    else:
        _sync_directory(directory)


def _try_mark_pending(folder):
    try:
        _mark_pending(folder)
        return True
    except (OSError,FlowError):
        # A hint is not the receipt. Legacy discovery still reads the
        # authoritative session if the advisory directory is unavailable.
        return False


def _caught_up(index):
    return index.get('pending') is None and index['cursor']+1 == index['next']


def _clear_pending(folder,index):
    """Only the ingress gate holder may clear a caught-up session hint."""
    if _caught_up(index):
        with suppress(OSError,FlowError):
            directory = _pending_directory(folder.parent)
            if directory:
                marker = directory/folder.name
                if _plain(marker,stat.S_ISREG) and marker.stat().st_size == 0:
                    marker.unlink(missing_ok=True)


def _read(path, *, limit=MAX_RECEIPT_BYTES):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise FlowError('Hook收件超过本地上限')
    return json.loads(raw)


def _path(folder, sequence):
    return folder / (f'{sequence:020d}.json')


def _publish(folder, frame):
    identities = folder / '.identities'
    identities.mkdir(exist_ok=True)
    identity = {'input_hash': frame['input_hash'], 'sequence': frame['sequence'],
                'receipt_id': frame['receipt_id'], 'created': frame['event']['created']}
    path = identities / (frame['event']['id'] + '.json')
    if path.exists() and _read(path) != identity:
        raise FlowError('原Hook事件身份已有不同输入，保留原收件不覆盖')
    save_json(path, identity)
    receipt_path = _path(folder, frame['sequence'])
    if not receipt_path.exists():
        save_json(receipt_path, frame)
    else:
        original = _read(receipt_path)
        if original.get('input_hash') != frame['input_hash']:
            raise FlowError('原Hook收件已有不同输入，保留原件不覆盖')


def _repair_publication(folder, index):
    frame = index.get('pending')
    if frame is None:
        return index
    if (not isinstance(frame, dict) or frame.get('sequence') != index['next'] - 1 or
            frame['input_hash'] != fingerprint(canonical([frame['event_hash'], frame['prompt_hash']])) or
            frame['event_hash'] != _material(frame['event'])):
        raise FlowError('Hook原始发布意图无效')
    _publish(folder, frame)
    repaired = {key: value for key, value in index.items() if key != 'pending'}
    save_json(folder / '.state.json', repaired)
    return repaired


def receive(directory, payload, *, clock=time.time):
    session = bounded(payload.get('session_id', ''), 200)
    folder = _root(directory) / fingerprint(session)[:32]
    with _session_gate(folder):
        index = _index(folder)
        repairing = index.get('pending') is not None
        if repairing:
            _try_mark_pending(folder)
        index = _repair_publication(folder,index)
        event = prepare_event(payload, clock=clock)
        event_hash = _material(event)
        prompt_hash = fingerprint(redact(payload.get('prompt', '')) if event['kind'] == 'UserPromptSubmit' else '')
        input_hash = fingerprint(canonical([event_hash, prompt_hash]))
        identities = folder / '.identities'
        identities.mkdir(exist_ok=True)
        identity_path = identities / (event['id'] + '.json')
        original = _read(identity_path) if identity_path.exists() else None
        if original:
            if original['input_hash'] != input_hash:
                raise FlowError('原Hook事件身份已有不同输入，保留原收件不覆盖')
            sequence = original['sequence']
            receipt_id = original['receipt_id']
            event['created'] = event['updated'] = original['created']
            if _path(folder, sequence).exists():
                current = _read(_path(folder, sequence))
                if not repairing and not _caught_up(index):
                    _try_mark_pending(folder)
                return {'state': current['state'], 'durable': True, 'event_id': event['id'],
                        'receipt_id': receipt_id, 'kind': event['kind'],
                        'evidence_complete': bool(event['evidence_complete'])}
        else:
            sequence = index['next']
            receipt_id = f'hki-{folder.name}-{sequence:020d}'
        receipt = {'schema_version': 1, 'state': 'pending', 'receipt_id': receipt_id,
                   'sequence': sequence, 'event': event, 'input_hash': input_hash,
                   'event_hash': event_hash, 'prompt_hash': prompt_hash}
        if len(canonical(receipt).encode('utf8')) > MAX_RECEIPT_BYTES:
            raise FlowError('Hook收件超过本地上限')
        if not repairing:
            _try_mark_pending(folder)
        if not original:
            # This single atomic fsync is the transaction's durable boundary:
            # allocation and complete bounded input can never become separated.
            index = dict(index, next=sequence + 1, pending=receipt)
            if len(canonical(index).encode('utf8')) > MAX_INDEX_BYTES:
                raise FlowError('Hook原子收件索引超过本地上限')
            save_json(folder / '.state.json', index)
            _repair_publication(folder, index)
        else:
            _publish(folder, receipt)
    return {'state': 'pending', 'durable': True, 'event_id': event['id'],
            'receipt_id': receipt_id, 'kind': event['kind'],
            'evidence_complete': bool(event['evidence_complete'])}


def status(directory, receipt_id):
    match = RECEIPT.fullmatch(receipt_id)
    if not match:
        raise FlowError('无效Hook收件回执')
    path = _path(_root(directory) / match[1], int(match[2]))
    if not path.exists():
        pending = _index(path.parent).get('pending')
        if pending and pending.get('receipt_id') == receipt_id:
            return {'state': 'pending', 'receipt_id': receipt_id,
                    'event_id': pending['event']['id'], 'durable': True}
        return {'state': 'missing', 'receipt_id': receipt_id}
    receipt = _read(path)
    event_id = receipt.get('event_id') or receipt.get('event', {}).get('id')
    return {'state': receipt['state'], 'receipt_id': receipt_id, 'event_id': event_id,
            'durable': True}


def record_failure(directory, stage, error, payload=None, *, once=False):
    """Keep only safe failure metadata; never an input, traceback or error text."""
    payload = payload if isinstance(payload, dict) else {}
    folder = _root(directory) / 'errors'
    folder.mkdir(parents=True, exist_ok=True)
    metadata = {'created': time.time(), 'stage': stage, 'error_type': type(error).__name__}
    for name in ('errno', 'winerror'):
        value = getattr(error, name, None)
        if type(value) is int:
            metadata[name] = value
    for name in ('session_id', 'turn_id', 'event_id', 'source_event_id'):
        value = payload.get(name)
        if isinstance(value, str):
            metadata[name + '_sha256'] = fingerprint(value)
    kind = payload.get('hook_event_name')
    if kind in EVENTS:
        metadata['kind'] = kind
    name = (fingerprint(canonical({key: value for key, value in metadata.items() if key != 'created'}))
            if once else uuid4().hex)
    path = folder / (name + '.json')
    if not once or not path.exists():
        save_json(path, metadata)


def _validate_frame(frame):
    event = frame['event']
    if (set(event) != set(FIELDS) or event['kind'] not in EVENTS or
            frame['event_hash'] != _material(event) or
            frame['input_hash'] != fingerprint(canonical([frame['event_hash'], frame['prompt_hash']])) or
            event['id'] != 'evt-' + event['event_key'][:32]):
        raise FlowError('Hook原始收件指纹无效')


def _persist(db, frame):
    event = frame['event']
    key = 'hook-ingress:' + event['id']
    original = db.execute('SELECT event_key FROM events WHERE id=?', (event['id'],)).fetchone()
    known = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    binding = {field: frame[field] for field in ('input_hash', 'receipt_id', 'sequence')}
    if known:
        try:
            previous = json.loads(known[0])
        except ValueError:
            raise FlowError('原Hook登记指纹无法读取') from None
        if (not isinstance(previous, dict) or not isinstance(previous.get('input_hash'), str)
                or type(previous.get('sequence')) is not int
                or previous['sequence'] != binding['sequence']
                or previous.get('receipt_id') != binding['receipt_id']):
            raise FlowError('原Hook登记与收件身份不一致')
        if previous['input_hash'] != binding['input_hash']:
            return 'conflict'
    if original and original[0] != event['event_key']:
        return 'conflict'
    if not original:
        db.execute('INSERT INTO events (' + ','.join(FIELDS) + ') VALUES (' +
                   ','.join('?' for _ in FIELDS) + ')', tuple(event[field] for field in FIELDS))
        # Retention can remove an event between its first commit and inbox ACK.
        # The original pending frame can restore it with the already-bound key.
        if not known:
            db.execute('INSERT INTO meta VALUES (?,?)', (key, canonical(binding)))
    return 'recorded'


def _persist_page(state, frames):
    """The Flow transaction ends before notification delivery begins."""
    from .background_bridge import CONTROL
    pending = [(sequence, frame) for sequence, frame in frames if frame['state'] == 'pending']
    if not pending:
        return {}, []
    with state.db() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('SAVEPOINT hook_page')
        try:
            outcomes = {sequence: _persist(db, frame) for sequence, frame in pending}
        except (sqlite3.IntegrityError, FlowError):
            db.execute('ROLLBACK TO hook_page')
            outcomes = _persist_independently(db, pending)
        db.execute('RELEASE hook_page')
        events = [frame['event'] for sequence, frame in pending if outcomes.get(sequence) == 'recorded'
                  and frame['event']['kind'] != 'PostToolUse']
        control = db.execute('SELECT value FROM meta WHERE key=?', (CONTROL,)).fetchone() if events else None
        try:
            enabled = bool(control and json.loads(control[0]).get('enabled') is True)
        except (ValueError, AttributeError):
            enabled = False
    return outcomes, events if enabled else []


def _persist_independently(db, pending):
    """On a rejected page, keep valid work inside the same Flow transaction."""
    outcomes = {}
    control_blocked = False
    for sequence, frame in pending:
        is_control = frame['event']['kind'] != 'PostToolUse'
        # A missing control can change the meaning of later controls in this
        # session. Tool receipts carry no turn-ending or queue work.
        if control_blocked and is_control:
            continue
        db.execute('SAVEPOINT hook_receipt')
        try:
            outcomes[sequence] = _persist(db, frame)
        except (sqlite3.IntegrityError, FlowError) as error:
            db.execute('ROLLBACK TO hook_receipt')
            outcomes[sequence] = error
            control_blocked = control_blocked or is_control
        db.execute('RELEASE hook_receipt')
    return outcomes


def _enqueue_notifications(state, events):
    """Deliver exact original notifications without holding the Flow gate."""
    if not events:
        return
    from .background_tasks import BackgroundTasks
    queue = BackgroundTasks(state.directory / 'background', lambda _: {'status': 'deferred'})
    try:
        with queue._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = time.time()
            for event in events:
                payload = {key: event[key] for key in ('id', 'session', 'turn', 'kind')} | {'event_id': event['id']}
                previous = db.execute('SELECT payload FROM background_tasks WHERE task_key=?', (event['id'],)).fetchone()
                if previous:
                    try:
                        matches = json.loads(previous[0]) == payload
                    except (ValueError, TypeError):
                        matches = False
                    if not matches:
                        return event['id']
                    continue
                db.execute('INSERT INTO background_tasks(task_key,payload,created,updated) VALUES (?,?,?,?)',
                           (event['id'], canonical(payload), now, now))
    finally:
        queue.close()


def _advance_cursor(folder, sequences):
    if not sequences:
        return
    with _session_gate(folder):
        current = _index(folder)
        cursor = current['cursor']
        for sequence in sequences:
            if sequence == cursor + 1:
                cursor = sequence
        if cursor != current['cursor']:
            current = dict(current,cursor=cursor)
            save_json(folder / '.state.json',current)
        _clear_pending(folder,current)


def _record_drain_error(state, folder, items, limit, sequence, scope, error, *, receipt_id=None):
    reason = 'needs_review'
    if isinstance(error, LockBusy) or is_sqlite_busy(error):
        reason = 'waiting_database' if scope == 'database' else 'waiting_session'
    if len(items) < limit:
        item = {'state': reason, 'sequence': sequence, 'error_type': type(error).__name__}
        if receipt_id:
            item['receipt_id'] = receipt_id
        items.append(item)
    try:
        record_failure(state.directory, 'drain:' + folder.name + ':' + str(sequence), error, once=True)
    except Exception:
        pass


def _drain_session(state, folder, limit, target_sequence=None, *, start_sequence=None):
    items = []
    acknowledged = []
    sequence = None
    lock_scope = 'session'
    try:
        if target_sequence is None and start_sequence is None:
            # The index is atomically published. A receipt arriving just after
            # an idle read is picked up on the next round-robin pass.
            try:
                observed = _index(folder)
                if _caught_up(observed):
                    markers = _pending_directory(folder.parent)
                    if markers and (markers/folder.name).exists():
                        with _session_gate(folder):
                            _clear_pending(folder,_index(folder))
                    return items
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                pass  # Recheck through the normal session gate.
        # Never hold the ingress gate while waiting for the Flow database.
        with _session_gate(folder):
            index = _repair_publication(folder, _index(folder))
            start = index['cursor'] + 1
            if start_sequence is not None:
                start = start_sequence
            end = min(index['next'] - 1, start + limit - 1)
            if target_sequence is not None:
                end = min(end, target_sequence)
        lock_scope = 'receipt'
        frames = []
        tail = None
        for sequence in range(start, end + 1):
            path = _path(folder, sequence)
            if not path.exists():
                # Identity publication may have been interrupted. Keep this
                # original slot pending so the exact retry cannot fall behind
                # an advanced cursor. Other sessions continue independently.
                tail = (sequence, None)
                break
            try:
                frame = _read(path)
                receipt_id = f'hki-{folder.name}-{sequence:020d}'
                if (frame.get('sequence') != sequence or frame.get('receipt_id') != receipt_id
                        or frame['state'] not in {'pending', 'recorded', 'conflict'}):
                    raise FlowError('Hook收件顺序或状态无效')
                if frame['state'] == 'pending':
                    _validate_frame(frame)
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                tail = (sequence, error)
                break
            frames.append((sequence, frame))
        sequence = frames[0][0] if frames else sequence
        lock_scope = 'database'
        outcomes, notices = _persist_page(state, frames)
        blocked_notice = _enqueue_notifications(state, notices)
        lock_scope = 'receipt'
        if any(outcomes.get(number) == 'recorded' and frame['event']['kind'] == 'SessionStart'
               for number, frame in frames):
            marker = folder.parent / '.cleanup.json'
            if not marker.exists():
                save_json(marker, {'schema_version': 1})
        prefix_blocked = False
        notice_blocked = False
        for sequence, frame in frames:
            result = outcomes.get(sequence, frame['state'])
            if frame['state'] == 'pending':
                if frame['event']['id'] == blocked_notice:
                    notice_blocked = True
                    result = FlowError('原Hook维护通知身份不一致；保留原收件')
                if isinstance(result, Exception):
                    prefix_blocked = True
                    _record_drain_error(state, folder, items, limit, sequence, 'database', result,
                                        receipt_id=frame['receipt_id'])
                    continue
                if result == 'pending' or (notice_blocked and result == 'recorded'
                                           and frame['event']['kind'] != 'PostToolUse'):
                    continue
                save_json(_path(folder, sequence), {key: frame[key] for key in
                          ('schema_version', 'receipt_id', 'sequence', 'input_hash')} |
                          {'state': result, 'event_id': frame['event']['id']})
            elif prefix_blocked:
                continue  # A terminal receipt beyond the gap has already been reported.
            acknowledged.append(sequence)
            items.append({'receipt_id': frame['receipt_id'], 'state': result,
                          'event_id': frame.get('event_id') or frame.get('event', {}).get('id')})
        if tail:
            sequence, error = tail
            if error:
                raise error
            items.append({'state': 'waiting_receipt', 'sequence': sequence})
    except Exception as error:
        # A damaged or incomplete local receipt remains recoverable and cannot
        # prevent another session, or already-captured feedback, from progressing.
        _record_drain_error(state, folder, items, limit, sequence, lock_scope, error)
    finally:
        try:
            _advance_cursor(folder, acknowledged)
        except Exception as error:
            _record_drain_error(state, folder, items, limit, sequence, 'session', error)
    return items


def _drain_target(state, folder, limit, target_sequence):
    """Import control events in order without rescanning old tool notifications.

    The priority cursor means earlier controls have been acknowledged; it does
    not acknowledge or discard deferred PostToolUse receipts. Normal FIFO
    recovery retains its separate contiguous cursor. Each call reads at most
    1024 new frames and imports at most the caller's limit.
    """
    with _session_gate(folder):
        index = _repair_publication(folder, _index(folder))
    priority = index.get('priority_cursor', index['cursor'])
    if type(priority) is not int or not 0 <= priority < index['next']:
        raise FlowError('Hook优先接续位置无效')
    start = max(index['cursor'], priority) + 1
    if target_sequence < start:
        # A previously bypassed tool receipt can also be explicitly requested.
        return _drain_session(state, folder, 1, target_sequence,
                              start_sequence=target_sequence), 0
    end = min(target_sequence, index['next'] - 1, start + 1023)
    items, deferred, scanned = [], 0, start - 1
    for sequence in range(start, end + 1):
        path = _path(folder, sequence)
        if not path.exists():
            items.extend(_drain_session(state, folder, 1, sequence, start_sequence=sequence))
            break
        try:
            frame = _read(path)
            if frame.get('sequence') != sequence:
                raise FlowError('Hook收件顺序无效')
        except (ValueError, OSError, TypeError, AttributeError) as error:
            items.append({'state': 'needs_review', 'sequence': sequence, 'error_type': type(error).__name__})
            record_failure(state.directory, 'target_scan', error)
            break
        if frame.get('state') in ('recorded', 'conflict'):
            scanned = sequence
            continue
        if sequence != target_sequence and frame.get('event', {}).get('kind') == 'PostToolUse':
            deferred += 1
            scanned = sequence
            continue
        batch = _drain_session(state, folder, 1, sequence, start_sequence=sequence)
        items.extend(batch)
        if not batch or any(item['state'] not in ('recorded', 'conflict') for item in batch):
            break
        scanned = sequence
        if len(items) >= limit:
            break
    if scanned >= start:
        with _session_gate(folder):
            current = _index(folder)
            save_json(folder / '.state.json', dict(current,
                priority_cursor=max(current.get('priority_cursor', 0), scanned)))
    return items, deferred


def _cleanup_if_idle(state, root):
    marker = root / '.cleanup.json'
    if not marker.exists():
        return
    try:
        if _read(marker) != {'schema_version': 1}:
            raise FlowError('Hook清理标记无效')
        # An idle page can cover only part of the round robin. Do not prune a
        # Flow event whose original notification/ACK is still pending elsewhere.
        for folder in root.iterdir():
            if folder.is_dir() and re.fullmatch('[0-9a-f]{32}', folder.name):
                try:
                    index = _index(folder)
                    if index.get('pending') is not None or index['cursor'] + 1 != index['next']:
                        return
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    return
        state.cleanup()
        marker.unlink()
    except LockBusy:
        # The resident poll retries the same durable marker when idle again.
        return
    except Exception as error:
        try:
            record_failure(state.directory, 'idle_cleanup', error)
        except OSError:
            pass


def _hint_names(root):
    try:
        directory = _pending_directory(root)
        if directory is not None:
            with os.scandir(directory) as entries:
                return sorted(entry.name for entry in entries if _SESSION_NAME.fullmatch(entry.name)
                              and entry.is_file(follow_symlinks=False))
    except (OSError,FlowError):
        pass
    return []


def _scan_state(path):
    try:
        if not _plain(path,stat.S_ISREG):
            raise ValueError('redirected hint cursor')
        saved = _read(path,limit=2048)
        if (isinstance(saved,dict)
                and all(value == '' or isinstance(value,str) and _SESSION_NAME.fullmatch(value)
                        for value in (saved['legacy_after'],saved['hint_after']))
                and type(saved['legacy_next_at']) in (int,float)
                and 0 <= saved['legacy_next_at'] <= time.time()+_LEGACY_INTERVAL):
            return {key:saved[key] for key in ('legacy_after','hint_after','legacy_next_at')}
    except (OSError,ValueError,KeyError,TypeError):
        pass  # A hint cursor has no authority over original receipts.
    return {'legacy_after':'','hint_after':'','legacy_next_at':0}


def _scan_legacy(root, scan):
    """Check a bounded page of legacy indexes and reconstruct missing hints."""
    global _legacy_listing
    if scan['legacy_next_at'] > time.time():
        return []
    if _legacy_listing is None or _legacy_listing[0] != root:
        with os.scandir(root) as entries:
            names = sorted(entry.name for entry in entries if _SESSION_NAME.fullmatch(entry.name)
                           and entry.is_dir(follow_symlinks=False))
        _legacy_listing = root,names
    names = _legacy_listing[1]
    start = bisect_right(names,scan['legacy_after'])
    page = names[start:start+_LEGACY_PAGE]
    fallback = []
    for name in page:
        folder = root/name
        try:
            if not _plain(folder,stat.S_ISDIR) or _caught_up(_index(folder)):
                continue
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            continue  # Leave unreadable originals for ordinary/targeted recovery.
        with suppress(LockBusy,OSError,ValueError,KeyError,TypeError,AttributeError):
            with _session_gate(folder):
                if not _caught_up(_index(folder)) and not _try_mark_pending(folder):
                    fallback.append(name)
    if start+len(page) == len(names):
        scan['legacy_after'] = ''
        scan['legacy_next_at'] = time.time()+_LEGACY_INTERVAL
        _legacy_listing = None
    else:
        scan['legacy_after'] = page[-1]
    return fallback


def drain(state, *, limit=100, receipt_id=None):
    """Bounded local recovery; a target includes its earlier session deliveries."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise FlowError('Hook接续批次上限须为1至100')
    root = _root(state.directory)
    if not root.exists():
        return {'state': 'idle', 'items': [], **({'target': status(state.directory, receipt_id)} if receipt_id else {})}
    target = RECEIPT.fullmatch(receipt_id) if receipt_id else None
    if receipt_id and not target:
        raise FlowError('无效Hook收件回执')
    items = []
    deferred = 0
    try:
        _ready_lock(root / '.drain.lock')
        with writer_lock(root / '.drain.lock'):
            last_folder = None
            if target:
                folders = [root / target[1]]
            else:
                scan_path = root/'.pending-scan.json'
                scan = _scan_state(scan_path)
                previous = dict(scan)
                fallback = _scan_legacy(root,scan)
                names = sorted(set(_hint_names(root))|set(fallback))
                split = bisect_right(names,scan['hint_after'])
                ordered = names[split:]+names[:split]
                if fallback:
                    # Give a legacy session with a damaged hint a bounded
                    # chance now, before its old-directory page moves on.
                    ordered.remove(fallback[0])
                    ordered.insert(0,fallback[0])
                folders = [root/name for name in ordered[:limit]]
            for folder in folders:
                if not target:
                    last_folder = folder.name
                    try:
                        if not _plain(folder,stat.S_ISDIR):
                            continue
                    except FileNotFoundError:
                        continue
                if target:
                    batch, deferred = _drain_target(state, folder, limit, int(target[2]))
                    items.extend(batch)
                else:
                    batch = _drain_session(state, folder, limit - len(items))
                    items.extend(batch)
                    # A database wait is shared by the remaining sessions too.
                    # Retrying each folder would multiply the same lock wait
                    # across one bounded batch without making progress.
                    if any(item.get('state') == 'waiting_database' for item in batch):
                        break
                if len(items) >= limit:
                    break
            if not target:
                if last_folder is not None:
                    scan['hint_after'] = last_folder
                if scan != previous:
                    save_json(scan_path,scan)
                if (not scan['legacy_after'] and not _hint_names(root)
                        and not any(item['state'] in ('recorded','conflict','waiting_database') for item in items)):
                    _cleanup_if_idle(state,root)
    except LockBusy:
        result = {'state': 'busy', 'items': items}
    else:
        result = {'state': 'processed' if items else 'idle', 'items': items}
    if receipt_id:
        result['target'] = status(state.directory, receipt_id)
        result['target_complete'] = result['target']['state'] == 'recorded'
        result['deferred_tool_notifications'] = deferred
        result['next_action'] = ('use_original_event' if result['target_complete'] else
                                 'review_original_conflict' if result['target']['state'] == 'conflict' else
                                 'resume_original_receipt' if result['target']['state'] == 'pending' else
                                 'locate_original_receipt')
    return result


def local_version_notice(directory, session, framework_root):
    """Bounded local file fingerprints; no FlowState or shared database read."""
    from .rule_versions import snapshot
    folder = _root(directory) / fingerprint(session)[:32]
    current = snapshot(framework_root=framework_root)
    try:
        with _session_gate(folder):
            path = folder / '.versions.json'
            previous = json.loads(path.read_text(encoding='utf8')) if path.exists() else None
            if previous == current:
                return ''
            save_json(path, current)
    except (LockBusy, OSError, ValueError):
        return ' 本轮规则与技能版本核对待继续；涉及的执行规则请按需重读。'
    if previous is None:
        return ' 当前本机会话已记录全局规则与自有技能版本；涉及的规则请按需重读，版本记录不代表已刷新本会话上下文。'
    changed = [name for name, digest in current.items() if previous.get(name) != digest]
    if changed:
        return ' 检测到相关版本变化：' + ', '.join(changed) + '；请按需重新读取原文，不代表已刷新本会话上下文。'
    return ''
