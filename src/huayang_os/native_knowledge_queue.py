"""Durable, single-attempt knowledge requests on the existing CLI worker mount."""

from contextlib import closing, contextmanager
import json
import re
import sqlite3
import time

from .cli_executor import canonical, digest, real_path
from .flow_state import redact
from .knowledge_lock import shared_database_lock


LEGACY_MODEL = 'gpt-6.1-sol'
MODEL = 'gpt-6.2-sol'
MODELS = frozenset((LEGACY_MODEL, MODEL))
EFFORT = 'medium'
MAX_INPUT_BYTES = 128 * 1024
MAX_BOUND_INPUT_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_BYTES = 32 * 1024
REQUEST_LIFETIME = 900
MAX_QUEUED = 32
PURPOSES = frozenset(('organization', 'duplicate', 'summary', 'qa', 'review'))
ROLES = frozenset(('system', 'developer', 'user', 'assistant'))
FORMATS = frozenset(('text', 'json_object'))
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}')
SHA = re.compile(r'[a-f0-9]{64}')
USAGE_FIELDS = ('prompt_tokens', 'completion_tokens', 'total_tokens')
TERMINAL = frozenset(('completed', 'not_sent', 'unknown', 'invalid'))
WEKNORA_SOURCE_PROTOCOL = '## Source handling protocol (system-owned)'


class NativeKnowledgeQueueFull(ValueError):
    """A new request was not admitted. Existing requests remain readable."""


def _identifier(value, pattern=ID):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError('Invalid native knowledge request identity')
    return value


def _material(purpose, messages, output_format, context):
    if (not isinstance(purpose, str) or purpose not in PURPOSES
            or not isinstance(output_format, str) or output_format not in FORMATS
            or not isinstance(messages, list) or not 1 <= len(messages) <= 40):
        raise ValueError('Invalid native knowledge request')
    if context is not None:
        if not isinstance(context, dict) or set(context) != {'binding_id', 'binding_sha256', 'role'}:
            raise ValueError('Invalid native knowledge binding context')
        _identifier(context['binding_id'], re.compile(r'execbind-[a-f0-9]{32}'))
        _identifier(context['binding_sha256'], SHA)
        _identifier(context['role'], re.compile(r'[a-z][a-z_]{0,79}'))
        context = dict(context)
    normalized = []
    limit = MAX_BOUND_INPUT_BYTES if context is not None else MAX_INPUT_BYTES
    for item in messages:
        if (not isinstance(item, dict) or set(item) != {'role', 'content'}
                or not isinstance(item['role'], str) or item['role'] not in ROLES
                or not isinstance(item['content'], str) or '\x00' in item['content']
                or len(item['content']) > limit or redact(item['content']) != item['content']):
            raise ValueError('Invalid or sensitive native knowledge message')
        normalized.append({'role': item['role'], 'content': item['content']})
    if not any(item['role'] == 'user' and item['content'].strip() for item in normalized):
        raise ValueError('Native knowledge request requires user text')
    value = {'purpose': purpose, 'messages': normalized, 'output_format': output_format, 'context': context}
    raw = canonical(value)
    if len(raw.encode('utf8')) > limit:
        raise ValueError('Native knowledge request exceeds input bound')
    return raw


def _row_profile(row):
    stored = json.loads(row['context'])
    if isinstance(stored, dict) and 'model' in stored:
        model = stored['model']
        if set(stored) != {'model', 'context'} or not isinstance(model, str) or model not in MODELS:
            raise ValueError('Invalid native knowledge execution profile')
        return model, stored['context']
    # Rows admitted before the model was stored always used the legacy model.
    return LEGACY_MODEL, stored


def _projection(row):
    value = {key: row[key] for key in ('request_id', 'input_sha256', 'state', 'purpose', 'output_format')}
    model, context = _row_profile(row)
    value.update(model=model, reasoning_effort=EFFORT, context=context)
    if row['state'] in TERMINAL:
        result = json.loads(row['result'])
        value.update(result, receipt_sha256=digest(canonical([value, result]).encode('utf8')))
    return value


def request_digest(request_id, *, purpose, messages, output_format='text', context=None):
    _identifier(request_id)
    return digest(_material(purpose, messages, output_format, context).encode('utf8'))


class NativeKnowledgeQueue:
    def __init__(self, worker_root, *, clock=time.time):
        self.directory = real_path(real_path(worker_root) / 'native-knowledge')
        self.path = self.directory / 'queue.sqlite3'
        self.clock = clock

    @contextmanager
    def _db(self, *, create=False):
        if create:
            self.directory.mkdir(parents=True, exist_ok=True)
        path = real_path(self.path)
        with shared_database_lock(path.with_suffix('.access.lock')):
            target = path if create else path.as_uri() + '?mode=rw'
            with closing(sqlite3.connect(target, uri=not create, timeout=2)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA synchronous=FULL')
                db.execute('PRAGMA secure_delete=ON')
                if create:
                    db.execute('''CREATE TABLE IF NOT EXISTS requests (
                        request_id TEXT PRIMARY KEY, input_sha256 TEXT NOT NULL, state TEXT NOT NULL,
                        purpose TEXT NOT NULL, output_format TEXT NOT NULL, context TEXT NOT NULL,
                        created_at REAL NOT NULL, expires_at REAL NOT NULL, payload TEXT,
                        worker_id TEXT, result TEXT)''')
                    db.execute('CREATE INDEX IF NOT EXISTS ready ON requests (state, created_at)')
                yield db

    @staticmethod
    def _expire(db, now):
        db.execute("UPDATE requests SET state='not_sent', payload=NULL, result=? "
                   "WHERE state='queued' AND expires_at<=?",
                   (canonical({'reason': 'native_knowledge_queue_expired'}), now))

    def enqueue(self, request_id, *, purpose, messages, output_format='text', context=None, model=None):
        request_id = _identifier(request_id)
        if model is not None and (not isinstance(model, str) or model not in MODELS):
            raise ValueError('Invalid native knowledge execution model')
        raw = _material(purpose, messages, output_format, context)
        input_sha256 = digest(raw.encode('utf8'))
        with self._db(create=True) as db:
            db.execute('BEGIN IMMEDIATE')
            now = self.clock()
            self._expire(db, now)
            existing = db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
            if existing:
                if existing['input_sha256'] != input_sha256:
                    raise ValueError('Native knowledge request ID is already bound to different input')
                original = _projection(existing)
                if model is not None and original['model'] != model:
                    raise ValueError('Native knowledge request ID is already bound to a different model')
                return original
            queued = db.execute("SELECT COUNT(*) FROM requests WHERE state='queued'").fetchone()[0]
            if queued >= MAX_QUEUED:
                raise NativeKnowledgeQueueFull('Native knowledge queue is full')
            stored_context = canonical({'model': model or MODEL, 'context': context})
            db.execute('''INSERT INTO requests (request_id,input_sha256,state,purpose,output_format,context,
                created_at,expires_at,payload) VALUES (?,?,'queued',?,?,?,?,?,?)''',
                (request_id, input_sha256, purpose, output_format, stored_context, now, now + REQUEST_LIFETIME, raw))
            return _projection(db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone())

    def poll(self, request_id, input_sha256):
        _identifier(request_id)
        _identifier(input_sha256, SHA)
        if self.path.is_file():
            with self._db() as db:
                row = db.execute('SELECT * FROM requests WHERE request_id=?', (request_id,)).fetchone()
                if row:
                    if row['input_sha256'] != input_sha256:
                        raise ValueError('Native knowledge poll does not match original input')
                    # Only the queue's write transaction may end dispatch.
                    # A caller's clock says nothing about the persisted receipt.
                    return _projection(row)
        return {'request_id': request_id, 'input_sha256': input_sha256, 'state': 'missing'}

    def recover_abandoned(self, worker_id):
        """Only the exclusive host lane can close old unfinished dispatch intents."""
        _identifier(worker_id)
        if not self.path.is_file():
            return
        with self._db() as db:
            db.execute("UPDATE requests SET state='unknown',result=? WHERE state='running' AND worker_id<>?",
                       (canonical({'reason': 'native_knowledge_original_result_required'}), worker_id))

    def claim(self, worker_id):
        _identifier(worker_id)
        if not self.path.is_file():
            return None
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            self._expire(db, self.clock())
            if db.execute("SELECT 1 FROM requests WHERE state='running' LIMIT 1").fetchone():
                return None
            row = db.execute("SELECT * FROM requests WHERE state='queued' ORDER BY created_at, request_id LIMIT 1").fetchone()
            if row is None:
                return None
            raw = row['payload']
            try:
                payload = json.loads(raw)
                model, context = _row_profile(row)
                valid = (digest(raw.encode('utf8')) == row['input_sha256']
                         and _material(payload['purpose'], payload['messages'], payload['output_format'], payload['context']) == raw
                         and all(payload[key] == row[key] for key in ('purpose', 'output_format'))
                         and payload['context'] == context)
            except (KeyError, TypeError, ValueError, RecursionError):
                valid = False
            if not valid:
                db.execute("UPDATE requests SET state='not_sent',payload=NULL,result=? WHERE request_id=?",
                           (canonical({'reason': 'native_knowledge_request_binding_invalid'}), row['request_id']))
                return None
            db.execute("UPDATE requests SET state='running',worker_id=?,payload=NULL WHERE request_id=?",
                       (worker_id, row['request_id']))
            return {**payload, 'request_id': row['request_id'], 'input_sha256': row['input_sha256'],
                    'expires_at': row['expires_at'], 'worker_id': worker_id, 'model': model}

    def finish(self, attempt, state, *, reason=None, text=None, usage=None, thread_id=None, executable_sha256=None):
        if state == 'completed':
            if (not isinstance(text, str) or not text.strip() or len(text.encode('utf8')) > MAX_OUTPUT_BYTES
                    or redact(text) != text or not isinstance(usage, dict) or set(usage) != set(USAGE_FIELDS)
                    or any(type(count) is not int or not 0 <= count <= 10**12 for count in usage.values())
                    or usage['total_tokens'] != usage['prompt_tokens'] + usage['completion_tokens']
                    or usage['total_tokens'] == 0):
                raise ValueError('Invalid native knowledge completion')
            result = {'text': text, 'usage': usage, 'thread_id': _identifier(thread_id),
                      'executable_sha256': _identifier(executable_sha256, SHA)}
        elif state in TERMINAL - {'completed'} and isinstance(reason, str) and re.fullmatch(r'[a-z_]{1,100}', reason):
            result = {'reason': reason}
        else:
            raise ValueError('Invalid native knowledge outcome')
        encoded = canonical(result)
        identity = (attempt['request_id'], attempt['input_sha256'], attempt['worker_id'])
        with self._db() as db:
            written = db.execute("UPDATE requests SET state=?,result=? WHERE request_id=? AND input_sha256=? "
                                 "AND state='running' AND worker_id=?", (state, encoded, *identity))
            if written.rowcount == 1:
                return
            # A committed write can lose its acknowledgement when the outer lock releases.
            # Confirm the exact original outcome without rewriting the terminal row.
            confirmed = db.execute("SELECT 1 FROM requests WHERE request_id=? AND input_sha256=? "
                                   "AND worker_id=? AND state=? AND result=?", (*identity, state, encoded)).fetchone()
            if confirmed is None:
                raise ValueError('Native knowledge completion lost original dispatch identity')
