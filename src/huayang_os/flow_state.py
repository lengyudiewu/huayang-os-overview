"""Durable operational metadata, not a second knowledge corpus."""
from contextlib import contextmanager
from contextvars import ContextVar
import math
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from uuid import uuid4
from .locking import file_lock, LockBusy
from .knowledge_lock import shared_database_lock


class FlowError(ValueError):
    pass


DAY = 86400
TERMINAL = frozenset(('verified', 'no_capture', 'cancelled'))
UNCERTAIN = frozenset(('submit_intent', 'submission_unknown', 'submitted', 'tags_pending'))
EVENTS = frozenset(('SessionStart', 'UserPromptSubmit', 'PostToolUse', 'Stop'))


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def read_json_meta(db, key):
    """Read one JSON metadata value using the connection cache when available."""
    cached = getattr(db, 'json_meta', None)
    if callable(cached):
        return cached(key)
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(row[0]) if row else None


def fingerprint(value):
    return hashlib.sha256(value.encode('utf8')).hexdigest()


def unsent_draft_result(proposal, *, successors=()):
    """Return the local-only result fields of an original or replaced draft."""
    result = json.loads(proposal['result'])
    if not isinstance(result, dict):
        return None
    decision = proposal['decision']
    if decision not in ('create', 'update', 'defer'):
        return None
    draft_state = 'ambiguous' if decision == 'defer' else 'proposal'
    draft_fields = {'research_bindings', 'job_material_sha256'}
    if proposal['state'] == draft_state and proposal['updated'] == proposal['created']:
        return result if set(result) <= draft_fields else None
    if (proposal['state'] == 'obsolete' and isinstance(result.get('replaced_draft_by'), str)
            and result['replaced_draft_by'] in successors and result['replaced_draft_by'] != proposal['id']
            and set(result) <= draft_fields | {'replaced_draft_by'}):
        return result
    if (proposal['state'] == 'obsolete' and result.get('superseded_by_material')
            and result.get('job_material_sha256') and set(result) <= draft_fields | {'superseded_by_material'}):
        return result
    return None


def redact(text):
    text = re.sub(r'-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)',
                  '[REDACTED PRIVATE KEY]', text, flags=re.S)
    text = re.sub(r'\b(?:sk-|tp-)[A-Za-z0-9_.-]{12,}', '[REDACTED TOKEN]', text)
    text = re.sub(r'(?i)(?:bearer\s+)[A-Za-z0-9._~+/=-]+', 'Bearer [REDACTED]', text)
    text = re.sub(r'''(?im)((?:api[_-]?key|password|passwd|secret|token|密码|密钥)["']?\s*[=:：]\s*["']?)[^\s,;"'\}\]]+''',
                  r'\1[REDACTED]', text)
    return text


def clean_json(value):
    """Filter values before encoding; a regexp must never edit JSON structure."""
    if isinstance(value,str):
        return redact(value)
    if isinstance(value,list):
        return [clean_json(x) for x in value]
    if isinstance(value,dict):
        return {k:('[REDACTED]' if re.fullmatch(r'(?i)(api[_-]?key|password|passwd|secret|token|密码|密钥)',k)
                   else clean_json(v)) for k,v in value.items()}
    return value


def references(value):
    found=set()
    if isinstance(value,dict):
        for key,item in value.items():
            if key in ('event_id','job_id','proposal_id','path','reference') and isinstance(item,str):
                found.add(item)
            found.update(references(item))
    elif isinstance(value,list):
        for item in value:
            found.update(references(item))
    return found


def bounded(text, limit, *, truncate=False):
    if not isinstance(text, str):
        raise FlowError('文本字段类型无效')
    raw = text.encode('utf8')
    if len(raw) > limit:
        if not truncate:
            raise FlowError('文本超过约定字节上限；未静默截断')
        return raw[:limit].decode('utf8', errors='ignore')
    return text


_DATABASE_WAIT = ContextVar('flow_state_database_wait', default=(2, None))


class FlowState:
    def __init__(self, directory, *, clock=time.time):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'state.sqlite3'
        self.clock = clock
        with self.db() as db:
            # Writable initialization also installs missing lookup indexes on
            # legacy schemas. Read entrypoints use open_existing instead.
            if self._schema_ready(db):
                self._ensure_lookup_indexes(db)
                return
            db.executescript('''
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT OR IGNORE INTO meta VALUES ('schema','1');
                INSERT OR IGNORE INTO meta VALUES ('generation','0');
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY, event_key TEXT UNIQUE NOT NULL, session TEXT, turn TEXT,
                    project TEXT, kind TEXT, tool_id TEXT, created REAL, updated REAL,
                    state TEXT, reason TEXT, reference TEXT, excerpt TEXT, evidence_complete INTEGER);
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY, event_id TEXT REFERENCES events(id), session TEXT, turn TEXT,
                    stage TEXT, summary TEXT, evidence TEXT, created REAL, updated REAL, closed REAL,
                    reason TEXT, attempts INTEGER DEFAULT 0, next_retry REAL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS discoveries (id TEXT PRIMARY KEY, generation INTEGER,
                    kb TEXT, catalog_hash TEXT, catalog TEXT, created REAL);
                CREATE TABLE IF NOT EXISTS proposals (id TEXT PRIMARY KEY, job_id TEXT REFERENCES jobs(id),
                    discovery TEXT, decision TEXT, manifest TEXT, reason TEXT, expected_version TEXT,
                    state TEXT, created REAL, updated REAL, result TEXT);
                CREATE TABLE IF NOT EXISTS identities (identity TEXT PRIMARY KEY, kb TEXT, document TEXT,
                    status TEXT, version TEXT, content_hash TEXT, updated REAL, retired_by TEXT);
                CREATE TABLE IF NOT EXISTS uses (id TEXT PRIMARY KEY, session TEXT, turn TEXT, document TEXT,
                    version TEXT, content_hash TEXT, assessment TEXT, checked REAL, outcome TEXT, evidence TEXT);
                CREATE TABLE IF NOT EXISTS methods (id TEXT PRIMARY KEY, data TEXT, updated REAL);
            ''')
            if db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()[0] != '1':
                raise FlowError('不支持的流程数据版本')
            if 'current_proposal' not in {r[1] for r in db.execute('PRAGMA table_info(jobs)')}:
                db.execute('ALTER TABLE jobs ADD COLUMN current_proposal TEXT')
            self._ensure_lookup_indexes(db)

    @staticmethod
    def _ensure_lookup_indexes(db):
        for table, name, columns in (
                ('events', 'events_session_turn_kind_created', 'session,turn,kind,created'),
                ('meta', 'meta_key_nocase', 'key COLLATE NOCASE')):
            if name not in {row[1] for row in db.execute('PRAGMA index_list(' + table + ')')}:
                db.execute('CREATE INDEX ' + name + ' ON ' + table + '(' + columns + ')')

    @classmethod
    def open_existing(cls, directory, *, clock=time.time):
        """Defer schema verification to the first actual locked DB access.

        Read entrypoints must not initialize/migrate or acquire a redundant
        preliminary gate. The original db() gate still fences every connection.
        """
        state = cls.__new__(cls)
        state.directory = Path(directory).resolve()
        state.path = state.directory / 'state.sqlite3'
        state.clock = clock
        if not state.path.is_file():
            raise FlowError('现有流程数据库不存在；只读入口不创建或初始化')
        state._existing_only = True
        state._existing_schema_checked = False
        return state

    @staticmethod
    def _schema_ready(db):
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if 'meta' not in tables:
            return False
        meta = dict(db.execute("SELECT key,value FROM meta WHERE key IN ('schema','generation')"))
        if meta.get('schema') not in (None, '1'):
            raise FlowError('不支持的流程数据版本')
        required = {'meta', 'events', 'jobs', 'discoveries', 'proposals',
                    'identities', 'uses', 'methods'}
        return (meta.get('schema') == '1' and 'generation' in meta and required <= tables
                and 'current_proposal' in {row[1] for row in db.execute('PRAGMA table_info(jobs)')})

    @staticmethod
    def has_use_ledger(db):
        return db.execute("SELECT 1 FROM sqlite_master WHERE name='use_observations' AND type='table'").fetchone() is not None

    @classmethod
    def ensure_use_ledger(cls, db):
        # Installed atomically on first use/observe so read-only callers can open legacy DBs.
        if cls.has_use_ledger(db):
            return
        db.execute('''CREATE TABLE use_replacements (
            old_id TEXT PRIMARY KEY REFERENCES uses(id),
            new_id TEXT NOT NULL REFERENCES uses(id))''')
        db.execute('''CREATE TABLE use_observations (
            id INTEGER PRIMARY KEY, use_id TEXT NOT NULL REFERENCES uses(id), event_id TEXT,
            outcome TEXT NOT NULL, evidence TEXT NOT NULL, observed REAL,
            previous_use_id TEXT, previous_event_id TEXT,
            UNIQUE(use_id,event_id),
            FOREIGN KEY(previous_use_id,previous_event_id) REFERENCES use_observations(use_id,event_id))''')
        db.execute('CREATE INDEX use_observations_event ON use_observations(event_id,id)')
        db.execute('CREATE INDEX uses_turn_document ON uses(session,turn,document)')

    @classmethod
    def active_uses(cls, db, session, turn, *, document=None, assessment=None):
        sql = 'SELECT u.* FROM uses u WHERE u.session=? AND u.turn=?'
        params = (session, turn)
        if document is not None:
            sql += ' AND u.document=? AND u.assessment=?'
            params += (document, assessment)
        if cls.has_use_ledger(db):
            sql += ' AND NOT EXISTS (SELECT 1 FROM use_replacements r WHERE r.old_id=u.id)'
        return db.execute(sql + ' ORDER BY u.rowid', params).fetchall()

    @staticmethod
    def user_feedback_event(db, event_id):
        return db.execute('''SELECT e.session,e.created,e.project,e.rowid AS capture_id,
                json_extract(m.value,'$.sequence') AS sequence
            FROM events e LEFT JOIN meta m ON m.key='hook-ingress:'||e.id AND json_valid(m.value)
            WHERE e.id=? AND e.kind='UserPromptSubmit' ''', (event_id,)).fetchone()

    @staticmethod
    def feedback_follows(event, previous):
        if event['session'] == previous['session'] and all(type(row['sequence']) is int for row in (event,previous)):
            return event['sequence'] > previous['sequence']
        return (event['created'],event['capture_id']) > (previous['created'],previous['capture_id'])

    @staticmethod
    def use_observation_rows(db, where, params):
        # where is fixed SQL from the internal callers.
        return db.execute('''SELECT o.*,u.document,u.version,u.content_hash,
                p.version AS previous_version,p.content_hash AS previous_hash
            FROM use_observations o JOIN uses u ON u.id=o.use_id
            LEFT JOIN uses p ON p.id=o.previous_use_id
            WHERE ''' + where, params)

    @staticmethod
    def use_observation_result(row):
        previous = None
        if row['previous_event_id'] is not None:
            previous = {'use_id':row['previous_use_id'], 'event_id':row['previous_event_id'],
                        'version':row['previous_version'], 'content_hash':row['previous_hash']}
        return {key:row[key] for key in ('use_id','event_id','version','content_hash','outcome','observed')} | {
            'document_id':row['document'], 'evidence':json.loads(row['evidence']), 'previous':previous}

    def use_history(self, *, use_id=None, event_id=None, offset=0):
        if ((use_id is None) == (event_id is None) or type(offset) is not int or offset < 0
                or not isinstance(use_id if use_id is not None else event_id, str)):
            raise FlowError('须提供 use_id 或 event_id 之一以及有效分页位置')
        with self.db() as db:
            has_ledger = self.has_use_ledger(db)
            items = []
            if event_id is not None:
                if has_ledger:
                    rows = self.use_observation_rows(db, 'o.event_id=? ORDER BY o.id LIMIT 101 OFFSET ?',
                                                     (event_id,offset)).fetchall()
                    items = [self.use_observation_result(row) for row in rows]
                return {'items':items[:100], 'next_offset':offset+100 if len(items)>100 else None}
            use = db.execute('SELECT * FROM uses WHERE id=?', (use_id,)).fetchone()
            if use is None:
                raise FlowError('采用记录不存在')
            replacement = None
            if has_ledger:
                replacement = db.execute('SELECT new_id FROM use_replacements WHERE old_id=?', (use_id,)).fetchone()
                rows = self.use_observation_rows(db, 'o.use_id=? ORDER BY o.id LIMIT 101 OFFSET ?',
                                                 (use_id,offset)).fetchall()
                items = [self.use_observation_result(row) for row in rows]
            if not items and offset == 0 and use['outcome'] != 'unobserved':
                legacy = dict(use) | {'use_id':use_id, 'event_id':None, 'observed':None, 'previous_event_id':None}
                items = [self.use_observation_result(legacy)]
            assessment = json.loads(use['assessment'])
            result = {key:use[key] for key in ('id','session','turn','version','content_hash','outcome')} | {
                'document_id':use['document'], 'assessment':assessment,
                'purpose':assessment.get('purpose','adoption'), 'replaced_by':replacement[0] if replacement else None,
                'observations':items[:100]}
            return {'items':[result], 'next_offset':offset+100 if len(items)>100 else None}

    @contextmanager
    def database_wait(self, timeout, *, cumulative=False):
        """Set this context's gate wait, optionally sharing one deadline across connections."""
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError('invalid database wait timeout')
        deadline = time.monotonic() + timeout if cumulative else None
        token = _DATABASE_WAIT.set((timeout, deadline))
        try:
            yield
        finally:
            _DATABASE_WAIT.reset(token)

    @contextmanager
    def db(self):
        timeout, deadline = _DATABASE_WAIT.get()
        if deadline is not None:
            timeout = max(0, deadline - time.monotonic())
        with shared_database_lock(self.path.with_suffix('.access.lock'), timeout=timeout):
            existing = getattr(self, '_existing_only', False)
            sqlite_wait = 2 if deadline is None else min(2, max(0, deadline - time.monotonic()))
            db = (sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=sqlite_wait)
                  if existing else sqlite3.connect(self.path, timeout=sqlite_wait))
            try:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA foreign_keys=ON')
                db.execute('PRAGMA synchronous=FULL')
                db.execute('PRAGMA secure_delete=ON')
                with db:
                    if existing and not self._existing_schema_checked:
                        if not self._schema_ready(db):
                            raise FlowError('现有流程数据库需初始化或迁移；只读入口不修改schema')
                        self._existing_schema_checked = True
                    yield db
            finally:
                db.close()

    def generation(self):
        with self.db() as db:
            return int(db.execute("SELECT value FROM meta WHERE key='generation'").fetchone()[0])

    def ensure_writable(self):
        with self.db() as db:
            if db.execute("SELECT 1 FROM meta WHERE key='library-maintenance'").fetchone():
                raise FlowError('知识库正在维护迁移，保留待办；完成后重新核目录与版本')

    @staticmethod
    def advance(db):
        db.execute("UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='generation'")

    def capture(self, payload, *, create_pending=True):
        kind = payload.get('hook_event_name')
        if kind not in EVENTS:
            raise FlowError('不支持的事件')
        session = bounded(payload.get('session_id', ''), 200)
        turn = bounded(payload.get('turn_id', ''), 200)
        tool_id = bounded(payload.get('tool_use_id', ''), 200)
        if not session:
            raise FlowError('缺少会话身份')
        text = payload.get('prompt', '') if kind == 'UserPromptSubmit' else ''
        clean = redact(text)
        excerpt = bounded(clean, 8192, truncate=True)
        complete = (clean == text and excerpt == clean)
        source_event = bounded(payload.get('event_id', ''), 200)
        discriminator = tool_id or turn or source_event or uuid4().hex
        if kind == 'UserPromptSubmit':
            # A correction can arrive inside the same turn. Host event identity
            # wins; without it only identical bounded content is a retry.
            discriminator = source_event or ('prompt:' + fingerprint(clean))
        key = fingerprint(canonical([kind, session, turn, discriminator]))
        reference = {'transcript_path': payload.get('transcript_path'), 'turn_id': turn,
                     'tool_use_id': tool_id, 'format_is_not_stable': True}
        if source_event:reference['source_event_id'] = source_event
        # Reference is a recovery hint, never proof that the transcript was flushed.
        bounded(canonical(reference), 4096)
        now = self.clock()
        event_id = 'evt-' + key[:32]
        with self.db() as db:
            db.execute('INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (event_id, key, session, turn, bounded(payload.get('cwd', ''), 2048), kind,
                 tool_id, now, now, 'captured', '', canonical(reference), excerpt, int(complete)))
            if kind == 'UserPromptSubmit' and create_pending:
                current = db.execute('SELECT state FROM events WHERE id=?', (event_id,)).fetchone()[0]
                if current == 'captured':
                    db.execute('INSERT OR IGNORE INTO jobs '
                               '(id,event_id,session,turn,stage,summary,evidence,created,updated,reason) '
                               'VALUES (?,?,?,?,?,?,?,?,?,?)',
                               ('job-' + key[:32], event_id, session, turn,
                                'awaiting_analysis' if complete else 'needs_evidence', '', '[]', now, now, ''))
            return self._read_event(db, event_id)

    def unsettled_prompts(self, *, limit=100, after=None, session=None, turn=None, since_created=None, include_saved_work=False):
        """Bounded captured fragments only; never follows transcript references."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise FlowError('反馈事件分页上限须为1至100')
        if type(include_saved_work) is not bool:raise FlowError('反馈保存材料开关无效')
        states="state='captured'"
        if include_saved_work:
            states="("+states+" OR (state='work' AND EXISTS (SELECT 1 FROM jobs j WHERE j.event_id=events.id AND j.closed IS NULL AND j.stage IN ('awaiting_analysis','needs_evidence') AND j.current_proposal IS NULL)))"
        query="SELECT id,created FROM events WHERE kind='UserPromptSubmit' AND "+states
        params=[]
        if since_created is not None:
            import math
            if type(since_created) not in (int,float) or not math.isfinite(since_created) or since_created<0:raise FlowError('反馈启用时间无效')
            query+=' AND created>=?';params.append(since_created)
        if after is not None:
            if not isinstance(after,(list,tuple)) or len(after)!=2 or not isinstance(after[0],(float,int)) or not isinstance(after[1],str):
                raise FlowError('反馈事件游标无效')
            query+=' AND (created>? OR (created=? AND id>?))';params.extend([after[0],after[0],after[1]])
        for name,value in [('session',session),('turn',turn)]:
            if value is not None:
                if not isinstance(value,str) or not value:raise FlowError('反馈事件身份无效')
                query+=' AND '+name+'=?';params.append(value)
        with self.db() as db:
            rows=db.execute(query+' ORDER BY created,id LIMIT ?',params+[limit]).fetchall()
        return [self.get_event(row['id']) for row in rows]

    def get_event(self, event_id):
        with self.db() as db:
            return self._read_event(db, event_id)

    @staticmethod
    def _read_event(db, event_id):
        row = db.execute('SELECT * FROM events WHERE id=?', (event_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result['reference'] = json.loads(result['reference'])
        result['evidence_complete'] = bool(result['evidence_complete'])
        return result

    def get_job(self, job_id):
        with self.db() as db:
            row = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result['evidence'] = json.loads(result['evidence'])
        result['needs_review'] = result['closed'] is None and self.clock() - result['updated'] >= 30 * DAY
        return result

    def _saved_job(self, job_id, config=None):
        result=self.get_job(job_id)
        from .conclusion_contract import saving_feedback
        result['consumption']=saving_feedback(self,result,config)
        return result

    def _committed_job(self, committed_row, config=None, runtime=None):
        """Acknowledge this saved snapshot only after its transaction exits."""
        result=dict(committed_row)
        result['evidence']=json.loads(result['evidence'])
        result['needs_review']=result['closed'] is None and self.clock()-result['updated']>=30*DAY
        from .conclusion_contract import saving_feedback, material_fingerprint
        try:
            result['consumption']=saving_feedback(self,result,config,runtime)
        except LockBusy:
            # Only the derived feedback is unavailable. This is not proposal,
            # knowledge-consumption or engineering completion, nor a resend.
            result['saved']=True
            result['consumption']={'decision':None,'status':'waiting',
                'reason':'saved_feedback_read_pending','material_sha256':material_fingerprint(result),
                'next_step':'本地已保存；请沿此原待办读取消费反馈，不要重复提交。'}
        return result

    def settle(self, event_id, decision, *, summary='', evidence=None, consumption=None,
               expected_material=None, knowledge_config=None, feedback_runtime=None, acceptance=None):
        if decision not in ('casual', 'work', 'no_capture'):
            raise FlowError('分类须为 casual/work/no_capture')
        summary = bounded(redact(summary), 2048)
        evidence = [] if evidence is None else evidence
        if not isinstance(evidence, list) or len(evidence) > 30:
            raise FlowError('证据引用须为最多 30 项的列表')
        evidence_text = bounded(canonical(clean_json(evidence)), 8192)
        now = self.clock()
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            event = db.execute('SELECT session,turn,state,project,kind FROM events WHERE id=?', (event_id,)).fetchone()
            if event is None:
                raise FlowError('事件不存在')
            if event['state'] == 'feedback_identity_retained':
                raise FlowError('原反馈仅保留事件身份，不能重新分类')
            job_id = 'job-' + event_id[4:]
            old = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            from .conclusion_contract import material_fingerprint, bind
            if old and old['closed'] is not None:
                raise FlowError('待办已关闭，不能追加或重新分类')
            if expected_material is not None and (not old or material_fingerprint(old) != expected_material):
                raise FlowError('原待办或反馈已变化，未覆盖；重新整合当前短结论')
            if old and old['stage'] in UNCERTAIN:
                raise FlowError('待办含未确认提交，不能重新分类或清理')
            if old and old['stage'] not in ('awaiting_analysis', 'needs_evidence'):
                raise FlowError('待办已进入处理阶段，不能重置')
            if acceptance is not None:
                if (decision != 'work' or event['kind'] != 'UserPromptSubmit'
                        or not isinstance(acceptance, str) or not acceptance.strip()
                        or not Path(event['project']).is_absolute()):
                    raise FlowError('项目验收须从有项目路径的原事件明确登记')
                check = bounded(redact(acceptance.strip()), 1024)
                key = self._project_feedback_prefix(event['project']) + event_id
                db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', (key, canonical({
                    'id': job_id, 'event_id': event_id, 'summary': check, 'updated': now})))
            db.execute('UPDATE events SET state=?,reason=?,updated=? WHERE id=?',
                       (decision, 'Agent 分类，非 Hook 语义推断', now, event_id))
            if decision != 'work':
                db.execute("UPDATE events SET excerpt='' WHERE id=?", (event_id,))
                if old:
                    pending=db.execute("SELECT 1 FROM proposals WHERE job_id=? AND state IN ('submit_intent','submission_unknown','submitted','tags_pending')",(job_id,)).fetchone()
                    source=db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' AND json_extract(value,'$.job_id')=? AND json_extract(value,'$.state') IN ('submission_unknown','submitted')",(job_id,)).fetchone()
                    from .conclusion_contract import local_request_pending
                    if pending or source or local_request_pending(db,job_id):
                        raise FlowError('仍有同待办未确认请求，原材料保留且未关闭')
                if old and (old['summary'] or old['evidence']!='[]'):
                    db.execute("UPDATE jobs SET stage='no_capture',reason=?,closed=?,updated=? WHERE id=?",
                               ('Agent 明确决定无需知识沉淀；原材料保留，不代表工程完成',now,now,job_id))
                else:
                    db.execute('DELETE FROM jobs WHERE id=?', (job_id,))
                return {'id': event_id, 'decision': decision, 'saved_job_id':job_id if old else None}
            selected = json.loads(evidence_text)
            merged = json.loads(old['evidence']) if old else []
            for entry in selected:
                if entry not in merged: merged.append(entry)
            if len(merged) > 30: raise FlowError('待办证据引用已满，原记录保持不变')
            evidence_text = bounded(canonical(merged), 8192)
            db.execute('INSERT INTO jobs (id,event_id,session,turn,stage,summary,evidence,created,updated,reason) '
                       'VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET '
                       'stage=excluded.stage,summary=excluded.summary,evidence=excluded.evidence,updated=excluded.updated',
                       (job_id, event_id, event['session'], event['turn'], 'awaiting_analysis',
                        summary, evidence_text, now, now, ''))
            current = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            # Re-approving material containing feedback requires a current snapshot.
            if old and any(isinstance(x,dict) and 'feedback' in x for x in json.loads(old['evidence'])) and expected_material is None:
                db.execute('DELETE FROM meta WHERE key=?', ('conclusion-consumption:'+job_id,))
            else:
                bind(db,current,consumption=consumption,selected=selected,config=knowledge_config)
        return self._committed_job(current,knowledge_config,feedback_runtime)

    def update_job(self, job_id, *, stage, reason='', increment_attempt=False):
        with self.db() as db:
            count = db.execute('UPDATE jobs SET stage=?,reason=?,updated=?,attempts=attempts+? WHERE id=? AND closed IS NULL',
                              (stage, bounded(redact(reason), 2048), self.clock(), int(increment_attempt), job_id)).rowcount
            if count != 1:
                raise FlowError('待办不存在或已关闭')

    def project_feedback(self, project, *, workspace_aliases=(), event_id=None):
        """Read the same case from the project's configured workspace aliases."""
        prefixes = self._project_feedback_prefixes(project, workspace_aliases)
        with self.db() as db:
            if event_id is not None:
                rows = self._project_feedback_case(db, prefixes, event_id)
            else:
                rows = [json.loads(row[0]) for prefix in prefixes for row in db.execute(
                    "SELECT value FROM meta WHERE key>=? AND key<? "
                    "ORDER BY json_extract(value,'$.updated') DESC,key LIMIT 5",
                    (prefix, prefix+'\uffff'))]
            latest = sorted(rows, key=lambda item: (item['updated'], item['event_id']), reverse=True)[:5]
            for case in latest:
                check = fingerprint(case['summary'])
                observed = self._project_observation_prefix(case['event_id'], check)
                case['check_sha256'] = check
                case['observations'] = [json.loads(row[0]) for row in db.execute(
                    "SELECT value FROM meta WHERE key>=? AND key<? "
                    "ORDER BY json_extract(value,'$.observed_at') DESC,rowid DESC LIMIT ?",
                    (observed, observed+'\uffff', 20 if event_id is not None else 1))]
        return latest

    @staticmethod
    def _project_feedback_prefix(project):
        return 'project-acceptance:' + fingerprint(os.path.normcase(str(Path(project).resolve()))) + ':'

    @classmethod
    def _project_feedback_prefixes(cls, project, workspace_aliases):
        prefix = cls._project_feedback_prefix(project)
        aliases = tuple(cls._project_feedback_prefix(path) for path in workspace_aliases)
        return aliases if prefix in aliases else (prefix,)

    @staticmethod
    def _project_feedback_case(db, prefixes, event_id):
        if not isinstance(event_id, str) or not re.fullmatch(r'evt-[a-f0-9]{32}', event_id):
            raise FlowError('须提供原验收事件 ID')
        result = [db.execute('SELECT value FROM meta WHERE key=?', (prefix + event_id,)).fetchone()
                  for prefix in prefixes]
        return [json.loads(row[0]) for row in result if row]

    @staticmethod
    def _project_observation_prefix(event_id, check_sha256):
        return f'project-feedback-observation:{event_id}:{check_sha256}:'

    def observe_project_feedback(self, *, acceptance_event_id, event_id, outcome, check_sha256, evidence,
                                 workspace_aliases=()):
        if (outcome not in ('helpful', 'ineffective', 'regression', 'not_exercised', 'unknown')
                or not isinstance(event_id, str) or not isinstance(evidence, str) or not evidence.strip()):
            raise FlowError('须提供后续用户事件、实际观察和简短证据')
        with self.db() as db:
            event = self.user_feedback_event(db, event_id)
            if not event or not Path(event['project']).is_absolute() or event_id == acceptance_event_id:
                raise FlowError('后续观察须绑定另一条真实用户事件')
            prefixes = self._project_feedback_prefixes(event['project'], workspace_aliases)
            cases = self._project_feedback_case(db, prefixes, acceptance_event_id)
            if not cases or fingerprint(cases[0]['summary']) != check_sha256:
                raise FlowError('原验收不在当前项目或验收内容已变化')
            case = cases[0]
            previous = self.user_feedback_event(db, acceptance_event_id)
            if event['created'] < case['updated'] or previous and not self.feedback_follows(event, previous):
                raise FlowError('观察事件须晚于原验收登记')
            key = self._project_observation_prefix(acceptance_event_id, check_sha256) + event_id
            result = {'acceptance_event_id':acceptance_event_id, 'check_sha256':check_sha256,
                      'event_id':event_id, 'outcome':outcome, 'evidence':bounded(redact(evidence.strip()), 1024),
                      'observed_at':event['created']}
            value = canonical(result)
            db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)', (key, value))
            if db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()[0] != value:
                raise FlowError('同一后续事件已为这项验收登记其他结果')
        return result

    def _retire_corrected_draft(self, db, job, correction_hash):
        if job['stage'] != 'proposal' or not job['current_proposal']:
            return False
        proposal = db.execute("SELECT * FROM proposals WHERE id=? AND job_id=? AND state='proposal'",
                              (job['current_proposal'],job['id'])).fetchone()
        frozen = unsent_draft_result(proposal) if proposal else None
        if not frozen or not frozen.get('job_material_sha256') or frozen['job_material_sha256'] == correction_hash:
            return False
        now = self.clock()
        db.execute("UPDATE proposals SET state='obsolete',updated=?,result=? WHERE id=?",
                   (now,canonical({**frozen,'superseded_by_material':correction_hash}),proposal['id']))
        db.execute("UPDATE jobs SET stage='awaiting_analysis',current_proposal=NULL,updated=? WHERE id=?",
                   (now,job['id']))
        return True

    def _save_correction_followup(self, db, job, entry):
        followup = 'job-' + fingerprint(canonical([job['id'],entry]))[:32]
        body = bounded(canonical([{'job_id':job['id'],'role':'correction_of'},entry]),8192)
        now = self.clock()
        inserted = db.execute('INSERT INTO jobs (id,event_id,session,turn,stage,summary,evidence,created,updated,reason) '
            'VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING',
            (followup,job['event_id'],job['session'],job['turn'],'awaiting_analysis',entry['feedback'],body,
             now,now,'原待办材料已满，按同一事件保留更正')).rowcount
        db.execute('INSERT OR IGNORE INTO meta VALUES (?,?)', ('job-correction:'+job['id']+':'+followup,job['id']))
        return (db.execute('SELECT * FROM jobs WHERE id=?',(followup,)).fetchone(),bool(inserted))

    def note(self, job_id, *, text, evidence=None, summary=None, consumption=None,
             expected_material=None, knowledge_config=None, feedback_runtime=None):
        """Append local feedback, retaining any submission that may have been sent."""
        text = bounded(redact(text), 2048)
        if not text.strip() or not isinstance(evidence, list) or len(evidence) > 30:
            raise FlowError('反馈需要非空正文和最多 30 项证据引用')
        entry = {'feedback':text, 'sources':clean_json(evidence)}
        if summary is not None: summary = bounded(redact(summary),2048)
        if consumption is not None and (summary is None or expected_material is None):
            raise FlowError('公开更正/载体决定需要当前整合短摘要及原材料指纹')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            if not row or row['closed'] is not None:
                raise FlowError('待办不存在或已关闭；不能重开旧提交')
            from .conclusion_contract import material_fingerprint, bind
            if expected_material is not None and material_fingerprint(row) != expected_material:
                raise FlowError('原待办或反馈已变化，未覆盖；重新整合当前短结论')
            if consumption is not None and (row['stage'] not in ('awaiting_analysis','needs_evidence') or row['current_proposal']):
                raise FlowError('原方案已进入处理，不得改写其公开输入')
            saved = json.loads(row['evidence'])
            added = entry not in saved
            if added:
                saved.append(entry)
            if consumption is not None:
                for source in clean_json(evidence):
                    if source not in saved:saved.append(source)
            content = canonical(saved)
            if len(saved) > 30 or len(content.encode('utf8')) > 8192:
                if not added or consumption is not None or job_id.startswith(('job-unit-', 'job-governance-')):
                    raise FlowError('待办证据引用已满，原记录保持不变')
                current, inserted = self._save_correction_followup(db,row,entry)
                if inserted:
                    self._retire_corrected_draft(db,row,material_fingerprint(current))
            else:
                db.execute('UPDATE jobs SET evidence=?,summary=?,updated=? WHERE id=?',
                           (content,summary if consumption is not None else row['summary'],self.clock(),job_id))
                current=db.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
                if added and self._retire_corrected_draft(db,row,material_fingerprint(current)):
                    current = db.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
                if consumption is not None:
                    bind(db,current,consumption=consumption,selected=clean_json(evidence),config=knowledge_config)
        return self._committed_job(current,knowledge_config,feedback_runtime)

    def finish(self, job_id, decision, *, reason, expected=None):
        if decision not in ('no_capture', 'cancelled') or not reason.strip():
            raise FlowError('关闭需要明确的结论与理由；提交验证由协调器完成')
        if expected is not None and (not isinstance(expected, dict) or not isinstance(expected.get('controls', {}), dict)):
            raise FlowError('关闭的预期版本字段无效')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
            if not row or row['stage'] in UNCERTAIN:
                raise FlowError('未知写入不得以取消任务代替核对')
            if expected is not None:
                if (not {'summary_utf8','evidence_json_utf8','stage','current_proposal'} <= expected.keys()
                        or set(expected) - {'summary_utf8','evidence_json_utf8','stage','current_proposal','controls'}
                        or row['closed'] is not None or row['stage'] != expected['stage']
                        or row['current_proposal'] != expected['current_proposal']
                        or hashlib.sha256(row['summary'].encode('utf8')).hexdigest() != expected['summary_utf8']
                        or hashlib.sha256(row['evidence'].encode('utf8')).hexdigest() != expected['evidence_json_utf8']):
                    raise FlowError('原待办或反馈已变化，未关闭；重新审阅后处理')
                for key, value in expected.get('controls', {}).items():
                    current_control = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
                    if (current_control[0] if current_control else None) != value:
                        raise FlowError('处置控制已变化，未关闭待办')
            pending = db.execute("SELECT 1 FROM proposals WHERE job_id=? AND state IN ('submit_intent','submission_unknown','submitted','tags_pending')", (job_id,)).fetchone()
            from .conclusion_contract import local_request_pending
            if pending or local_request_pending(db,job_id):
                raise FlowError('仍有同待办未确认请求')
            for source in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'"):
                receipt=json.loads(source[0])
                if receipt.get('job_id')==job_id and receipt.get('state') in ('submission_unknown','submitted'):
                    raise FlowError('仍有未确认来源文件，先 recover，不得关闭待办')
            now = self.clock()
            db.execute('UPDATE jobs SET stage=?,reason=?,updated=?,closed=? WHERE id=?',
                       (decision, bounded(redact(reason), 2048), now, now, job_id))
            db.execute("UPDATE proposals SET state='cancelled',updated=? WHERE job_id=? AND state IN ('proposal','ambiguous')",(now,job_id))

    def pending_count(self, session=None):
        with self.db() as db:
            return db.execute('SELECT count(*) FROM jobs WHERE closed IS NULL'+
                (' AND session=?' if session is not None else ''), () if session is None else (session,)).fetchone()[0]

    def claim_finish_notice(self, pending):
        """Notice meaningful changed work once across chats; never close its job."""
        changed=[]
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            for job in pending:
                row=db.execute('SELECT * FROM jobs WHERE id=? AND closed IS NULL',(job['id'],)).fetchone()
                if not row or not (row['summary'] or row['evidence']!='[]' or row['current_proposal']):
                    continue
                signature=fingerprint(canonical([row[k] for k in ('stage','summary','evidence','current_proposal')]))
                key='finish-notice:'+row['id']
                previous=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
                if previous and previous[0]==signature:
                    continue
                db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,signature))
                changed.append(row['id'])
                if len(changed)==3:
                    break
        return changed

    def review(self, session, turn, *, offset=0):
        """One inbox: this turn plus saved work from turns that reached Stop."""
        if not isinstance(session, str) or not session or not isinstance(turn, str):
            raise FlowError('统一处理入口需要真实会话和回合身份')
        if type(offset) is not int or offset < 0:
            raise FlowError('待办分页位置无效')
        from .turn_completion import ended_turn_sql
        from .feedback_fallback import classification_receipt_reason
        clause = (" FROM jobs j WHERE j.closed IS NULL AND ((j.session=? AND j.turn=?) "
                  "OR j.stage IN ('submit_intent','submission_unknown','submitted','tags_pending') "
                  "OR EXISTS (SELECT 1 FROM meta m WHERE m.key LIKE 'source-upload:%' AND json_extract(m.value,'$.job_id')=j.id "
                  "AND json_extract(m.value,'$.state') IN ('submission_unknown','submitted')) "
                  "OR (j.turn<>'' AND " + ended_turn_sql("j.session", "j.turn") + "))")
        with self.db() as db:
            total = db.execute('SELECT count(*)'+clause, (session,turn)).fetchone()[0]
            ids = db.execute('SELECT j.id'+clause+
                ' ORDER BY (j.session=? AND j.turn=?) DESC,j.created,j.id LIMIT 100 OFFSET ?',
                (session,turn,session,turn,offset)).fetchall()
        pending = [self._saved_job(row['id']) for row in ids]
        with self.db() as db:
            sources=[json.loads(r[0]) for r in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")]
            failed = db.execute(
                "SELECT e.id,e.turn,json_extract(m.value,'$.reason') AS reason FROM events e "
                "JOIN meta m ON m.key='feedback-fallback:'||e.id "
                "LEFT JOIN jobs j ON j.id='job-'||substr(e.id,5) "
                "LEFT JOIN meta c ON c.key='conclusion-consumption:'||j.id "
                "WHERE e.session=? AND e.kind='UserPromptSubmit' "
                "AND (e.state='captured' OR (e.state='work' AND j.stage IN ('awaiting_analysis','needs_evidence') "
                "AND j.closed IS NULL AND j.current_proposal IS NULL AND c.key IS NULL)) "
                "AND json_extract(m.value,'$.event_id')=e.id AND json_extract(m.value,'$.state')='invalid' "
                "ORDER BY e.created DESC,e.id LIMIT 10", (session,)).fetchall()
        without_verdict = [{'event_id':row['id'], 'turn':row['turn'],
                            'reason':row['reason'] if row['reason']=='native_cli_result_rejected'
                            else classification_receipt_reason({'state':'invalid','reason':row['reason']})}
                           for row in failed]
        return {'pending':pending, 'pending_total':total,
                'feedback_without_verdict':without_verdict,
                'source_uploads':[r for r in sources if r.get('state') in ('submission_unknown','submitted','not_sent')],
                'next_offset':offset+len(pending) if offset+len(pending)<total else None,
                'model_calls':0, 'remote_writes':0}

    def pending(self, session=None, *, turn=None, offset=0):
        if type(offset) is not int or offset<0:
            raise FlowError('待办分页位置无效')
        with self.db() as db:
            query = 'SELECT id FROM jobs WHERE closed IS NULL'
            params = ()
            if session is not None:
                query += ' AND session=?'
                params = (session,)
            if turn is not None:
                query += ' AND turn=?'
                params += (turn,)
            rows = db.execute(query + ' ORDER BY created,id LIMIT 100 OFFSET ?', params+(offset,)).fetchall()
        return [self.get_job(row[0]) for row in rows]

    def cleanup(self):
        now = self.clock()
        from .policy_event_retention import current_event_ids
        from .published_units import PublishedUnits
        from .turn_completion import open_job_turn_evidence
        policy_events = sorted(current_event_ids(self.directory, now))
        with file_lock(self.directory/'writer.lock'), file_lock(self.directory/'records/.submit.oslock'), self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            jobs={r['id']:dict(r) for r in db.execute('SELECT * FROM jobs')}
            turn_evidence = open_job_turn_evidence(db)
            pinned=PublishedUnits.pending_prepared_jobs(db)
            for job in jobs.values():
                if job['closed'] is None:
                    pinned.add(job['id'])
            for row in db.execute('SELECT data FROM methods'):
                pinned.update(references(json.loads(row[0])))
            for row in db.execute("SELECT evidence FROM uses WHERE outcome IN ('unobserved','regression','unknown')"):
                pinned.update(references(json.loads(row[0])))
            if self.has_use_ledger(db):
                for row in db.execute("SELECT evidence FROM use_observations "
                                      "WHERE outcome IN ('ineffective','regression','unknown')"):
                    pinned.update(references(json.loads(row[0])))
            visited=set()
            while pinned-visited:
                key=(pinned-visited).pop(); visited.add(key)
                if key in jobs:
                    job=jobs[key]
                    pinned.update(references(json.loads(job['evidence'])))
                    if job['event_id']: pinned.add(job['event_id'])
                    if job['current_proposal']: pinned.add(job['current_proposal'])
                elif key.startswith('proposal-'):
                    row=db.execute('SELECT job_id FROM proposals WHERE id=?',(key,)).fetchone()
                    if row and row[0]: pinned.add(row[0])
            expired=[]
            for row in db.execute("SELECT * FROM proposals WHERE state IN ('verified','cancelled','obsolete') AND updated<?",(now-90*DAY,)).fetchall():
                if row['id'] in pinned or row['job_id'] in pinned: continue
                expired.append(row)
                if row['manifest']!='null' or row['job_id'] is not None or row['discovery'] is not None:
                    db.execute("UPDATE proposals SET manifest='null',reason='',job_id=NULL,discovery=NULL WHERE id=?",(row['id'],))
            self._prune_record_details(expired,pinned,now)
            for job in jobs.values():
                if job['closed'] is None or job['id'] in pinned or job['event_id'] in pinned: continue
                if job['closed']<now-7*DAY:
                    db.execute("UPDATE events SET excerpt='' WHERE id=?",(job['event_id'],))
                    db.execute("UPDATE jobs SET evidence='[]' WHERE id=?",(job['id'],))
                if job['closed']<now-30*DAY:
                    db.execute("UPDATE jobs SET summary='',reason='',event_id=NULL WHERE id=?",(job['id'],))
                    db.execute('DELETE FROM jobs WHERE id=? AND id NOT IN (SELECT job_id FROM proposals WHERE job_id IS NOT NULL)',(job['id'],))
            # A system registration retains only the original event identity,
            # independently of chat job retention and prompt excerpt expiry.
            system_pin = ("id NOT IN (SELECT event_id FROM system_tasks) AND " if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_tasks'").fetchone() else "")
            # Standing recovery policies retain their authorization identity,
            # while the prompt excerpt still expires by the ordinary policy.
            recovery_pin = "id NOT IN (SELECT json_extract(value,'$.authorization_event_id') FROM meta WHERE " \
                "key IN ('saved-conclusion:analysis-close-policy:v1','maintenance-analysis:close-policy:v1') " \
                "AND CASE WHEN json_valid(value) THEN json_extract(value,'$.schema_version')=1 " \
                "AND json_extract(value,'$.enabled')=1 AND json_type(value,'$.authorization_event_id')='text' END) AND "
            policy_pin = ("NOT (kind='UserPromptSubmit' AND id IN (" +
                          ','.join('?' for _ in policy_events) + ")) AND ") if policy_events else ''
            expired_event = (system_pin + recovery_pin + policy_pin +
                "id NOT IN (SELECT event_id FROM jobs WHERE event_id IS NOT NULL) AND "
                "id NOT IN (SELECT value FROM json_each(?)) AND "
                "NOT (kind='Stop' AND EXISTS (SELECT 1 FROM jobs j WHERE j.closed IS NULL AND j.session=events.session AND j.turn=events.turn)) AND "
                "((state IN ('casual','no_capture') AND updated<?) OR (state NOT IN ('casual','no_capture') AND updated<?))")
            expired_params = (*policy_events, canonical(sorted(turn_evidence)), now - 7 * DAY, now - 30 * DAY)
            if self.has_use_ledger(db):
                # Previous feedback references another observation, so its event is included here too.
                feedback_events = "(SELECT event_id FROM use_observations WHERE event_id IS NOT NULL)"
                db.execute("UPDATE events SET state='feedback_identity_retained', excerpt='', evidence_complete=0, "
                           "project='', reason='', reference=json_remove(reference,'$.transcript_path') WHERE " +
                           expired_event + " AND id IN " + feedback_events + " AND state!='feedback_identity_retained'",
                           expired_params)
                expired_event += " AND id NOT IN " + feedback_events
            count = db.execute("DELETE FROM events WHERE " + expired_event, expired_params).rowcount
            db.execute('DELETE FROM discoveries WHERE created<? AND id NOT IN (SELECT discovery FROM proposals WHERE discovery IS NOT NULL)', (now - 30 * DAY,))
            db.execute("DELETE FROM meta WHERE key LIKE 'tool-notice:%' AND CAST(value AS REAL)<?",(now-30*DAY,))
            db.execute("DELETE FROM meta WHERE key LIKE 'finish-notice:%' AND substr(key,15) NOT IN (SELECT id FROM jobs)")
            db.execute("DELETE FROM meta WHERE key LIKE 'job-correction:%' AND value NOT IN (SELECT id FROM jobs)")
            db.execute("UPDATE events SET excerpt='' WHERE kind='UserPromptSubmit' AND updated<? AND id NOT IN (SELECT event_id FROM jobs WHERE event_id IS NOT NULL)",(now-7*DAY,))
        return {'events_deleted': count, 'unknown_and_open_preserved': True}

    def _prune_record_details(self,expired,pinned,now):
        from .cli_cleanup import sha
        path=self.directory/'records/journal.json'
        if not expired or not path.exists() or (path.parent/'.submit.lock').exists(): return
        journal=json.loads(path.read_text(encoding='utf8'))
        if journal.get('schema_version')!=1 or not isinstance(journal.get('records'),dict):
            raise FlowError('记录回执格式异常，停止清理')
        proposal_ids = {p['id'] for p in expired}
        legacy_versions = set()
        for proposal in expired:
            if proposal['decision'] == 'update' and proposal['expected_version']:
                result = json.loads(proposal['result'])
                if result.get('document_id') and result.get('content_hash'):
                    legacy_versions.add((result['document_id'], proposal['expected_version'], result['content_hash']))
        backups = {}
        for entry in journal['records'].values():
            pending = [entry]
            settled = entry.get('state') == 'submitted'
            while pending:
                attempt = pending.pop()
                if not isinstance(attempt,dict):
                    continue
                if isinstance(attempt.get('backup'),str):
                    backups.setdefault(attempt['backup'],[]).append((settled,attempt))
                pending.append(attempt.get('previous_entry'))
                pending.extend(attempt.get('failed_attempts', []))
        changed = False
        for raw, uses in backups.items():
            if raw in pinned:
                continue
            candidate = Path(raw)
            if (candidate.is_symlink() or candidate.resolve().parent != path.parent.resolve()
                    or candidate.suffix != '.md' or not candidate.is_file()):
                continue
            age_limit = now - 90 * DAY
            file_time = candidate.stat().st_mtime
            for settled, attempt in uses:
                owner = attempt.get('backup_owner')
                matching = (owner['proposal_id'] in proposal_ids if owner else
                    (attempt.get('knowledge_id'), attempt.get('expected_updated_at'), attempt.get('request_hash')) in legacy_versions)
                created = owner['created'] if owner else file_time
                if not settled or not matching or max(created,file_time) >= age_limit:
                    break
            else:
                backup_hash = sha(candidate)
                if any(attempt.get('previous_hash') != backup_hash for _,attempt in uses):
                    continue
                candidate.unlink()
                for _,attempt in uses:
                    attempt.pop('backup')
                    attempt.pop('backup_owner',None)
                changed = True
        if not changed:
            return
        staged=path.with_suffix('.'+uuid4().hex+'.next')
        with staged.open('x',encoding='utf8') as stream:
            stream.write(canonical(journal)); stream.flush(); os.fsync(stream.fileno())
        staged.replace(path)
