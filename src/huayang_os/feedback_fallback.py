"""Consume missed, bounded user feedback through the trusted native CLI.

No transcript, attachment, persona store or provider gateway is read here.
Host-owned target registrations and maintenance callbacks remain the authority
for bounded_edit, its independent review and verified native skill sync.
"""
import hashlib
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from .cli_executor import real_path
from .cli_worker import MaintenancePaused, WorkerStopRequested
from .flow_state import FlowError, canonical, fingerprint, redact
from .knowledge_lock import shared_database_lock, writer_lock
from .locking import LockBusy
from .turn_completion import ended_turn_sql, ready_turn

PREFIX='feedback-fallback:'
FINAL={'no_capture','private','uncertain','needs_evidence','rejected','invalid','superseded','knowledge_ready','maintenance_complete','conflict'}
DECISIONS={'no_capture','private','uncertain','knowledge','skill','rule'}

# Only bounded diagnostics emitted by the local classifier are persisted.
# Tie each reason to its actual receipt state; model/free-form error text is
# never authority for an exit, a resend, or a new content-maintenance task.
CLASSIFICATION_RECEIPT_REASONS={
    'invalid':frozenset({'native_cli_exited_unsuccessfully','native_output_exceeds_bounds',
        'cli_output_schema_rejected','native_output_shape','native_cli_result_rejected','native_cli_recovery_exhausted'}),
    'unknown':frozenset({'original_input_not_verified','original_attempt_identity_mismatch',
        'original_exit_identity_mismatch','original_process_termination_not_proven',
        'original_final_output_missing','original_final_output_unreadable','native_cli_recovery_evidence_required',
        'native_cli_recovery_evidence_conflict','native_cli_recovery_not_admitted'}),
    'retry_wait':frozenset({'native_cli_recovery_backoff'}),
    'not_sent':frozenset({'original_attempt_not_created','native_invocation_not_started',
        'local_path_unsupported','existing_native_binding_preflight_unavailable',
        'legacy_classifier_policy_not_admitted','existing_native_cli_preflight_unavailable',
        'config_changed_prepare_again'})}

class _FeedbackDisposed(FlowError):pass
class _FeedbackEventPaused(MaintenancePaused):pass


def classification_receipt_reason(result):
    if isinstance(result,dict):
        state,reason=result.get('state'),result.get('reason')
        if state=='running':return 'native_cli_process_running'
        if isinstance(state,str) and isinstance(reason,str) and reason in CLASSIFICATION_RECEIPT_REASONS.get(state,()):return reason
    return 'native_cli_original_receipt_required'


def _indexed_prefix_like(prefix):
    """Bound LIKE's candidate scan with BINARY ranges and retain its semantics.

    The first ASCII letter has two possible BINARY ranges because SQLite's
    default LIKE comparison folds ASCII case. The original LIKE predicate is
    still applied, preserving both default and case-sensitive PRAGMA behavior.
    """
    if not isinstance(prefix, str) or not prefix or not prefix.isascii():
        raise ValueError('Feedback prefix must be non-empty ASCII text')
    first=prefix[0]
    variants=(first, first.swapcase()) if first.isascii() and first.isalpha() else (first,)
    clauses=[];params=[]
    for value in dict.fromkeys(variants):
        clauses.append('(key COLLATE BINARY >= ? AND key COLLATE BINARY < ?)')
        params.extend((value, chr(ord(value)+1)))
    return '('+' OR '.join(clauses)+') AND key LIKE ?', (*params, prefix+'%')


def _sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def _event_scope(session, turn):
    filters, params = [], []
    for field, value in (('session',session),('turn',turn)):
        if value is not None:
            if not isinstance(value,str) or not value:raise FlowError('反馈事件身份无效')
            filters.append(' AND prompt.'+field+'=?')
            params.append(value)
    return ''.join(filters), params


class FeedbackFallback:
    def __init__(self,state,classifier,*,targets=None,knowledge_config=None,maintenance_consumer=None,ready=ready_turn,guard=None,event_guard=None,since_created=None):
        self.state,self.classifier=state,classifier
        self.targets=dict(targets or {});self.knowledge_config=dict(knowledge_config or {})
        self.consumer,self.ready,self.guard=maintenance_consumer,ready,guard or (lambda:None)
        self.event_guard=event_guard
        if since_created is not None and (type(since_created) not in (int,float) or not math.isfinite(since_created) or since_created<0):raise ValueError('Invalid authorized feedback activation boundary')
        with state.db() as db:
            row=db.execute("SELECT value FROM meta WHERE key='feedback-fallback-enabled-created'").fetchone()
            self.since_created=since_created if since_created is not None else json.loads(row[0]) if row else state.clock()
            if row is None:db.execute("INSERT INTO meta VALUES ('feedback-fallback-enabled-created',?)",(canonical(self.since_created),))
        for name,target in self.targets.items():
            if not isinstance(name,str) or not name or not isinstance(target,dict) or target.get('kind') not in {'skill','rule'}:
                raise ValueError('Invalid host feedback target')
            paths=target.get('allowed_paths');hashes=target.get('expected_hashes')
            if (not isinstance(paths,list) or not 1<=len(paths)<=20 or len(set(paths))!=len(paths)
                    or not isinstance(hashes,dict) or set(hashes)!=set(paths)
                    or not isinstance(target.get('policy_id'),str) or not target['policy_id']):
                raise ValueError('Feedback target needs frozen exact paths and policy')
            root=real_path(target['root'])
            if not root.is_dir():raise ValueError('Feedback target root unavailable')
            for relative in paths:
                path=Path(relative)
                if path.is_absolute() or '..' in path.parts or not relative or root not in real_path(root/path).parents:
                    raise ValueError('Feedback path outside registered target')
                if not isinstance(hashes[relative],str) or len(hashes[relative])!=64:raise ValueError('Feedback target needs current hashes')

    def _load(self,event_id):
        with self.state.db() as db:row=db.execute('SELECT value FROM meta WHERE key=?',(PREFIX+event_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def _save(self,event_id,value):
        value=dict(value,event_id=event_id,checked_at=self.state.clock())
        with self.state.db() as db:db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(PREFIX+event_id,canonical(value)))
        return value

    def status(self,event_id):return self._load(event_id)

    def pending_targets(self,*,limit=100):
        """Original frozen target rows for host recovery, not new authorization.

        Merge these only into recovery handling. New events use the current
        registered target catalogue and hashes. The host still guards current
        policy/control before any invocation/adoption/sync.
        """
        if type(limit) is not int or not 1<=limit<=100:raise ValueError('Invalid feedback recovery bound')
        with self.state.db() as db:
            terminal=','.join('?' for _ in FINAL)
            rows=db.execute('SELECT value FROM meta WHERE key LIKE ? AND json_extract(value,\'$.state\') NOT IN ('+terminal+') ORDER BY json_extract(value,\'$.checked_at\') LIMIT ?',(PREFIX+'%',*sorted(FINAL),limit)).fetchall()
        result=[]
        for row in rows:
            record=json.loads(row[0]);request=record.get('maintenance_request')
            if request:result.append({'request_id':request['request_id'],'target_id':request['target_id'],'kind':request['kind'],'policy_id':request['policy_id'],'root':request['target_root'],'allowed_paths':list(request['allowed_paths']),'expected_hashes':dict(request['expected_hashes'])})
        return result

    def _unhandled(self,event_id):
        job=self.state.get_job('job-'+event_id[4:])
        return not job or (job['stage'] in {'awaiting_analysis','needs_evidence'} and not job['summary'] and not job['evidence'] and not job['current_proposal'] and job['closed'] is None)

    def _request(self,event,*,saved=None,compact=True):
        from .feedback_cli import MAX_INPUT_BYTES
        value={key:event[key] for key in ('id','session','turn','excerpt')}
        value['targets']=[{'id':name,'kind':target['kind'],'description':target.get('description','')} for name,target in sorted(self.targets.items())]
        value['knowledge_base_ids']=self.knowledge_config.get('knowledge_base_ids',[])
        if saved is not None:
            value['saved_material']=saved
        # Old requests which fit retain the same bytes and the same identity.
        # Only the host's optional descriptions can surrender context space.
        for limit in (None,96,0):
            if limit is not None:
                for target in value['targets']:
                    target['description']=target['description'][:limit]
            request=value|{'input_hash':fingerprint(canonical(value))}
            if not compact or len(canonical(request).encode('utf8'))<=MAX_INPUT_BYTES:
                break
        return request

    def _oversized_preflight(self,event,record):
        """Identify a legacy hash that the native validator could never dispatch."""
        from .feedback_cli import FeedbackCLI,MAX_INPUT_BYTES
        if (not isinstance(self.classifier,FeedbackCLI) or record.get('state') not in ('unknown','classifying')
                or any(record.get(k) for k in ('retry_pending','captured_receipt','decision','saved_request','maintenance_request'))
                or record.get('reason') not in (None,'native_cli_original_receipt_required')):
            return None
        original=self._request(event,compact=False)
        if (original['input_hash']!=record.get('input_hash')
                or len(canonical(original).encode('utf8'))<=MAX_INPUT_BYTES):
            return None
        identity=fingerprint(canonical([event['id'],original['input_hash']]))
        try:
            (self.classifier.directory/('feedback-'+identity)).lstat()
        except FileNotFoundError:
            current=self._request(event)
            return self._save(event['id'],dict(record,state='not_sent',input_hash=current['input_hash'],
                reason='original_attempt_not_created',preflight_receipt={
                    'state':'not_sent','reason':'input_exceeded_native_bound','input_hash':original['input_hash']}))
        except OSError:
            pass
        return record

    def _event_scope_guard(self,event_id):
        if callable(self.event_guard):
            try:self.event_guard(event_id)
            except MaintenancePaused:raise _FeedbackEventPaused('feedback_event_paused') from None

    def _scope_guard(self,event_id):
        self.guard();self._event_scope_guard(event_id)

    def _classification(self,request,record,*,recovering):
        def event_check():
            self._event_scope_guard(request['id'])
            current=self.state.get_event(request['id'])
            if (not current or current['excerpt']!=request['excerpt']
                    or 'saved_material' in request and not self._saved_current(request)
                    or 'saved_material' not in request and (current['state']!='captured' or not self._unhandled(request['id']))):
                raise _FeedbackDisposed('feedback_event_already_disposed')
        native_resume=getattr(self.classifier,'resume',None)
        from .feedback_cli import FeedbackCLI
        native=isinstance(self.classifier,FeedbackCLI)
        if not native:
            self.guard()
            if not recovering:event_check()
        if callable(native_resume) and record.get('retry_pending'):
            result=native_resume(request,now=self.state.clock(),guard=event_check,registered=True)
        else:
            call=self.classifier.recover if recovering else self.classifier.classify
            # Native guarded invocation preserves the older injected classifier
            # protocol used by offline consumers and host fixtures.
            result=call(request,guard=event_check) if not recovering and native else call(request)
            if callable(native_resume) and isinstance(result,dict) and result.get('state') in {'invalid','unknown'}:
                result=native_resume(request,now=self.state.clock(),guard=event_check)
        if callable(native_resume) and isinstance(result,dict) and result.get('recovery_registered'):
            result=dict(result,retry_pending=True)
            if result.get('state')=='not_sent':
                result.update(state='retry_wait',reason='native_cli_recovery_backoff',next_retry_at=self.state.clock()+30)
        return result

    @staticmethod
    def _retry_fields(result):
        return {k:result[k] for k in ('retry_pending','retry_attempts','next_retry_at','last_failure_reason') if isinstance(result,dict) and k in result}

    def _saved_work(self,event):
        """A work label is a pending carrier choice, not public authorization."""
        if event['state']!='work' or event['created']<self.since_created or not event['evidence_complete']:return None
        from .conclusion_contract import material_fingerprint,local_request_pending,consumption_input
        from .feedback_cli import validate_saved_material
        with shared_database_lock(self.state.path.with_suffix('.access.lock')):
            job=self.state.get_job('job-'+event['id'][4:])
            if (not job or job['event_id']!=event['id'] or job['session']!=event['session'] or job['turn']!=event['turn']
                    or job['closed'] is not None or job['stage'] not in {'awaiting_analysis','needs_evidence'} or job['current_proposal']):return None
            with self.state.db() as db:
                if (db.execute('SELECT 1 FROM meta WHERE key=?',('conclusion-consumption:'+job['id'],)).fetchone()
                        or db.execute('SELECT 1 FROM proposals WHERE job_id=? LIMIT 1',(job['id'],)).fetchone()
                        or db.execute("SELECT 1 FROM meta WHERE key LIKE 'source-upload:%' AND json_extract(value,'$.job_id')=? AND json_extract(value,'$.state') IN ('submit_intent','submission_unknown','submitted','unknown') LIMIT 1",(job['id'],)).fetchone()
                        or local_request_pending(db,job['id'])):return None
            if consumption_input(self.state,job,self.knowledge_config)['decision'] is not None:return None
            snapshot=[{k:event[k] for k in ('id','session','turn','created','updated','state','excerpt','evidence_complete')},
                      {k:job[k] for k in ('id','event_id','session','turn','stage','updated','closed','current_proposal')},material_fingerprint(job)]
            value={'job_id':job['id'],'summary':job['summary'],'evidence':job['evidence'],
                   'material_sha256':material_fingerprint(job),'snapshot_sha256':fingerprint(canonical(snapshot))}
            try:validate_saved_material(value)
            except (ValueError,TypeError):return None
            return value

    def _saved_current(self,request):
        event=self.state.get_event(request['id'])
        return bool(event and self.ready(self.state,event['session'],event['turn'])
                    and all(event[k]==request[k] for k in ('id','session','turn','excerpt'))
                    and self._saved_work(event)==request['saved_material'])

    def _later_saved_capture(self,event,record):
        """Only an explicit later work update can revisit a failed raw capture."""
        if (record.get('state')!='invalid' or record.get('saved_request') or record.get('decision')
                or record.get('maintenance_request') or event['state']!='work'
                or event['created']<self.since_created):return False
        job=self.state.get_job('job-'+event['id'][4:])
        return bool(job and max(event['updated'],job['updated'])>record.get('checked_at',float('inf')))

    def _run_saved(self,event,record):
        """Classify only the frozen saved short material; recover its original CLI."""
        event_id=event['id'];request=record.get('saved_request') if record else None
        captured=record.get('captured_receipt') if record else None
        failed_capture=bool(record and request is None and (record.get('state')=='invalid'
                            or isinstance(captured,dict) and captured.get('state')=='invalid'))
        if failed_capture:
            original=self._request(event);expected=record.get('input_hash')
            if (not isinstance(expected,str) or not re.fullmatch(r'[0-9a-f]{64}',expected)
                    or original['input_hash']!=expected
                    or isinstance(captured,dict) and captured.get('input_hash')!=expected):
                return self._save(event_id,record|{'state':'unknown','reason':'native_cli_original_input_required'})
        # An Agent may settle(work) while the earlier captured-fragment CLI is
        # unknown. A new material hash cannot erase that original attempt.
        if record and request is None and record.get('input_hash') and record.get('state')!='saved_material_pending':
            original=self._request(event)
            if original['input_hash']!=record['input_hash']:
                return self._save(event_id,record|{'state':'unknown','reason':'native_cli_original_input_required'})
            if failed_capture or not record.get('decision') and record['state']!='not_sent':
                try:
                    from .feedback_cli import FeedbackCLI
                    receipt=self.classifier.recover(original,require_recovery=True) if record.get('retry_pending') and isinstance(self.classifier,FeedbackCLI) else self.classifier.recover(original)
                except Exception:receipt={'state':'unknown'}
                state=receipt.get('state') if isinstance(receipt,dict) else 'unknown'
                if failed_capture and (state!='invalid' or receipt.get('reason')!='native_cli_exited_unsuccessfully'):
                    return self._save(event_id,record|{'state':'running' if state=='running' else 'unknown','reason':'native_cli_original_receipt_required'})
                if state not in {'completed','not_sent','invalid'}:
                    return self._save(event_id,record|{'state':'running' if state=='running' else 'unknown','reason':'native_cli_original_receipt_required'})
            else:state='completed' if record.get('decision') else 'not_sent'
            captured=dict(record.get('captured_receipt') or {'input_hash':original['input_hash'],'state':state})
            captured['receipt_state']=state
            if record.get('reason') and 'reason' not in captured:captured['reason']=record['reason']
            if not record.get('decision') and record['state']!='not_sent' and receipt.get('reason'):
                captured['receipt_reason']=classification_receipt_reason(receipt)
            return self._save(event_id,record|{'state':'saved_material_pending','captured_receipt':captured})
        if record and record.get('state')=='applying_knowledge':
            job=self.state.get_job(record['saved_request']['saved_material']['job_id'])
            from .conclusion_contract import consumption_input
            if (job and job['summary']==record['saved_request']['saved_material']['summary'] and job['evidence']==record.get('applied_evidence')
                    and consumption_input(self.state,job,self.knowledge_config)['decision']=='public'):
                return self._save(event_id,record|{'state':'knowledge_ready','job_id':job['id']})
        if request is None:
            with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                current=self.state.get_event(event_id);saved=self._saved_work(current)
                if saved is None:return self._save(event_id,(record or {})|{'state':'superseded'})
                request=self._request(current,saved=saved)
                from .feedback_cli import FeedbackCLI
                try:FeedbackCLI._validate(request)
                except ValueError:
                    if failed_capture:
                        return self._save(event_id,record|{'state':'invalid','preparation_reason':'complete_redacted_saved_material_required'})
                    return self._save(event_id,{'state':'needs_evidence','reason':'complete_redacted_saved_material_required'})
                record=self._save(event_id,{'state':'not_sent','input_hash':request['input_hash'],'saved_request':request,
                                            **({'preflight_receipt':record['preflight_receipt']} if record and record.get('preflight_receipt') else {}),
                                            **({'captured_receipt':record['captured_receipt']} if record and record.get('captured_receipt') else {})})
        if record.get('decision'):value=record['decision']
        else:
            recovering=record['state']!='not_sent'
            if not recovering:
                with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                    if not self._saved_current(request):return self._save(event_id,record|{'state':'superseded'})
            record=self._save(event_id,record|{'state':'classifying'})
            try:result=self._classification(request,record,recovering=recovering)
            except _FeedbackDisposed:return self._save(event_id,record|{'state':'superseded'})
            except (MaintenancePaused,WorkerStopRequested):raise
            except Exception:return self._save(event_id,record|{'state':'unknown','reason':'native_cli_original_receipt_required'})
            if not isinstance(result,dict) or result.get('state')!='completed':
                state=result.get('state') if isinstance(result,dict) else 'unknown'
                return self._save(event_id,record|self._retry_fields(result)|{'state':state if state in {'unknown','running','not_sent','retry_wait'} else 'invalid','reason':classification_receipt_reason(result)})
            self._scope_guard(event_id)
            try:value=self._decision(result['result'])
            except (ValueError,KeyError):return self._save(event_id,record|{'state':'invalid','reason':'native_cli_result_rejected'})
            if value['decision'] in {'private','uncertain'} or value['privacy']!='public':
                kind='private' if value['decision']=='private' or value['privacy']=='private' else 'uncertain'
                return self._save(event_id,record|{'state':kind,'reason':kind+'_material_local_only'})
            record=self._save(event_id,record|{'state':'classified','decision':value})
        with shared_database_lock(self.state.path.with_suffix('.access.lock')):
            if not self._saved_current(request):return self._save(event_id,record|{'state':'superseded'})
            self._scope_guard(event_id);saved=request['saved_material']
            if value['decision']=='no_capture':
                self.state.settle(event_id,'no_capture',expected_material=saved['material_sha256'])
                return self._save(event_id,record|{'state':'no_capture','job_id':saved['job_id']})
            if value['decision']=='knowledge':
                references=[]
                for row in saved['evidence']:references.extend(row['sources'] if 'feedback' in row else [row])
                if not value['sources'] or any(source not in {r['source'] for r in references} for source in value['sources']):
                    return self._save(event_id,record|{'state':'uncertain','reason':'current_explicit_public_source_required'})
                evidence=[{k:v for k,v in row.items() if k in {'source','knowledge_base_id'}}|{'classification':'public_summary','complete':True}
                          for row in references if row['source'] in value['sources']]
                from .conclusion_contract import target
                from .background_conclusions import _public_evidence
                from .background_model import ReviewDeferred
                try:
                    _public_evidence({'summary':saved['summary'],'evidence':evidence});kb=target(evidence,self.knowledge_config)
                except (FlowError,ReviewDeferred,ValueError):return self._save(event_id,record|{'state':'uncertain','reason':'public_target_or_source_not_configured'})
                evidence=[row|{'knowledge_base_id':kb} for row in evidence]
                merged=list(saved['evidence'])
                for row in evidence:
                    if row not in merged:merged.append(row)
                record=self._save(event_id,record|{'state':'applying_knowledge','applied_evidence':merged})
                job=self.state.settle(event_id,'work',summary=saved['summary'],evidence=evidence,consumption={'decision':'public'},expected_material=saved['material_sha256'],knowledge_config=self.knowledge_config)
                return self._save(event_id,record|{'state':'knowledge_ready','job_id':job['id']})
            target=self.targets.get(value['target_id'])
            if not target or target['kind']!=value['decision']:return self._save(event_id,record|{'state':'rejected','reason':'unregistered_feedback_target'})
            root=real_path(target['root'])
            if any(not real_path(root/name).is_file() or _sha(real_path(root/name))!=expected for name,expected in target['expected_hashes'].items()):
                return self._save(event_id,record|{'state':'conflict','reason':'registered_current_version_changed'})
            maintenance={'request_id':'feedback-'+fingerprint(canonical([event_id,record['input_hash'],value['target_id']])),'event_id':event_id,'input_hash':record['input_hash'],
                'kind':value['decision'],'objective':value['summary'],'target_id':value['target_id'],'policy_id':target['policy_id'],'target_root':str(root),'allowed_paths':list(target['allowed_paths']),'expected_hashes':dict(target['expected_hashes'])}
            record=self._save(event_id,record|{'state':'maintenance_intent','maintenance_request':maintenance})
        return self._maintenance(event,record,recover=False)

    @staticmethod
    def _decision(value):
        if not isinstance(value,dict) or set(value)!={'decision','privacy','summary','reason','sources','target_id'}:
            raise ValueError('feedback_result_shape')
        if value['decision'] not in DECISIONS or value['privacy'] not in {'public','private','uncertain'}:raise ValueError('feedback_result_decision')
        for key in ('summary','reason','target_id'):
            if not isinstance(value[key],str) or len(value[key].encode('utf8'))>2048 or redact(value[key])!=value[key] or '[REDACTED' in value[key]:raise ValueError('feedback_result_text')
        if not isinstance(value['sources'],list) or len(value['sources'])>10 or any(not isinstance(s,str) or len(s)>1000 or redact(s)!=s for s in value['sources']):raise ValueError('feedback_result_sources')
        if value['decision'] in {'knowledge','skill','rule'} and (value['privacy']!='public' or not value['summary'].strip()):raise ValueError('feedback_result_not_public')
        return value

    def _ready_captures(self, boundary, scope_sql, scope_params):
        # Unmarked prompts are ordered only after readiness is proved. A late
        # Stop can therefore make an older prompt selectable at any time.
        with self.state.db() as db:
            return db.execute("""SELECT prompt.id,prompt.session,prompt.turn FROM events prompt
                WHERE prompt.kind='UserPromptSubmit' AND prompt.created>=?
                AND (prompt.state='captured' OR (prompt.state='work' AND EXISTS (
                    SELECT 1 FROM jobs WHERE event_id=prompt.id AND closed IS NULL
                    AND stage IN ('awaiting_analysis','needs_evidence') AND current_proposal IS NULL)))
                AND NOT EXISTS (SELECT 1 FROM meta WHERE key=?||prompt.id)
                AND """+ended_turn_sql('prompt.session','prompt.turn')+scope_sql+
                ' ORDER BY prompt.created,prompt.id LIMIT 100',(boundary,PREFIX,*scope_params)).fetchall()

    def run_ready(self,*,limit=3,session=None,turn=None,since_created=None):
        from .feedback_expired_closure import PREFIX as ended_prefix, _read, audit_valid

        if type(limit) is not int or not 1<=limit<=3:raise ValueError('Feedback batch must be one through three')
        boundary=self.since_created if since_created is None else since_created
        if type(boundary) not in (int,float) or not math.isfinite(boundary) or boundary<0:raise ValueError('Invalid authorized feedback activation boundary')
        scope_sql,scope_params=_event_scope(session,turn)
        self.guard();items=[];seen=set()
        scope=fingerprint(canonical([session,turn,boundary]))
        recovery_key='feedback-fallback-recovery-cursor:'+scope
        lane_key='feedback-fallback-next-lane:'+scope
        def write(key,value):
            with self.state.db() as db:db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,canonical(value)))
        def local_failure(event_id,exc):
            if isinstance(exc,_FeedbackEventPaused):
                self.guard()
                return {'event_id':event_id,'state':'paused','reason':'feedback_event_paused'}
            if isinstance(exc,(MaintenancePaused,WorkerStopRequested)):raise exc
            self.guard()
            return {'event_id':event_id,'state':'local_error','error_type':type(exc).__name__}
        def ready_event(event):
            if self.ready is ready_turn:return event
            try:return event if self.ready(self.state,event['session'],event['turn']) else None
            except Exception as exc:return {'id':event['id'],'local_failure':local_failure(event['id'],exc)}
        # Persistent round robin gives new captures and original recovery each
        # a turn, including limit=1. Unknown requests never consume every slot.
        with self.state.db() as db:
            cursors={row[0]:json.loads(row[1]) for row in db.execute(
                'SELECT key,value FROM meta WHERE key IN (?,?)',(recovery_key,lane_key))}
            after_recovery=cursors.get(recovery_key,'')
            preferred=cursors.get(lane_key,'new')
            terminal=','.join('?' for _ in FINAL)
            prefix_sql,prefix_params=_indexed_prefix_like(PREFIX)
            records=db.execute(
                "SELECT meta.key,meta.value,(SELECT value FROM meta audit WHERE audit.key=?||prompt.id),"
                "prompt.id,prompt.session,prompt.turn,"
                "prompt.state='captured' AND prompt.evidence_complete=1 AND length(trim(prompt.excerpt))>0 "
                "FROM meta JOIN events prompt ON prompt.id=substr(meta.key,?) "
                'WHERE '+prefix_sql+" AND prompt.kind='UserPromptSubmit' "
                "AND json_extract(meta.value,'$.event_id')=prompt.id "
                "AND (json_extract(meta.value,'$.state')!='retry_wait' OR json_extract(meta.value,'$.next_retry_at')<=?) "
                'AND (json_extract(meta.value,\'$.state\') NOT IN ('+terminal+') OR ('
                "json_extract(meta.value,'$.state')='invalid' AND prompt.state='work' AND prompt.created>=? "
                "AND json_extract(meta.value,'$.saved_request') IS NULL AND json_extract(meta.value,'$.decision') IS NULL "
                "AND json_extract(meta.value,'$.maintenance_request') IS NULL AND EXISTS ("
                "SELECT 1 FROM jobs WHERE event_id=prompt.id AND closed IS NULL "
                "AND stage IN ('awaiting_analysis','needs_evidence') AND current_proposal IS NULL "
                "AND max(prompt.updated,jobs.updated)>json_extract(meta.value,'$.checked_at')))) AND "
                +ended_turn_sql('prompt.session','prompt.turn')+scope_sql+' '
                'ORDER BY CASE WHEN key>? THEN 0 ELSE 1 END,key LIMIT 100',
                (ended_prefix,len(PREFIX)+1,*prefix_params,self.state.clock(),*sorted(FINAL),boundary,*scope_params,after_recovery)).fetchall()
        def recovery_priority(record):
            from .feedback_cli import FeedbackCLI
            state=record['state'];input_hash=record.get('input_hash')
            if (not isinstance(input_hash,str) or not re.fullmatch('[a-f0-9]{64}',input_hash)
                    or record.get('maintenance_request') or record.get('retry_pending')):
                return None
            if state=='not_sent':return 1
            if state=='classified' and record.get('decision'):return 0
            if state not in ('classifying','running') or not isinstance(self.classifier,FeedbackCLI):return None
            # This is only a scheduling hint. run_event reacquires all original
            # locks and validates the original binding, exit and result.
            attempt=self.classifier.directory/('feedback-'+fingerprint(canonical([record['event_id'],input_hash])))
            try:
                exited=_read(attempt/'classify-exit.json')
                output=attempt/'classify-result.json'
                if (exited and exited.get('input_hash')==input_hash and type(exited.get('exit_code')) is int
                        and exited['exit_code']==0 and output.is_file() and not output.is_symlink()
                        and 0<output.stat().st_size<=16384):
                    return 0
            except (OSError,ValueError):pass
            return None
        def advanceable_recovery():
            choices=[]
            now=self.state.clock()
            for _,raw,audit,event_id,owner_session,owner_turn,has_material in records:
                if not has_material:continue
                record=json.loads(raw);rank=recovery_priority(record)
                if rank is None or audit_valid(audit,record,now):continue
                checked=record.get('checked_at')
                age=checked if type(checked) in (int,float) and math.isfinite(checked) else now
                choices.append((rank,age,event_id,owner_session,owner_turn))
            for _,_,event_id,owner_session,owner_turn in sorted(choices):
                selected=ready_event({'id':event_id,'session':owner_session,'turn':owner_turn})
                if selected is not None:return selected
            return None
        last_recovery=None
        def recoveries():
            nonlocal last_recovery
            for key,raw,audit,event_id,owner_session,owner_turn,_ in records:
                last_recovery=key
                record=json.loads(raw)
                if audit_valid(audit,record,self.state.clock()):continue
                selected=ready_event({'id':event_id,'session':owner_session,'turn':owner_turn})
                if selected is not None:yield selected
        def captures():
            for event in self._ready_captures(boundary,scope_sql,scope_params):
                # Persist only an admitted ready identity. Existing receipts
                # and explicit settlements win if either changed after selection.
                with self.state.db() as db:
                    selected=db.execute("INSERT OR IGNORE INTO meta SELECT ?,? WHERE EXISTS "
                        "(SELECT 1 FROM events prompt WHERE id=? AND kind='UserPromptSubmit' "
                        "AND state IN ('captured','work') AND "+ended_turn_sql('prompt.session','prompt.turn')+")",
                        (PREFIX+event['id'],canonical({'state':'pending_local','event_id':event['id'],'checked_at':self.state.clock()}),event['id'])).rowcount
                if not selected:continue
                selected=ready_event(event)
                if selected is not None:yield selected
        def visit(event):
            try:result=event['local_failure'] if 'local_failure' in event else self.run_event(event['id'])
            except Exception as exc:
                # Isolate a local item failure without inventing a model
                # receipt. The durable local/original record stays untouched.
                result=local_failure(event['id'],exc)
            items.append(result);seen.add(event['id'])
        # A full host round has room for one early recovery and both ordinary
        # lanes. Only the regular scan consumes its place in the recovery page.
        if limit==3:
            selected=advanceable_recovery()
            if selected is not None:visit(selected)
        lanes={'new':captures(),'recovery':recoveries()}
        if preferred not in lanes:preferred='new'
        while len(items)<limit:
            selected=preferred;event=next(lanes[selected],None)
            if event is None:
                selected='recovery' if selected=='new' else 'new';event=next(lanes[selected],None)
            if event is None:break
            if event['id'] in seen:continue
            preferred='recovery' if selected=='new' else 'new';write(lane_key,preferred)
            visit(event)
        if last_recovery and last_recovery!=after_recovery:write(recovery_key,last_recovery)
        return {'items':items}

    def run_event(self,event_id):
        try:
            with writer_lock(self.state.directory/'feedback-fallback'/('event-'+fingerprint(event_id)+'.lock')):
                return self._run(event_id)
        except LockBusy:return {'event_id':event_id,'state':'busy'}

    def _run(self,event_id):
        self.guard();event=self.state.get_event(event_id)
        if not event or event['kind']!='UserPromptSubmit':raise ValueError('Feedback requires a real captured user event')
        record=self._load(event_id)
        if record and record['state'] in FINAL:
            if not self._later_saved_capture(event,record):return record
            # Keep the original failure and identity. Invalid/incomplete/private
            # material is checked once per explicit update, never every round.
            if self._saved_work(event) is None:return self._save(event_id,record)
            record=record|{'captured_receipt':record.get('captured_receipt') or {
                'input_hash':record.get('input_hash'),'state':record['state'],'reason':record.get('reason')}}
        if not self.ready(self.state,event['session'],event['turn']):return {'event_id':event_id,'state':'waiting_turn'}
        from .feedback_expired_closure import PREFIX as ended_prefix, STATES as closable_states, audit_valid, close_expired, projection
        missing_material = (not event['evidence_complete'] or not event['excerpt'].strip()
                            or redact(event['excerpt'])!=event['excerpt'] or '[REDACTED' in event['excerpt'])
        if record and record.get('state') in closable_states:
            with self.state.db() as db:
                audit=db.execute('SELECT value FROM meta WHERE key=?',(ended_prefix+event_id,)).fetchone()
            if audit and audit_valid(audit[0],record,self.state.clock()):
                return projection(event_id,record)
            if missing_material:
                return close_expired(self,event,record) or record
        # No model has been entered for this selection marker. On failure the
        # durable marker remains; actual sends still save classifying first.
        if record and record.get('state')=='pending_local':record=None
        if record and record.get('input_hash') and not missing_material:
            recovered=self._oversized_preflight(event,record)
            if recovered is not None:
                if recovered is record:return record
                record=recovered
        if record and record.get('maintenance_request'):return self._maintenance(event,record,recover=True)
        # An already-applied capture can be read back after the event changes state.
        if (event['state'] != 'captured' and record and record.get('state') == 'applying_knowledge'
                and not record.get('saved_request')):
            job = self.state.get_job('job-' + event_id[4:])
            if job and job['summary'] == record['decision']['summary'] and job['evidence'] == record.get('public_evidence'):
                return self._save(event_id, record | {'state': 'knowledge_ready', 'job_id': job['id']})
            return self._save(event_id, record | {'state': 'superseded'})
        if event['state']=='work' or record and record.get('saved_request'):return self._run_saved(event,record)
        # Settle and this recheck share the cross-process DB gate. No main-Agent
        # decision is replaced, even if it arrived while CLI was in flight.
        if event['state']!='captured':
            return self._save(event_id,(record or {})|{'state':'superseded'})
        if not self._unhandled(event_id):return self._save(event_id,(record or {})|{'state':'superseded'})
        if missing_material:
            return self._save(event_id,{'state':'needs_evidence','reason':'complete_redacted_fragment_required'})
        request=self._request(event)
        if record and record.get('input_hash')!=request['input_hash']:
            return self._save(event_id,record|{'state':'conflict','reason':'original_input_or_policy_changed'})
        if not record or record['state']=='not_sent':
            from .feedback_cli import FeedbackCLI
            try:FeedbackCLI._validate(request)
            except ValueError:
                return self._save(event_id,(record or {})|{'state':'needs_evidence','reason':'bounded_feedback_input_required'})
        if record and record.get('decision'):
            value=record['decision']
        else:
            recovering=bool(record) and record.get('state')!='not_sent'
            record=self._save(event_id,(record or {})|{'state':'classifying','input_hash':request['input_hash']})
            try:result=self._classification(request,record,recovering=recovering)
            except _FeedbackDisposed:return self._save(event_id,record|{'state':'superseded'})
            except (MaintenancePaused,WorkerStopRequested):raise
            except Exception:
                return self._save(event_id,record|{'state':'unknown','reason':'native_cli_original_receipt_required'})
            if not isinstance(result,dict) or result.get('state')!='completed':
                state=result.get('state') if isinstance(result,dict) else 'unknown'
                return self._save(event_id,record|self._retry_fields(result)|{'state':state if state in {'unknown','running','not_sent','retry_wait'} else 'invalid','reason':classification_receipt_reason(result)})
            self._scope_guard(event_id)
            try:value=self._decision(result['result'])
            except (ValueError,KeyError):return self._save(event_id,record|{'state':'invalid','reason':'native_cli_result_rejected'})
            kind=value['decision']
            if kind in {'private','uncertain'}:
                return self._save(event_id,record|{'state':kind,'reason':kind+'_material_local_only'})
            record=self._save(event_id,record|{'state':'classified','decision':value})
        with shared_database_lock(self.state.path.with_suffix('.access.lock')):
            current=self.state.get_event(event_id)
            if current['state']!='captured' or current['excerpt']!=event['excerpt'] or not self._unhandled(event_id):
                return self._save(event_id,record|{'state':'superseded'})
            self._scope_guard(event_id)
            if value['decision']=='no_capture':
                self.state.settle(event_id,'no_capture')
                keep={key:record[key] for key in ('input_hash','preflight_receipt') if key in record}
                return self._save(event_id,keep|{'state':'no_capture'})
            if value['decision']=='knowledge':
                sources=value['sources']
                if not sources or any(s not in event['excerpt'] or urlsplit(s).scheme not in {'https','http'} or not urlsplit(s).netloc or urlsplit(s).username or urlsplit(s).password for s in sources):
                    return self._save(event_id,record|{'state':'uncertain','reason':'current_explicit_public_source_required'})
                evidence=[{'classification':'public_summary','complete':True,'source':s} for s in sources]
                from .conclusion_contract import target
                try:kb=target(evidence,self.knowledge_config)
                except FlowError:return self._save(event_id,record|{'state':'uncertain','reason':'public_target_not_configured'})
                evidence=[row|{'knowledge_base_id':kb} for row in evidence]
                record=self._save(event_id,record|{'state':'applying_knowledge','public_evidence':evidence})
                job=self.state.settle(event_id,'work',summary=value['summary'],evidence=evidence,consumption={'decision':'public'},knowledge_config=self.knowledge_config)
                return self._save(event_id,record|{'state':'knowledge_ready','job_id':job['id']})
            target=self.targets.get(value['target_id'])
            if not target or target['kind']!=value['decision']:
                return self._save(event_id,record|{'state':'rejected','reason':'unregistered_feedback_target'})
            root=real_path(target['root'])
            if any(not real_path(root/name).is_file() or _sha(real_path(root/name))!=expected for name,expected in target['expected_hashes'].items()):
                return self._save(event_id,record|{'state':'conflict','reason':'registered_current_version_changed'})
            request={'request_id':'feedback-'+fingerprint(canonical([event_id,record['input_hash'],value['target_id']])),'event_id':event_id,'input_hash':record['input_hash'],
                'kind':value['decision'],'objective':value['summary'],'target_id':value['target_id'],'policy_id':target['policy_id'],'target_root':str(root),'allowed_paths':list(target['allowed_paths']),'expected_hashes':dict(target['expected_hashes'])}
            record=self._save(event_id,record|{'state':'maintenance_intent','maintenance_request':request})
        return self._maintenance(event,record,recover=False)

    def _maintenance(self,event,record,*,recover):
        event_id=event['id'];request=record['maintenance_request'];target=self.targets.get(request['target_id'])
        if record.get('host_dispatched'):self.guard()
        else:self._scope_guard(event_id)
        if (target and target.get('physical_source') and request['kind']=='rule'
                and request['target_root']!=target['root'] and record.get('host_dispatched')):
            return record  # The original pre-move receipt stays bound to its old source.
        if not target or target['policy_id']!=request['policy_id'] or target['allowed_paths']!=request['allowed_paths'] or str(real_path(target['root']))!=request['target_root']:
            return self._save(event_id,record|{'state':'conflict','reason':'registered_maintenance_policy_changed'})
        if not self.consumer:return self._save(event_id,record|{'state':'maintenance_pending','reason':'host_consumer_required','host_dispatched':False})
        recover=record.get('host_dispatched',False)
        if record.get('saved_request') and not recover:
            with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                if not self._saved_current(record['saved_request']):return self._save(event_id,record|{'state':'superseded'})
        record={key:value for key,value in record.items() if key not in {'reason','error_type'}}
        record=self._save(event_id,record|{'state':'maintenance_intent','host_dispatched':True})
        try:result=self.consumer(json.loads(canonical(request)),recover=recover)
        except LockBusy:
            # Local contention is not a transport result. Preserve the frozen
            # original request and recover=True; received/unknown syncs still
            # reconcile their existing receipt rather than issue a new write.
            return self._save(event_id,record|{'state':'maintenance_pending','reason':'host_recovery_busy','error_type':'LockBusy'})
        except Exception as exc:
            return self._save(event_id,record|{'state':'maintenance_unknown','reason':'original_host_request_receipt_required','error_type':type(exc).__name__})
        if not isinstance(result,dict) or result.get('state') not in {'pending','unknown','verified','rejected','not_sent'}:
            return self._save(event_id,record|{'state':'maintenance_unknown','reason':'host_receipt_not_confirmed'})
        state=result['state']
        if state=='not_sent':
            receipt=result.get('admission_receipt',{})
            if (not isinstance(receipt,dict) or set(receipt)!={'reason','request_id','spec_sha256'}
                    or receipt['reason']!='queue_begin_not_admitted' or receipt['request_id']!=request['request_id']
                    or not isinstance(receipt['spec_sha256'],str) or re.fullmatch('[a-f0-9]{64}',receipt['spec_sha256']) is None):
                return self._save(event_id,record|{'state':'maintenance_unknown','reason':'local_queue_not_sent_receipt_required'})
            # The host proved its first write transaction never began. Keep the
            # original frozen request; an unproven missing queue stays unknown.
            return self._save(event_id,record|{'state':'maintenance_not_sent','host_dispatched':False,'admission_receipt':receipt,'reason':'queue_begin_not_admitted'})
        if state=='verified':
            files=result.get('adopted_hashes');sync=result.get('sync_receipt',{})
            if (result.get('reviewed') is not True or not isinstance(files,dict) or set(files)!=set(request['allowed_paths'])
                    or sync.get('state')!='verified' or any(not isinstance(sync.get(k),str) or not sync[k] for k in ('name','catalog_id','source_hash'))
                    or re.fullmatch('[a-f0-9]{64}',sync.get('source_hash','')) is None):
                return self._save(event_id,record|{'state':'maintenance_unknown','reason':'review_and_native_sync_receipt_required'})
            root=real_path(target['root'])
            if any(not real_path(root/name).is_file() or _sha(real_path(root/name))!=sha for name,sha in files.items()):
                return self._save(event_id,record|{'state':'conflict','reason':'adopted_current_bytes_not_verified'})
            with shared_database_lock(self.state.path.with_suffix('.access.lock')):
                if record.get('saved_request'):
                    if self._saved_current(record['saved_request']):
                        self.state.settle(event_id,'no_capture',expected_material=record['saved_request']['saved_material']['material_sha256'])
                elif self.state.get_event(event_id)['state']=='captured' and self._unhandled(event_id):self.state.settle(event_id,'no_capture')
            sync={k:sync[k] for k in ('state','name','catalog_id','source_hash')}
            return self._save(event_id,record|{'state':'maintenance_complete','receipt':{'reviewed':True,'adopted_hashes':files,'sync_receipt':sync}})
        return self._save(event_id,record|{'state':'rejected' if state=='rejected' else 'maintenance_'+state,'task_id':result.get('task_id')})
