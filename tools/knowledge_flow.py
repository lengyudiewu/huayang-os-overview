"""JSON commands and explicit background controls for the knowledge workflow."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.native_records import NativeRecordClient
from huayang_os.knowledge import KnowledgeClient
from huayang_os.flow_state import FlowState, FlowError, redact
from huayang_os.flow import KnowledgeFlow

_KNOWLEDGE_READ_WAIT_SECONDS = 8


def advance_supersession(runtime, state, flow, request):
    """Advance one original retirement step under current pause and budget guards."""
    if set(request) != {'proposal_id'} or not isinstance(request['proposal_id'], str):
        raise FlowError('旧知识退出须提供原 proposal_id')
    proposal = flow._proposal(request['proposal_id'])
    job = state.get_job(proposal['job_id'])
    if not job:
        raise FlowError('原知识任务不存在')
    def guard(operation):
        with state.db() as db:
            keys = ['background-maintenance:control', 'background-maintenance:session:' + job['session']]
            for key in keys:
                row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
                control = json.loads(row[0]) if row else None
                if ((key.endswith(':control') and not control) or control and
                        (control.get('enabled') is False or control.get('paused') is True or
                         control.get('cancelled') is True or control.get('status') in ('paused','cancelled','disabled','stopped'))):
                    raise FlowError('background_maintenance_paused')
        state.ensure_writable()
        if operation == 'native_write':
            from huayang_os.flow_budget import check_budget
            check_budget(runtime)
    guard('advance')
    return flow.advance_supersession(request['proposal_id'], guard=guard)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('status','review','event','capture','settle','note','finish','cleanup','discover','propose',
        'commit','reconcile','sync-tags','retry-not-sent','recover','resolve','use','validate-uses','observe','use-history','method','archive-source','retry-source-parse','research-feed',
        'personal-memory','skills','maintenance','retrieval-check','feed-check','published-units','background-control','system-scheduler','research-adoption','retained-closure','integration-audit','advance-supersession','feedback-selection-expiry'))
    parser.add_argument('--input',type=Path,help='UTF-8 JSON request; otherwise read stdin for commands needing arguments')
    parser.add_argument('--session')
    parser.add_argument('--turn', default='')
    parser.add_argument('--project-feedback', type=Path, metavar='PROJECT_ROOT',
                        help='仅用于 review，读取该项目明确登记的验收反馈')
    parser.add_argument('--offset',type=int,default=0,help='status/review/use-history/feedback-selection-expiry pagination, 100 rows per page')
    args = parser.parse_args(argv)
    if args.project_feedback and args.command != 'review':
        parser.error('--project-feedback requires review')
    try:
        runtime = RuntimeConfig.load(ROOT)
        read_existing = args.project_feedback or args.command in ('resolve', 'validate-uses', 'use-history', 'research-adoption', 'feedback-selection-expiry')
        request = {}
        if args.input or args.command not in ('status','review','cleanup','recover','feedback-selection-expiry'):
            maximum = 2097152 if args.command in ('research-feed','published-units') else 262144
            if args.input:
                with args.input.open('rb') as stream:
                    raw = stream.read(maximum+1)
            else:
                raw = sys.stdin.buffer.read(maximum+1)
            if len(raw) > maximum:
                raise FlowError('研究请求最多 2 MiB' if args.command in ('research-feed','published-units') else '请求最多 256 KiB')
            if args.command in ('research-feed','published-units'):
                from huayang_os.research_feed import strict_json
                request = strict_json(raw.decode('utf-8-sig'))
            else:
                request = json.loads(raw.decode('utf-8-sig'))
            if not isinstance(request,dict):
                raise FlowError('请求须为 JSON 对象')
        local_observation = args.command == 'observe' and ('acceptance_event_id' in request or 'candidate_id' in request)
        state = (FlowState.open_existing(runtime.work_root/'knowledge-flow') if read_existing or local_observation
                 else FlowState(runtime.work_root/'knowledge-flow'))
        if args.command == 'integration-audit':
            from huayang_os.integration_audit import audit_integrations
            roots = request.get('project_roots')
            if (set(request) != {'project_roots'} or not isinstance(roots, list) or not 1 <= len(roots) <= 20
                    or any(not isinstance(path, str) or not Path(path).is_absolute() for path in roots)):
                raise FlowError('接入审计须显式提供1至20个项目绝对路径')
            result = {'projects':audit_integrations(roots,framework_root=ROOT),'model_calls':0,'remote_writes':0}
        elif args.command == 'research-adoption':
            from huayang_os.research_runtime import ResearchAdoptions, build_disposition, ADOPTIONS
            action = request.pop('action', None)
            public = ('id','state','document_id','version','content_hash','target','target_receipt',
                      'event_id','operation_id','reason')
            if action == 'register' and set(request) == {'document_id','version','content_hash','target','event_id'}:
                row = ResearchAdoptions(build_disposition(runtime,state)).register(**request)
                result = {key:row[key] for key in public if key in row}
            elif action == 'status' and not request and args.offset >= 0:
                with state.db() as db:
                    count = db.execute('SELECT COUNT(*) FROM meta WHERE key LIKE ?', (ADOPTIONS+'%',)).fetchone()[0]
                    rows = [json.loads(row[0]) for row in db.execute(
                        'SELECT value FROM meta WHERE key LIKE ? ORDER BY key LIMIT 100 OFFSET ?',
                        (ADOPTIONS+'%',args.offset))]
                result = {'items':[{key:row[key] for key in public if key in row} for row in rows],
                          'total':count,'next_offset':args.offset+len(rows) if args.offset+len(rows)<count else None,
                          'remote_writes':0,'model_calls':0}
            elif (action in ('candidates', 'discover') and not request or action == 'review'
                    and set(request) in ({'signal_id', 'event_id', 'reason'}, {'signal_id', 'event_id', 'reason', 'use_id'})):
                from huayang_os.rsi_discovery import PersistentRsiDiscovery
                discovery = PersistentRsiDiscovery(runtime, state)
                if action == 'review':
                    result = discovery.review_research(**request)
                elif action == 'discover':
                    result = {'more_sources': discovery.discover_research()}
                else:
                    result = discovery.research_candidates(offset=args.offset)
                result.update(remote_writes=0, model_calls=0)
            else:
                raise FlowError('采用目标登记字段无效')
        elif args.command == 'retained-closure':
            from huayang_os.retained_closure import prepare, status
            action = request.pop('action', None)
            if action == 'prepare' and set(request) == {'event_id','excluded_sessions','items'}:
                result = prepare(state, **request)
            elif action == 'status' and set(request) == {'event_id'}:
                result = status(state, **request)
            else:
                raise FlowError('定向处置仅支持有限prepare或只读status')
        elif args.command == 'system-scheduler':
            from huayang_os.background_tasks import BackgroundTasks
            from huayang_os.system_scheduler import SystemScheduler
            action = request.pop('action', None)
            if action not in ('status', 'register') or set(request) != ({'event_id'} if action == 'register' else set()):
                raise FlowError('系统调度字段无效')
            queue = BackgroundTasks(state.directory/'background', lambda _: {'status':'deferred'})
            try:
                scheduler = SystemScheduler(queue, state)
                result = scheduler.register(request['event_id']) if action == 'register' else scheduler.status()
                result['observation'] = 'local_registration_only'
            finally:
                queue.close()
        elif args.command == 'background-control':
            from huayang_os.background_bridge import control, wake_runtime
            if set(request) != {'status','event_id'}:
                raise FlowError('后台控制字段无效')
            event = state.get_event(request['event_id'])
            if not event or event['kind'] != 'UserPromptSubmit':
                raise FlowError('后台控制须绑定真实用户事件')
            control(state, request['status'], event_id=event['id'])
            wake_runtime(runtime)
            result = {'status':request['status'],'event_id':event['id'],'model_calls':0}
        elif args.command == 'status':
            with state.db() as db:
                methods=[{'id':r['id'],**{k:json.loads(r['data']).get(k) for k in ('state','authorized_scope','active_document')}}
                         for r in db.execute('SELECT id,data FROM methods ORDER BY updated DESC')]
            pending=state.pending(args.session,offset=args.offset)
            total=state.pending_count(args.session)
            result = {'pending':pending,'pending_total':total,
                      'next_offset':args.offset+len(pending) if args.offset+len(pending)<total else None,
                      'directory':str(state.directory),
                      'generation':state.generation(),'methods':methods,'model_calls':0}
        elif args.command == 'review' and args.project_feedback:
            with state.database_wait(_KNOWLEDGE_READ_WAIT_SECONDS, cumulative=True):
                result = {'feedback': state.project_feedback(args.project_feedback,
                    workspace_aliases=(runtime.root, runtime.root.parent), **request)}
        elif args.command == 'review':
            result = state.review(args.session,args.turn,offset=args.offset)
            from huayang_os.research_feed import review_feed
            result['research_feed'] = review_feed(state, session=args.session, offset=args.offset)
            from huayang_os.skill_sync import local_status
            from huayang_os.personal_memory import PersonalMemory
            result['skills'] = local_status(runtime)
            result['personal_memory_pending'] = PersonalMemory(runtime, actor='knowledge-flow-review', state=state).pending()
        elif args.command == 'feed-check':
            from huayang_os.feed_commands import dispatch_check
            result = dispatch_check(state, request.pop('action', None), request)
        elif args.command == 'published-units':
            from huayang_os.published_units import PublishedUnits
            action = request.pop('action', None)
            if action not in ('bootstrap','inspect','pending','status','prepare','receipt','backfill'):
                raise FlowError('未知知识单元操作')
            if action == 'bootstrap' and request.get('knowledge_base_id') not in runtime.knowledge_config()['knowledge_base_ids']:
                raise FlowError('增量基线只能绑定当前配置中的正式知识库')
            if action == 'receipt':
                from huayang_os.feed_commands import complete_unit
                flow = KnowledgeFlow(state, NativeRecordClient.from_runtime(runtime))
                result = complete_unit(flow, PublishedUnits(state), request)
            else:
                result = getattr(PublishedUnits(state), action)(**request)
                if action == 'backfill':
                    from huayang_os.background_bridge import wake_runtime
                    from huayang_os.background_tasks import BackgroundTasks
                    event = state.get_event(request['event_id'])
                    queue = BackgroundTasks(state.directory/'background', lambda _: {'status':'deferred'})
                    try:
                        result['background_task'] = queue.enqueue('backfill:' + event['id'],
                            {key:event[key] for key in ('id','session','turn','kind')}
                            | {'event_id':event['id']})
                    finally:
                        queue.close()
                    result['background_wake_accepted'] = wake_runtime(runtime)
        elif args.command == 'skills':
            from huayang_os.skill_sync import SkillSync, configured_entries, local_status
            from huayang_os.native_user import NativeUserClient
            action = request.pop('action', None)
            if action == 'local' and not request:
                result = local_status(runtime)
            elif action in ('inspect','sync','reconcile'):
                sync = SkillSync(runtime.work_root/'skill-sync', configured_entries(runtime),
                                 NativeUserClient(runtime, actor='knowledge-flow-skills'))
                result = getattr(sync, action)(**request)
            else:
                raise FlowError('未知技能同步操作或请求字段')
        elif args.command in ('personal-memory','maintenance','retrieval-check'):
            from huayang_os.foundation_flow_commands import handle_foundation_command
            flow = None if args.command == 'personal-memory' else KnowledgeFlow(state,NativeRecordClient.from_runtime(runtime))
            result = handle_foundation_command(args.command, request, runtime, state, flow)
        elif args.command in ('research-feed','published-units'):
            from huayang_os.research_feed import ResearchFeed, dispatch_feed
            action = request.pop('action', None)
            result = dispatch_feed(ResearchFeed(state), action, request, runtime=runtime)
        elif args.command == 'cleanup':
            result = state.cleanup()
        elif args.command == 'feedback-selection-expiry':
            from huayang_os.feedback_pending_expiry import FeedbackPendingExpiry
            result = FeedbackPendingExpiry(state).preview(offset=args.offset)
        elif args.command == 'capture':
            result = state.capture(request)
        elif args.command == 'event':
            result = state.get_event(request['event_id'])
        elif args.command == 'settle':
            result = state.settle(**request,knowledge_config=runtime.knowledge_config(),feedback_runtime=runtime)
        elif args.command == 'note':
            result = state.note(**request,knowledge_config=runtime.knowledge_config(),feedback_runtime=runtime)
        elif args.command == 'finish':
            result = state.finish(**request) or {'closed':True}
        elif args.command == 'method':
            from huayang_os.flow_methods import MethodFlow
            action = request.pop('action')
            if action not in ('freeze','assess','approve','observe','rollback','current'):
                raise FlowError('未知方法操作')
            knowledge = KnowledgeFlow(state,NativeRecordClient.from_runtime(runtime)) if action in ('approve','current','rollback') else None
            result = getattr(MethodFlow(state,knowledge),action)(**request)
        elif args.command == 'use-history':
            result = state.use_history(**request, offset=args.offset)
        elif args.command == 'observe' and 'acceptance_event_id' in request:
            with state.database_wait(_KNOWLEDGE_READ_WAIT_SECONDS, cumulative=True):
                result = state.observe_project_feedback(**request, workspace_aliases=(runtime.root, runtime.root.parent))
        elif args.command == 'observe' and 'candidate_id' in request:
            from huayang_os.rsi_discovery import PersistentRsiDiscovery
            with state.database_wait(_KNOWLEDGE_READ_WAIT_SECONDS, cumulative=True):
                result = PersistentRsiDiscovery(runtime, state).observe(**request)
        elif args.command in ('resolve', 'validate-uses'):
            client = NativeRecordClient.from_runtime(runtime)
            with state.database_wait(_KNOWLEDGE_READ_WAIT_SECONDS, cumulative=True):
                flow = KnowledgeFlow(state, client, read_only=True)
                result = flow.resolve(**request) if args.command == 'resolve' else flow.validate_uses(**request)
        else:
            client = NativeRecordClient.from_runtime(runtime)
            flow = KnowledgeFlow(state,client,read_only=read_existing)
            if args.command == 'recover':
                with state.db() as db:
                    ids = [r[0] for r in db.execute("SELECT id FROM proposals WHERE state IN ('submit_intent','submission_unknown','submitted','tags_pending') ORDER BY created LIMIT 10")]
                result = {'results':[flow.reconcile(pid) for pid in ids],'sources':flow.recover_sources(offset=args.offset),'remote_writes':0}
            elif args.command == 'advance-supersession':
                result = advance_supersession(runtime, state, flow, request)
            else:
                if args.command in ('commit','archive-source','retry-source-parse'):
                    from huayang_os.flow_budget import check_budget
                    check_budget(runtime)
                    request['allow_model_cost'] = True
                result = getattr(flow,args.command.replace('-','_'))(**request)
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except Exception as exc:
        failure = exc.failure() if callable(getattr(exc, 'failure', None)) else None
        print(json.dumps({'error':redact(str(exc)),'automatic_retry':False, **({'failure':failure} if failure else {})},ensure_ascii=False),file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf8')
    sys.stderr.reconfigure(encoding='utf8')
    raise SystemExit(main())
