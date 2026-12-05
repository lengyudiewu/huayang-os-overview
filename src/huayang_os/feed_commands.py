"""Foreground-only daily observation, separate from verified unit consumption."""
from .flow_state import FlowError
from .feed_checks import FeedChecks
from .research_feed import ResearchFeed
from .published_units import PublishedUnits


def complete_unit(flow, units, request):
    """Re-read current native bytes and parse state before accepting a unit receipt."""
    if set(request) != {'unit_id','revision','commit','proposal_id'}:
        raise FlowError('单元收结字段无效')
    verified = flow.reconcile(request['proposal_id'])
    if verified.get('state') != 'verified':
        raise FlowError('正式提交尚未 verified，停止并保留原回执')
    current = flow.resolve(verified['document_id'])
    if any(current.get(k) != verified.get(k) for k in ('version','content_hash')):
        raise FlowError('历史 verified 回执与当前原文不一致，停止收结')
    info = flow.client.document_info(verified['document_id'])
    expected_kb = flow._proposal(request['proposal_id'])['manifest']['knowledge_base_id']
    if (info.get('id') != verified['document_id'] or info.get('knowledge_base_id') != expected_kb or
            info.get('parse_status') != 'completed' or info.get('updated_at') != current['version']):
        raise FlowError('当前原文处理未完成或版本变化，停止收结')
    return units.receipt(**request)


def dispatch_check(state, action, request):
    fields = {'status':{'session'}, 'claim':{'session'},
              'complete':{'session','nonce','commit'}, 'fail':{'session','nonce','reason'}}
    if action not in fields or set(request) != fields[action]:
        raise FlowError('云端检查操作或字段无效')
    checks = FeedChecks(state)
    if action != 'complete':
        return getattr(checks, action)(**request)
    reports = ResearchFeed(state).pending(limit=1)['checkpoint']
    unit_feed = PublishedUnits(state)
    units = unit_feed.status()
    unit_checkpoint = units.get('checkpoint')
    commit = request['commit']
    if not reports or not unit_checkpoint or reports.get('commit') != commit or unit_checkpoint.get('commit') != commit:
        raise FlowError('报告目录和知识单元清单须在同一固定 commit 完整校验后，才能记为今天已检查')
    def validate_observation(db, lease):
        current_reports = ResearchFeed(state)._read(db, 'checkpoint')
        current_units = unit_feed._read(db, 'checkpoint')
        for checkpoint in (current_reports, current_units):
            if (not checkpoint or checkpoint.get('commit') != commit or
                    checkpoint.get('checked_at', 0) < lease['claimed_at']):
                raise FlowError('须在本次领取后核验两份清单，旧回执或并发变更不能冒作今天已检查')
        if current_reports.get('catalog_sha256') != reports['catalog_sha256']:
            raise FlowError('检查期间目录指纹已变化，请重新核验')
    result = checks.complete(**request, catalog_sha256=reports['catalog_sha256'], validator=validate_observation)
    result['sync_complete'] = units['complete']
    result['instruction'] = '检查成功仅保存今日观测；未完成同步仍须按 published-units pending 核验处理。'
    return result
