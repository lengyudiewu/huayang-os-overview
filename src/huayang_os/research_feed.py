"""Session-driven, deterministic research-feed checks and short local receipts.

No networking, model invocation, knowledge publication or scheduling lives here.
Input bytes must be obtained by an authorized connector at one pinned commit.
"""
import hashlib
import base64
from bisect import bisect_left
import json
import math
import re
from string import ascii_lowercase, ascii_uppercase
from urllib.parse import urlsplit
from uuid import uuid4

from .flow_budget import check_mimo_budget
from .flow_state import FlowError, bounded, canonical, redact
from .locking import file_lock

FEED_ID = 'research-results'
REPOSITORY = 'example-org/research-results'
PREFIX = 'research-feed:'
ASCII_LOWER = str.maketrans(ascii_uppercase, ascii_lowercase)
CLASSES = frozenset(('research', 'improvement-study', 'improvement-case'))
ENTRY_KEYS = frozenset(('result_id', 'revision', 'output_class', 'state', 'report_path', 'metadata_path', 'payload_sha256'))
ID = re.compile(r'[a-z0-9][a-z0-9_-]{0,95}')
SHA = re.compile(r'[0-9a-f]{64}')
COMMIT = re.compile(r'[0-9a-f]{40}')
REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*')


def strict_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            _require(key not in value, 'JSON 含重复字段')
            value[key] = item
        return value
    def invalid(_):
        raise FlowError('JSON 含非有限数值')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def dispatch_feed(feed, action, request, *, runtime=None):
    """One JSON action contract shared by unified and compatibility CLIs."""
    _require(isinstance(request, dict), '研究请求须为 JSON 对象')
    if action == 'inspect':
        _keys(request, ('catalog', 'commit'), ('limit',))
        return feed.inspect(**request)
    if action == 'verify':
        _keys(request, ('result_id', 'revision', 'commit', 'report_base64', 'metadata', 'assets'))
        _require(isinstance(request['assets'], dict), 'verify 需要显式 assets 映射')
        report = base64.b64decode(request['report_base64'], validate=True)
        assets = {path: base64.b64decode(value, validate=True) for path, value in request['assets'].items()}
        return feed.verify_payload(request['result_id'], request['revision'], request['commit'], report, request['metadata'], assets)
    if action == 'prepare-screen':
        _keys(request, ('result_id', 'revision', 'commit', 'verification_id'))
        _require(runtime is not None, '初筛需要当前实例与预算核验')
        return feed.prepare_screen(**request, runtime=runtime)
    if action == 'receipt':
        _keys(request, ('receipts',))
        return feed.submit_receipts(request['receipts'])
    if action == 'final-review':
        _keys(request, ('result_id', 'revision', 'commit', 'payload_sha256', 'disposition', 'reviewed',
                        'reviewer', 'session', 'turn', 'reason'),
              ('proposal_id', 'source_document_id', 'prior_knowledge_review'))
        return feed.final_review(**request)
    if action == 'pending':
        _keys(request, (), ('limit', 'offset'))
        return feed.pending(**request)
    raise FlowError('未知研究增量操作')


def review_feed(state, *, session=None, offset=0):
    """Local-only review view; the active Agent performs connector reads."""
    result = ResearchFeed(state).pending(limit=3, offset=offset)
    from .feed_checks import FeedChecks
    from .published_units import PublishedUnits
    check = FeedChecks(state).status(session or 'local-review')
    result['published_units'] = PublishedUnits(state).pending(limit=3, offset=offset, session=session)
    result['published_units']['instruction'] = ('目录检查与入库独立；按每项 next_action 沿原 job/proposal 恢复。'
        '未准备项实际核固定来源后 published-units prepare → discover → propose → commit → published-units receipt；'
        '最多3项，未明/解析或标签未齐停止后续正文；其他会话活动任务 skip_active，不抢工程。')
    result['catalog_check'] = {
        **check,
        'repository': REPOSITORY, 'path': 'catalog.json', 'snapshot': 'one_pinned_full_commit',
        'contract_repository': 'example-org/research-workbench', 'contract_path': 'docs/results-contract.md',
        'contract_commit': 'f1b10c0975aeda58324b5137d34f4db234a19fad',
        'instruction': '仅 check_required 时先 feed-check claim，再由当前 Agent 用授权 GitHub 只读连接器固定 commit 读取 catalog.json、knowledge/manifest.json、knowledge/report-map.json；分别 research-feed inspect 和 published-units inspect，最后 feed-check complete。北京时间今天已成功检查则跳过云端；未完成单元仍有界核验后沿原ID同步，失败停止。',
        'network_performed': False,
    }
    return result


def _require(condition, message):
    if not condition:
        raise FlowError(message)


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _keys(value, required, optional=()):
    _require(isinstance(value, dict) and set(required) <= set(value) <= set(required) | set(optional), '研究契约字段缺失或存在未知字段')


def _string(value):
    _require(isinstance(value, str) and bool(value.strip()), '研究契约字符串须非空')


def _path(value):
    _string(value)
    _require(not any(x in value for x in ('\\', '\0', ':')) and not value.startswith('/')
             and all(x not in ('', '.', '..') for x in value.split('/')), '研究来源路径无效')


def _sha(value):
    return hashlib.sha256(canonical(value).encode('utf8')).hexdigest()


def _limit(value):
    _require(type(value) is int and 1 <= value <= 100, '增量页大小须为 1–100')


def _locator(value, *, preserved=False):
    required = ('repository', 'commit', 'path', 'sha256') if preserved else ('kind', 'repository', 'commit', 'path')
    _keys(value, required, () if preserved else ('section',))
    _require(_match(REPO, value['repository']) and _match(COMMIT, value['commit']), 'Git 来源身份无效')
    _path(value['path'])
    if preserved:
        _require(value['repository'] == 'example-org/research-workbench' and _match(SHA, value['sha256']), '保留来源库或指纹无效')
    else:
        _require(value['kind'] == 'git', 'Git 来源类型无效')
        if 'section' in value:
            _string(value['section'])


def validate_metadata(metadata, entry):
    """Validate frozen v1 structure; this does not verify remote source bytes."""
    required = ('schema_version', 'feed_id', 'result_id', 'revision', 'output_class', 'state', 'title',
                'claims', 'sources', 'legacy_aliases', 'assets')
    optional = ('original_legend', 'validation_status', 'notes', 'withdrawal_reason')
    _keys(metadata, required, optional)
    _require(type(metadata['schema_version']) is int and metadata['schema_version'] == 1 and metadata['feed_id'] == FEED_ID, '研究 metadata 版本或 feed 无效')
    _require(all(metadata[k] == entry[k] and type(metadata[k]) is type(entry[k])
                 for k in ('result_id', 'revision', 'state', 'output_class')), 'catalog 与 metadata 身份不一致')
    _string(metadata['title'])
    for key in optional:
        if key in metadata:
            _string(metadata[key])
    _require(('withdrawal_reason' in metadata) == (entry['state'] == 'withdrawn'), '撤回理由与发布状态不一致')
    for key in ('claims', 'sources', 'legacy_aliases', 'assets'):
        _require(isinstance(metadata[key], list), '研究 metadata 列表无效')
    evidence = set()
    for source in metadata['sources']:
        _keys(source, ('evidence_id', 'original'), ('preserved',))
        _string(source['evidence_id'])
        _require(source['evidence_id'] not in evidence, '研究来源编号重复')
        evidence.add(source['evidence_id'])
        original = source['original']
        _require(isinstance(original, dict), '研究来源须为对象')
        if original.get('kind') == 'git':
            _locator(original)
        else:
            _keys(original, ('kind', 'url'), ('section',))
            _require(original['kind'] == 'url' and isinstance(original['url'], str), '研究 URL 来源无效')
            parsed = urlsplit(original['url'])
            _require(parsed.scheme in ('http', 'https') and bool(parsed.hostname), '研究 URL 来源无效')
            _require(not re.search(r'(?i)(?:muxi-research-lab|muxi-search-lab)', original['url']), '退休仓库引用必须保留 Git 来源')
            if 'section' in original:
                _string(original['section'])
        if 'preserved' in source:
            _locator(source['preserved'], preserved=True)
    claims = set()
    for claim in metadata['claims']:
        _keys(claim, ('claim_id', 'kind', 'statement', 'scope', 'evidence_ids'), ('original_label',))
        for key in ('claim_id', 'statement', 'scope'):
            _string(claim[key])
        _require(claim['claim_id'] not in claims, '研究断言编号重复')
        claims.add(claim['claim_id'])
        _require(claim['kind'] in ('source_fact', 'derived_analysis', 'experiment_observation', 'proposed_change', 'legacy_unclassified'), '研究断言类型无效')
        ids = claim['evidence_ids']
        _require(isinstance(ids, list) and all(isinstance(x, str) for x in ids)
                 and len(set(ids)) == len(ids) and set(ids) <= evidence, '研究断言的证据引用无效')
        _require(claim['kind'] not in ('source_fact', 'experiment_observation') or bool(ids), '事实与实验观察需要证据')
        if 'original_label' in claim:
            _string(claim['original_label'])
    aliases = set()
    for alias in metadata['legacy_aliases']:
        _keys(alias, ('repository', 'path'), ('legacy_id',))
        _require(_match(REPO, alias['repository']), '旧来源库身份无效')
        _path(alias['path'])
        identity = (alias['repository'], alias['path'])
        _require(identity not in aliases, '旧来源别名重复')
        aliases.add(identity)
        if 'legacy_id' in alias:
            _string(alias['legacy_id'])
    assets = metadata['assets']
    _require(all(isinstance(x, str) for x in assets) and assets == sorted(set(assets)), '附件必须唯一且按路径排序')
    for path in assets:
        _path(path)
        _require(path.startswith('assets/'), '附件必须在 assets/ 下')
    # Validate JSON's finite-number/serializable invariant before hashing.
    try:
        canonical(metadata)
    except (TypeError, ValueError):
        raise FlowError('研究 metadata 包含无效 JSON 值') from None


def validate_catalog(catalog):
    _keys(catalog, ('schema_version', 'feed_id', 'results'))
    _require(type(catalog['schema_version']) is int and catalog['schema_version'] == 1
             and catalog['feed_id'] == FEED_ID, '研究 catalog 版本或 feed 无效')
    _require(isinstance(catalog['results'], list) and len(catalog['results']) <= 2000, '研究 catalog 须完整且最多 2000 项')
    entries = {}
    for item in catalog['results']:
        _keys(item, ENTRY_KEYS)
        result_id = item['result_id']
        _require(_match(ID, result_id) and result_id not in entries, '研究结果编号无效或重复')
        _require(type(item['revision']) is int and item['revision'] > 0, '研究修订号须为正整数')
        _require(item['state'] in ('published', 'withdrawn') and item['output_class'] in CLASSES, '研究状态或输出分类无效')
        _require(item['report_path'] == f'results/{result_id}/report.md'
                 and item['metadata_path'] == f'results/{result_id}/metadata.json'
                 and _match(SHA, item['payload_sha256']), '研究路径或指纹无效')
        entries[result_id] = dict(item)
    normalized = dict(catalog, results=[entries[k] for k in sorted(entries)])
    return entries, _sha(normalized)


class ResearchFeed:
    def __init__(self, state):
        self.state = state

    @staticmethod
    def _read(db, key):
        row = db.execute('SELECT value FROM meta WHERE key=?', (PREFIX + key,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _save(db, key, value):
        db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (PREFIX + key, canonical(value)))

    @staticmethod
    def _items(db):
        rows = db.execute("SELECT value FROM meta WHERE key LIKE 'research-feed:item:%'")
        items = (json.loads(value) for (value,) in rows)
        return {item['entry']['result_id']: item for item in items}

    def inspect(self, catalog, commit, *, limit=10):
        _require(_match(COMMIT, commit), '研究读取必须固定完整 Git commit')
        _limit(limit)
        entries, digest = validate_catalog(catalog)
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            known = self._items(db)
            _require(set(known) <= set(entries), '完整 catalog 缺失已知结果编号；不能视为撤回')
            previous_check = self._read(db, 'checkpoint')
            _require(not previous_check or previous_check['commit'] != commit or previous_check['catalog_sha256'] == digest,
                     '同一 Git commit 的 catalog 指纹变化')
            # Read only this transaction's historical source rows once.
            rows = db.execute('SELECT key,value FROM meta WHERE key IN '
                '(SELECT key FROM meta WHERE key LIKE ?)', (PREFIX + 'version:%',))
            history, unindexed = [], []
            for order, (key, raw) in enumerate(rows):
                if isinstance(key, str):
                    history.append((key.translate(ASCII_LOWER), order, key, raw))
                else:
                    # Some SQLite builds apply LIKE to legacy BLOB keys.
                    unindexed.append((None, order, key, raw))
            history.sort()
            # Validate the whole snapshot before changing any metadata.
            for result_id, entry in entries.items():
                old = known.get(result_id)
                if old:
                    _require(entry['revision'] >= old['entry']['revision'], '研究修订回退')
                version = self._read(db, f'version:{result_id}:{entry["revision"]}')
                _require(version is None or version == entry, '同一研究修订的内容或身份发生冲突')
                pattern = PREFIX + f'version:{result_id}:%'
                # A LIKE match has the literal prefix before its first wildcard.
                literal = pattern.partition('_')[0].removesuffix('%')
                upper = literal[:-1] + chr(ord(literal[-1]) + 1)
                first = bisect_left(history, (literal,))
                end = bisect_left(history, (upper,))
                exact_prefix = pattern == literal + '%'
                candidates = history[first:end] + unindexed
                for _, _, key, raw in sorted(candidates, key=lambda row: row[1]):
                    exact = exact_prefix and isinstance(key, str) and key.startswith(literal)
                    if not (exact or db.execute('SELECT ? LIKE ?', (key, pattern)).fetchone()[0]):
                        continue
                    historic = json.loads(raw)
                    _require(historic['revision'] == entry['revision'] or historic['payload_sha256'] != entry['payload_sha256'],
                             '新研究修订复用了已知 payload 指纹')
            for result_id, entry in entries.items():
                old = known.get(result_id)
                if old is None or old['entry'] != entry:
                    value = {'entry': entry, 'commit': commit, 'change_kind': 'withdrawal' if entry['state'] == 'withdrawn'
                             else 'revision' if old else 'new', 'observed_at': self.state.clock(),
                             'previous_receipt': (old.get('receipt') or old.get('previous_receipt')) if old else None,
                             'previous_final_review': (old.get('final_review') or old.get('previous_final_review')) if old else None,
                             'knowledge_reference': old.get('knowledge_reference') if old else None}
                else:
                    value = dict(old, commit=commit)
                    # Payload is unchanged. Keep the older pinned verification
                    # and in-flight analysis permit so a completed request can
                    # still be receipted without paying to analyse it again.
                self._save(db, 'item:' + result_id, value)
                self._save(db, f'version:{result_id}:{entry["revision"]}', entry)
            self._save(db, 'checkpoint', {'commit': commit, 'catalog_sha256': digest, 'checked_at': self.state.clock()})
            changed = [self._present(item) for item in self._items(db).values() if 'receipt' not in item and 'final_review' not in item]
            changed.sort(key=lambda x: x['result_id'])
        return {'feed_id': FEED_ID, 'repository': REPOSITORY, 'commit': commit, 'catalog_sha256': digest,
                'changed': changed[:limit], 'changed_total': len(changed), 'remaining': max(0, len(changed) - limit),
                'model_calls': 0, 'remote_writes': 0}

    @staticmethod
    def _present(item):
        return dict(item['entry'], **{key: item[key] for key in ('commit', 'change_kind', 'previous_receipt', 'receipt',
            'previous_final_review', 'knowledge_reference', 'final_review') if key in item})

    def pending(self, *, limit=100, offset=0):
        _limit(limit)
        _require(type(offset) is int and offset >= 0, '研究待办分页无效')
        with self.state.db() as db:
            items = [self._present(item) for item in self._items(db).values()
                     if 'final_review' not in item and ('receipt' not in item or item['receipt']['decision'] in ('candidate', 'needs_review', 'withdrawal_pending'))]
            checkpoint = self._read(db, 'checkpoint')
        items.sort(key=lambda x: x['result_id'])
        return {'items': items[offset:offset + limit], 'pending_total': len(items),
                'next_offset': offset + limit if offset + limit < len(items) else None,
                'checkpoint': checkpoint, 'model_calls': 0, 'remote_writes': 0}

    def _current(self, db, result_id, revision, commit):
        _require(_match(ID, result_id) and type(revision) is int and revision > 0 and _match(COMMIT, commit), '研究结果身份无效')
        item = self._read(db, 'item:' + result_id)
        _require(item is not None and item['entry']['revision'] == revision
                 and (item['commit'] == commit or item.get('verification', {}).get('commit') == commit),
                 '研究结果已经变化；重读最新固定 commit')
        return item

    def verify_payload(self, result_id, revision, commit, report, metadata, assets=None):
        assets = {} if assets is None else assets
        _require(isinstance(report, bytes) and len(report) <= 262144, '选定研究报告须为至多 256 KiB 的完整字节')
        _require(isinstance(assets, dict) and all(isinstance(raw, bytes) for raw in assets.values())
                 and sum(map(len, assets.values())) <= 1048576, '研究附件须为至多 1 MiB 的完整字节映射')
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            item = self._current(db, result_id, revision, commit)
            validate_metadata(metadata, item['entry'])
            _require(set(assets) == set(metadata['assets']), '研究附件字节集合与 metadata 不一致')
            digest = _sha({'metadata': metadata, 'report_sha256': hashlib.sha256(report).hexdigest(),
                           'assets': [{'path': path, 'sha256': hashlib.sha256(assets[path]).hexdigest()} for path in sorted(assets)]})
            _require(digest == item['entry']['payload_sha256'], '选定研究 payload 指纹不符')
            aliases = [[a['repository'], a['path']] for a in metadata['legacy_aliases']]
            for other_id, other in self._items(db).items():
                _require(other_id == result_id or not any(alias in other.get('aliases', []) for alias in aliases), '研究结果之间旧来源别名冲突')
            verification = {'verification_id': 'rf-verify-' + uuid4().hex, 'commit': commit,
                            'payload_sha256': digest, 'report_sha256': hashlib.sha256(report).hexdigest(),
                            'report_bytes': len(report), 'asset_count': len(assets),
                            'source_bytes_verified': False}
            item['verification'] = verification
            item['aliases'] = aliases
            item.pop('screen', None)
            self._save(db, 'item:' + result_id, item)
        return verification

    def prepare_screen(self, result_id, revision, commit, verification_id, *, runtime, budget_check=check_mimo_budget):
        """Immediately before an Agent's approved model request; never sends it."""
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            item = self._current(db, result_id, revision, commit)
            _require('receipt' not in item and 'final_review' not in item, '该修订已有初筛或最终复核回执；不重复请求模型')
            _require(item['entry']['state'] == 'published' and item.get('verification', {}).get('verification_id') == verification_id,
                     '初筛需要当前已核验完整 payload')
            budget = budget_check(runtime)
            _require(isinstance(budget, dict) and budget.get('mimo') == 'existing_token_plan_no_cash_cap', '初筛须用当前已核验 MiMo Token Plan 路由')
            screen = {'screen_permit': 'rf-screen-' + uuid4().hex, 'verification_id': verification_id,
                      'model_route': 'mimo-v2.6-flash', 'budget_checked_at': self.state.clock(),
                      'authorization': 'current_flow_budget', 'phase': budget.get('phase')}
            item['screen'] = screen
            self._save(db, 'item:' + result_id, item)
        return dict(screen, model_calls=0)

    def submit_receipts(self, receipts):
        """Persist actual analysis results without another paid request/check.

        Receipts are Agent attestations, never evidence of model execution or
        knowledge adoption. Batch writes are atomic; stale analysis is rejected.
        """
        _require(isinstance(receipts, list) and 1 <= len(receipts) <= 100, '初筛回执须为 1–100 项列表')
        saved = []
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            seen = set()
            for receipt in receipts:
                _require(isinstance(receipt, dict), '初筛回执须为对象')
                _keys(receipt, ('result_id', 'revision', 'commit', 'payload_sha256', 'decision'),
                      ('verification_id', 'screen_permit', 'model_route', 'assessment', 'reason'))
                result_id = receipt['result_id']
                _require(result_id not in seen, '同批初筛回执重复')
                seen.add(result_id)
                item = self._current(db, result_id, receipt['revision'], receipt['commit'])
                _require(receipt['payload_sha256'] == item['entry']['payload_sha256'], '回执 payload 指纹不符')
                decision = receipt['decision']
                if item['entry']['state'] == 'withdrawn':
                    _require(decision == 'withdrawal_pending' and set(receipt) == {'result_id', 'revision', 'commit', 'payload_sha256', 'decision', 'reason'}, '撤回只能登记旧知识待核，不自动删除')
                    reason = bounded(redact(receipt['reason']), 2048)
                    _string(reason)
                    result = dict(receipt, reason=reason, model_calls=0)
                else:
                    _require(decision in ('candidate', 'irrelevant', 'needs_review'), '初筛决策无效')
                    screen = item.get('screen', {})
                    _require(screen.get('screen_permit') is not None and receipt.get('screen_permit') == screen['screen_permit']
                             and receipt.get('verification_id') == screen['verification_id']
                             and receipt.get('model_route') == screen['model_route'], '初筛缺少当前 payload / 预算核验或模型路由不符')
                    assessment = receipt.get('assessment')
                    _keys(assessment, ('confidence', 'input_complete', 'important_revision', 'user_correction', 'reason'))
                    confidence = assessment['confidence']
                    _require(type(confidence) in (int, float) and math.isfinite(confidence) and 0 <= confidence <= 1
                             and all(type(assessment[k]) is bool for k in ('input_complete', 'important_revision', 'user_correction')), '初筛信心或完整性字段无效')
                    reason = bounded(redact(assessment['reason']), 2048)
                    _string(reason)
                    guards = (confidence < .8 or not assessment['input_complete'] or assessment['important_revision'] or assessment['user_correction'])
                    result = dict(receipt, decision='needs_review' if guards else decision,
                                  assessment=dict(assessment, reason=reason), model_calls='agent_reported')
                # A saved analysis is immutable. Submission retries reuse it;
                # model changes never silently reanalyse a completed version.
                old = item.get('receipt')
                _require(old is None or old == result, '该修订已有不同初筛回执，不能覆盖既有分析')
                item['receipt'] = result
                self._save(db, 'item:' + result_id, item)
                saved.append(result)
        return {'receipts': saved, 'model_calls': 0, 'remote_writes': 0,
                'knowledge_adopted': False, 'note': '仅登记初筛；入库与旧知识更正沿现有流程逐项审阅。'}

    def _validate_proposal_bindings(self, db, bindings):
        _require(isinstance(bindings, list) and len(bindings) <= 30, '研究提案绑定须为至多30项列表')
        checked = {}
        for binding in bindings:
            _keys(binding, ('feed_id', 'result_id', 'revision', 'payload_sha256'))
            _require(binding['feed_id'] == FEED_ID and _match(ID, binding['result_id'])
                     and type(binding['revision']) is int and binding['revision'] > 0
                     and _match(SHA, binding['payload_sha256']), '研究提案来源版本绑定无效')
            version = self._read(db, f'version:{binding["result_id"]}:{binding["revision"]}')
            _require(version is not None and version['payload_sha256'] == binding['payload_sha256'],
                     '研究提案来源版本/目录指纹不可核，保留待核')
            checked[canonical(binding)] = dict(binding)
        return [checked[key] for key in sorted(checked)]

    def proposal_bindings(self, db, evidence):
        """Read only explicit research objects and Flow.note's sources list."""
        _require(isinstance(evidence, list), '提案来源证据须为列表')
        work = list(evidence)
        bindings = []
        while work:
            row = work.pop()
            if not isinstance(row, dict):
                continue
            if 'research_feed' in row:
                bindings.append(row['research_feed'])
            if isinstance(row.get('sources'), list):
                work.extend(row['sources'])
        return self._validate_proposal_bindings(db, bindings)

    def _proposal_research_bindings(self, db, proposal, evidence):
        receipt = json.loads(proposal['result'] or '{}')
        if 'research_bindings' in receipt:
            return self._validate_proposal_bindings(db, receipt['research_bindings'])
        bindings = self.proposal_bindings(db, evidence or [])
        if bindings:
            # Compatibility repair from still-present explicit evidence only.
            # Preserve the actual document/version/hash and every other field.
            receipt['research_bindings'] = bindings
            db.execute('UPDATE proposals SET result=? WHERE id=?', (canonical(receipt), proposal['id']))
        return bindings

    def _known_knowledge_documents(self, db, item):
        """Find imports even when a crash preceded the feed's final receipt.

        Retain proven document identities in the short final receipt so later
        pruning of a closed Flow job's evidence cannot erase that discovery.
        """
        documents = set(item.get('previous_final_review', {}).get('prior_knowledge_document_ids', [])
                        if item.get('previous_final_review') else [])
        if item.get('knowledge_reference'):
            documents.add(item['knowledge_reference']['document_id'])
        for proposal in db.execute("SELECT p.id,p.result,j.evidence FROM proposals p LEFT JOIN jobs j ON j.id=p.job_id WHERE p.state='verified'").fetchall():
            bindings = self._proposal_research_bindings(db, proposal, json.loads(proposal['evidence'] or '[]'))
            for binding in bindings:
                if binding['result_id'] != item['entry']['result_id']:
                    continue
                _require(binding['revision'] <= item['entry']['revision'], '已有相关 verified 提案来源比当前研究更新，保留待核')
                receipt = json.loads(proposal['result'] or '{}')
                _require(isinstance(receipt, dict) and isinstance(receipt.get('document_id'), str) and bool(receipt['document_id'])
                         and isinstance(receipt.get('version'), str) and bool(receipt['version'])
                         and _match(SHA, receipt.get('content_hash')), '已有相关 verified 提案的真实文档回执不可核，保留待核')
                documents.add(receipt['document_id'])
        return documents

    def final_review(self, result_id, revision, commit, payload_sha256, disposition, reviewed,
                     reviewer, session, turn, reason, *, proposal_id=None, source_document_id=None,
                     prior_knowledge_review=None):
        """Close this precise revision using a short Agent review and verified
        existing workflow receipts. No remote validation, models or adoption.
        """
        _require(reviewed is True, '最终收结需要当前 Agent 实际复核')
        _require(disposition in ('knowledge_saved', 'source_retained', 'no_capture'), '最终复核结论无效')
        audit = {}
        for key, value, limit in (('reviewer', reviewer, 200), ('session', session, 200),
                                  ('turn', turn, 200), ('reason', reason, 2048)):
            clean = bounded(redact(value), limit)
            _string(clean)
            audit[key] = clean
        _require((proposal_id is not None) == (disposition == 'knowledge_saved')
                 and (source_document_id is not None) == (disposition == 'source_retained'),
                 '最终复核引用字段与结论不一致')
        if proposal_id is not None:
            _string(proposal_id)
            bounded(proposal_id, 200)
        if source_document_id is not None:
            _string(source_document_id)
            bounded(source_document_id, 200)
        if prior_knowledge_review is not None:
            _keys(prior_knowledge_review, ('outcome', 'reason', 'document_ids'))
            _require(prior_knowledge_review['outcome'] in ('none_imported', 'reviewed'), '旧知识复核结论无效')
            ids = prior_knowledge_review['document_ids']
            _require(isinstance(ids, list) and len(ids) <= 30 and all(isinstance(x, str) and 0 < len(x) <= 200 for x in ids)
                     and len(set(ids)) == len(ids), '旧知识复核需要真实且不重复的文档引用')
            _require(bool(ids) == (prior_knowledge_review['outcome'] == 'reviewed'), '旧知识复核结论与引用不一致')
            old_reason = bounded(redact(prior_knowledge_review['reason']), 2048)
            _string(old_reason)
            prior_knowledge_review = dict(prior_knowledge_review, reason=old_reason)
        request = dict(result_id=result_id, revision=revision, commit=commit, payload_sha256=payload_sha256,
                       disposition=disposition, reviewed=True, **audit)
        for key, value in (('proposal_id', proposal_id), ('source_document_id', source_document_id),
                           ('prior_knowledge_review', prior_knowledge_review)):
            if value is not None:
                request[key] = value
        signature = _sha(request)
        with file_lock(self.state.directory / 'writer.lock'), self.state.db() as db:
            db.execute('BEGIN IMMEDIATE')
            item = self._current(db, result_id, revision, commit)
            _require(payload_sha256 == item['entry']['payload_sha256'], '最终复核与当前研究 payload 指纹不符')
            verification = item.get('verification', {})
            _require(verification.get('payload_sha256') == payload_sha256, '先核当前完整 payload，不能收结未读材料')
            if 'final_review' in item:
                _require(item['final_review']['request_sha256'] == signature, '该修订已有不同最终复核；不能覆盖原回执')
                return {'final_review': item['final_review'], 'model_calls': 0, 'remote_writes': 0}
            assessment = item.get('receipt', {}).get('assessment', {})
            requires_old_review = (item['entry']['state'] == 'withdrawn' or item['change_kind'] == 'revision'
                                   or assessment.get('important_revision') or assessment.get('user_correction'))
            _require(not requires_old_review or prior_knowledge_review is not None, '修订、纠正或撤回须明确复核原知识后收结')
            known_documents = self._known_knowledge_documents(db, item)
            # Preserve evidence-based legacy binding repairs even when the
            # requested final disposition is subsequently rejected. No final
            # receipt has been stored, and the shared writer lock remains held.
            db.commit()
            db.execute('BEGIN IMMEDIATE')
            if known_documents and prior_knowledge_review is not None:
                _require(known_documents <= set(prior_knowledge_review['document_ids']), '已有入库回执；不得谎称没有原知识或漏核其文档')
            final = dict(request, request_sha256=signature, reviewed_at=self.state.clock(), knowledge_adopted=False,
                         prior_knowledge_document_ids=sorted(known_documents))
            if disposition == 'knowledge_saved':
                proposal = db.execute('SELECT * FROM proposals WHERE id=?', (proposal_id,)).fetchone()
                _require(proposal is not None and proposal['state'] == 'verified', '引用须为当前流程已 verified 的真实提案')
                job = db.execute('SELECT evidence FROM jobs WHERE id=?', (proposal['job_id'],)).fetchone()
                binding = {'feed_id': FEED_ID, 'result_id': result_id, 'revision': revision, 'payload_sha256': payload_sha256}
                bindings = self._proposal_research_bindings(db, proposal, json.loads(job['evidence']) if job else [])
                _require(binding in bindings, 'verified 提案缺少同研究版本/指纹来源绑定')
                evidence = json.loads(proposal['result'] or '{}')
                _require(isinstance(evidence, dict) and isinstance(evidence.get('document_id'), str)
                         and bool(evidence['document_id']) and isinstance(evidence.get('version'), str) and bool(evidence['version'])
                         and _match(SHA, evidence.get('content_hash')), 'verified 提案缺少真实文档版本/正文指纹回执')
                manifest = json.loads(proposal['manifest'])
                _require(isinstance(manifest, dict) and isinstance(manifest.get('records'), list)
                         and len(manifest['records']) == 1, 'verified 提案记录身份不可核，不能收结为已保存知识')
                status = manifest['records'][0].get('status')
                _require(status in ('adopted', 'candidate', 'disputed', 'superseded'), 'verified 提案知识状态无效')
                knowledge = {'proposal_id': proposal_id, 'document_id': evidence['document_id'], 'version': evidence['version'],
                             'content_hash': evidence['content_hash'], 'status': status}
                final['knowledge'] = knowledge
                final['knowledge_adopted'] = status == 'adopted'
                item['knowledge_reference'] = knowledge
            elif disposition == 'source_retained':
                _require(_match(SHA, verification.get('report_sha256')), '旧核验回执未含报告指纹；只需重新 verify，不重调模型')
                matches = [json.loads(row[0]) for row in db.execute("SELECT value FROM meta WHERE key LIKE 'source-upload:%'")
                           if json.loads(row[0]).get('document_id') == source_document_id]
                _require(len(matches) == 1, '来源文档须有现有流程唯一保存回执')
                source = matches[0]
                reference = source.get('source_document', {})
                _require(source.get('state') == 'verified' and source.get('sha256') == verification['report_sha256']
                         and reference.get('document_id') == source_document_id
                         and reference.get('sha256') == verification['report_sha256']
                         and reference.get('knowledge_base_id') == source.get('kb')
                         and isinstance(reference.get('version'), str) and bool(reference['version']),
                         '来源尚未 verified 或完整报告字节/库/版本不符')
                final['source'] = {key: reference[key] for key in ('document_id', 'knowledge_base_id', 'sha256', 'version')}
            bounded(canonical(final), 8192)
            item['final_review'] = final
            self._save(db, 'item:' + result_id, item)
        return {'final_review': final, 'model_calls': 0, 'remote_writes': 0}
