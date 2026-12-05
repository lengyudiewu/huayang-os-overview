"""Read-only workbench knowledge views, using the same current-record gates."""
from datetime import datetime, timezone
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, quote

from .credentials import CredentialError
from .flow import KnowledgeFlow
from .flow_state import redact
from .knowledge_maintenance import KnowledgeMaintenance
from .knowledge import KnowledgeError
from .locking import LockBusy
from .workbench_maintenance import InternalReadClient, ReadState


class KnowledgePage:
    def __init__(self, client, maintenance, *, organization_libraries=None):
        self.client, self.maintenance = client, maintenance
        self.organization_libraries = organization_libraries

    def scopes(self):
        status = self.client.scope_status()
        research = set(status['research_knowledge_base_ids'])
        return {'work': sorted(set(status['knowledge_base_ids']) - research),
                'research': sorted(research), 'source': status['source_knowledge_base_ids'], 'people': []}

    def _scope(self, scope):
        if scope not in ('work', 'research', 'source', 'people'):
            raise CredentialError('资料范围无效', 400)
        if scope == 'people':
            raise CredentialError('人物资料使用独立入口，此处不读取人物库', 403)
        return self.scopes()[scope]

    def _organizable(self, libraries):
        if self.organization_libraries is None:
            return libraries
        try:
            authorized = self.organization_libraries()
        except (LockBusy, OSError):
            authorized = None
        return None if authorized is None else sorted(set(libraries) & set(authorized))

    @staticmethod
    def _row(item, scope):
        reasons = item.get('blocked_reasons', [])
        eligible = item.get('eligible') if scope == 'work' else item.get('reference_eligible')
        status = item.get('status') or 'unknown'
        labels = {'withdrawn':'已退出','superseded':'已被替代','disputed':'有争议','candidate':'待核候选','reference':'研究参考','unknown':'状态未知'}
        label = ('现行可用' if scope == 'work' else '参考可用') if eligible else labels.get(status,'待核适用条件')
        if scope == 'work' and item.get('reference_eligible') and not eligible:
            label = '可参考'
        if item.get('eligibility_verified') is False:
            label = '目录条目'
        title = str(item.get('title', ''))[:300]
        # Native records prepend their stable machine identity to the human title.
        prefix = re.match(r'^\[([A-Za-z0-9_.:/-]+)\]\s+(.+)$', title)
        if prefix and scope != 'source':
            title = prefix.group(2)
        return {'id': item.get('document_id') or item.get('knowledge_id') or item.get('id'), 'title': redact(title),
                'status': status, 'status_label': label if scope != 'source' else '来源原件',
                'purpose': {'work':'工作知识','research':'研究参考','source':'来源原件'}[scope],
                'conclusion': redact(str(item.get('conclusion') or item.get('summary') or '')[:2000]),
                'conditions': item.get('applies_to', []), 'exclusions': item.get('excludes', []),
                'issues': reasons if scope == 'work' else item.get('reference_blocked_reasons', reasons),
                'eligible': eligible, 'eligibility_verified':item.get('eligibility_verified',True), 'version': item.get('version'),
                'parse_status': item.get('parse_status'), 'summary_status': item.get('summary_status')}

    def listing(self, query):
        try:
            values = parse_qs(query, keep_blank_values=True, max_num_fields=5)
            if set(values) - {'scope','query','page','library'} or any(len(v) != 1 for v in values.values()):
                raise ValueError()
            scope, keyword = values.get('scope',['work'])[0], values.get('query',[''])[0].strip()
            page_text = values.get('page',['1'])[0]
            if not page_text.isascii() or not page_text.isdecimal() or not 1 <= int(page_text) <= 100000 or len(keyword) > 200:
                raise ValueError()
            page = int(page_text)
        except ValueError:
            raise CredentialError('知识查询参数无效', 400) from None
        libraries = self._scope(scope)
        kb = values.get('library', [libraries[0] if libraries else None])[0]
        if kb is not None and kb not in libraries:
            raise CredentialError('知识库不在当前资料范围内', 403)
        result = {'scope':scope,'libraries':libraries,'knowledge_base_id':kb,'items':[],
                  'page':page,'has_more':False,'checked_at':datetime.now(timezone.utc).isoformat()}
        result['organization_allowed'] = scope in ('work', 'research') and bool(self._organizable(libraries))
        if kb is None:
            return result | {'total':0}
        if keyword and scope in ('work','research'):
            search = self.maintenance.search_current(keyword,limit=20,mode='keyword',knowledge_base_ids=[kb],
                    allow_model_cost=False,purpose='reference',document_cards=True)
            rows = search['results']
            items, seen = [], set()
            for item in rows:
                row = self._row(item, scope)
                if isinstance(item.get('full_query_match'), bool):
                    row['full_query_match'] = item['full_query_match']
                if row['id'] not in seen:
                    seen.add(row['id'])
                    items.append(row)
            # Search has a bounded native candidate window, not global pagination.
            # Keep each knowledge card's highest-ranked fragment in native order.
            return result | {'items':items, 'total':len(items),'unavailable_count':search.get('unavailable_count',0),
                             'recall_complete':search.get('recall_complete',False)}
        if scope == 'source':
            catalog = self.client.documents(kb,page=page,page_size=20,keyword=keyword)
            rows = catalog.get('documents',catalog.get('items',[]))
            total = catalog.get('total')
            more = page * 20 < total if type(total) is int else len(rows) == 20
        else:
            catalog = self.maintenance.list_records(kb,page=page,page_size=20,verify_current=False)
            rows, total, more = catalog['items'], catalog['total'], bool(catalog['next_page'])
        return result | {'items':[self._row(item,scope) for item in rows],'total':total,'has_more':more,
                         'eligibility_verified':catalog.get('eligibility_verified',False)}

    def detail(self, document_id, query):
        try:
            values = parse_qs(query, keep_blank_values=True, max_num_fields=1)
            if set(values) != {'scope'} or len(values['scope']) != 1:
                raise ValueError()
            scope = values['scope'][0]
            document_id = unquote(document_id)
            if not document_id or len(document_id) > 200 or '/' in document_id:
                raise ValueError()
        except ValueError:
            raise CredentialError('知识详情参数无效', 400) from None
        libraries = self._scope(scope)
        # Scope proof happens before any original/body read.
        try:
            native = self.client.document_info(document_id)
        except KnowledgeError as error:
            if scope != 'source' or error.http_status != 404:
                raise
            from .research_disposition import source_disposition
            proof = source_disposition(self.maintenance.flow, document_id)
            source = proof.get('source', {}) if isinstance(proof, dict) else {}
            if (not proof or proof.get('cleaned') is not True or not proof.get('current_target')
                    or source.get('document_id') != document_id
                    or source.get('knowledge_base_id') not in libraries):
                raise
            target = proof.get('target') or {}
            kind = {'knowledge':'现行知识','skill':'正式技能','code':'正式功能'}.get(target.get('kind'),'已采用成果')
            return {'id':document_id, 'title':'来源原件', 'status':'absorbed_and_cleaned',
                    'status_label':'已吸收并清理', 'purpose':'来源原件', 'sources':[],
                    'knowledge_base_id':source['knowledge_base_id'],
                    'content':'原件内容已被'+kind+'吸收，并按已确认范围清理。当前采用成果已核对。',
                    'disposition':{'cleaned':True, 'target_kind':kind}, 'read_only':True}

        if native.get('knowledge_base_id') not in libraries:
            raise CredentialError('此条目不在当前资料范围内', 403)
        if scope == 'source':
            result = self._row(native, scope)
            result.update({'content':'原件保留在来源库；解析状态：'+str(native.get('parse_status') or '未知'),
                           'sources':[], 'knowledge_base_id':native.get('knowledge_base_id'), 'original_url':'/workbench/api/knowledge/'+quote(document_id,safe='')+'/original?scope=source', 'read_only':True})
            return result
        detail = self.maintenance.record_detail(document_id, native=native)
        metadata = detail.get('metadata', {})
        item = metadata | detail
        result = self._row(item,scope)
        content = str(detail.get('content',''))
        _, marked, tail = content.partition('\n\n状态：')
        if marked:
            content = tail.partition('\n\n')[2].partition('\n\n## 依据\n')[0].strip()
        result['conclusion'] = redact(content.partition('\n\n')[0][:2000])
        result.update({'content':redact(content[:131072]),
                       'sources': self._sources(metadata.get('source_documents',metadata.get('sources',[]))), 'read_only':True})
        return result

    def _sources(self, rows):
        if not isinstance(rows, list):
            return []
        sources = []
        allowed = set(self.scopes()['source'])
        for row in rows[:30]:
            if not isinstance(row, dict):
                sources.append(redact(str(row)[:300]))
                continue
            title = redact(str(row.get('title') or '来源原件')[:300])
            document = row.get('document_id')
            kb = row.get('knowledge_base_id')
            # The actual open performs a fresh native scope check; never accept
            # a browser or metadata URL as authorization to fetch an original.
            if isinstance(document, str) and 0 < len(document) <= 200 and '/' not in document and kb in allowed:
                sources.append({'title':title, 'document_id':document,
                                'knowledge_base_id':kb})
            else:
                sources.append({'title':title, 'available':False})
        return sources

    def original(self, document_id, query):
        try:
            values = parse_qs(query, keep_blank_values=True, max_num_fields=1)
        except ValueError:
            raise CredentialError('原件查询参数无效', 400) from None
        if values != {'scope':['source']}:
            raise CredentialError('仅来源原件允许下载', 403)
        # Reuse the detail scope proof before fetching any original bytes.
        detail = self.detail(document_id, query)
        if detail.get('purpose') != '来源原件':
            raise CredentialError('仅来源原件允许下载', 403)
        if detail.get('disposition', {}).get('cleaned') is True:
            raise CredentialError('原件已吸收并清理，请查看当前采用成果', 410)
        document_id = unquote(document_id)
        raw, receipt = self.client._original_bytes(document_id)
        if receipt.get('knowledge_base_id') != detail['knowledge_base_id']:
            raise CredentialError('原件不在当前来源范围内', 403)
        return raw, {'title':detail.get('title') or '来源原件',
                     'knowledge_base_id':receipt.get('knowledge_base_id'),
                     'updated_at':receipt.get('updated_at')}

    def organize_options(self, payload):
        if (not isinstance(payload, dict) or set(payload) not in ({'scope'}, {'scope','reassess_scope'})
                or payload.get('scope') not in ('work','research')):
            raise CredentialError('请选择工作知识或研究参考进行整理', 400)
        reassess = payload.get('reassess_scope')
        if 'reassess_scope' in payload and (not isinstance(reassess, dict)
                or set(reassess) != {'cycle_id','group_id'}
                or any(not isinstance(value, str) or len(value) != 32
                       or any(char not in '0123456789abcdef' for char in value) for value in reassess.values())):
            raise CredentialError('范围重审须指定原整理周期和组标识', 400)
        libraries = self._scope(payload['scope'])
        if not libraries:
            raise CredentialError('当前资料范围尚未配置', 409)
        libraries = self._organizable(libraries)
        if libraries is None:
            raise CredentialError('整理策略暂不可用，请稍后重试', 503)
        if not libraries:
            raise CredentialError('当前资料范围未获整理授权', 409)
        return {'scope':payload['scope'],'knowledge_base_ids':libraries,'limit':3} | (
            {'reassess_scope':dict(reassess)} if 'reassess_scope' in payload else {})


def knowledge_factory(config_path, state_directory, vault, auth_url, *, public_base_url,
                      configure_flow=None, organization_libraries=lambda: None):
    """Load current scope configuration for each call, never browser-supplied URLs."""
    def create():
        path = Path(config_path)
        if path.stat().st_size > 32768:
            raise ValueError('knowledge configuration too large')
        config = json.loads(path.read_text(encoding='utf-8-sig'))
        config['base_url'] = public_base_url
        client = InternalReadClient(config,vault,auth_url)
        flow = KnowledgeFlow(ReadState(state_directory, verify_service_on_read=True),client,read_only=True)
        if configure_flow is not None:
            configure_flow(flow)
        return KnowledgePage(client, KnowledgeMaintenance(flow), organization_libraries=organization_libraries)
    return create
