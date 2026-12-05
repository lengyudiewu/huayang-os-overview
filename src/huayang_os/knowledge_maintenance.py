"""On-demand read-only maintenance preview; corrections keep the existing flow.

No semantic merge, deletion, promotion, source download or model invocation.
Directory consistency is observed before/after, not a native transaction.
"""
from collections import defaultdict, OrderedDict
from unicodedata import normalize
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
import threading
import time

from .flow_state import FlowError, canonical, fingerprint, redact
from .knowledge import KnowledgeError
from .locking import LockBusy
from .knowledge_tags import tag_key
from .records import record_identity, record_metadata, STATUSES
from .source_archive import source_documents


class KnowledgeMaintenance:
    MAX_ITEMS = 2000
    MAX_DOCUMENT_BYTES = 262144
    MAX_TOTAL_BYTES = 4 * 1024 * 1024
    MAX_SOURCE_REFS = 200
    _view_cache = OrderedDict()
    _view_cache_lock = threading.Lock()

    def __init__(self, flow):
        self.flow = flow

    def _catalog(self, kb):
        rows = self.flow.catalog(kb)
        if not isinstance(rows, list) or len(rows) > self.MAX_ITEMS:
            raise FlowError('整理目录超出2000条有界全量范围，停止而不截断')
        return rows

    def _source_issues(self, refs, kb):
        try:
            refs = source_documents(refs)
        except KnowledgeError:
            return ['source_invalid']
        issues = []
        allowed = getattr(self.flow.client, 'source_kb_ids', frozenset()) or {kb}
        for ref in refs:
            if not ref.get('version'):
                issues.append('source_version_missing')
                continue
            try:
                info = self.flow.client.document_info(ref['document_id'])
            except KnowledgeError:
                issues.append('source_unverified')
                continue
            if (ref['knowledge_base_id'] not in allowed or info.get('knowledge_base_id') != ref['knowledge_base_id']
                    or info.get('type') != 'file' or info.get('parse_status') != 'completed'
                    or info.get('updated_at') != ref['version']):
                issues.append('source_invalid')
        return sorted(set(issues))

    @staticmethod
    def _safe(value, maximum):
        if not isinstance(value, str) or len(value) > maximum:
            raise FlowError('整理预览的简短字段无效或超限')
        return redact(value)

    @staticmethod
    def _time(value):
        if not isinstance(value, str) or not value or len(value) > 200:
            raise FlowError('整理预览版本无效')
        match = re.fullmatch(r'(\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?([Zz]|[+-]\d\d:\d\d)', value)
        if not match:
            return None  # Opaque version tokens still require exact equality.
        base, fraction, offset = match.groups()
        try:
            moment = datetime.fromisoformat(base.upper() + ('+00:00' if offset.upper() == 'Z' else offset))
            return moment.astimezone(timezone.utc), (fraction or '').ljust(9, '0'), fraction is not None
        except ValueError:
            raise FlowError('整理预览时间版本无效') from None

    @classmethod
    def _same_version(cls, left, right, *, catalog=False):
        first, second = cls._time(left), cls._time(right)
        if first is None or second is None:
            return left == right
        # Native list_documents omits fractions. Only that discovery snapshot
        # may compare at second precision; exact REST versions retain all digits.
        return first[0] == second[0] and (catalog and not first[2] or first[1] == second[1])

    @classmethod
    def _version_key(cls, value):
        parsed = cls._time(value)
        return [parsed[0].isoformat(), parsed[1]] if parsed else value

    @classmethod
    def _catalog_key(cls, rows):
        return canonical([{**row, 'updated_at': cls._version_key(row['updated_at'])} for row in rows])

    def _native_snapshot(self, native, kb):
        assigned = self.flow.tags._rows(native.get('tags'), kb)
        return canonical({**{key: native.get(key) for key in ('knowledge_base_id', 'title', 'type', 'parse_status')},
                          'updated_at': self._version_key(native.get('updated_at')),
                          'tags': sorted(assigned, key=lambda tag: tag['id'])})

    def preview(self, kb):
        client = self.flow.client
        client._kb(kb)
        if kb in getattr(client, 'source_kb_ids', ()):
            raise FlowError('来源资料库不属于正式知识整理范围')
        catalog = self._catalog(kb)
        catalog_snapshot = self._catalog_key(catalog)
        tags = self.flow.tags.list(kb)
        tag_snapshot = sorted(tags, key=lambda row: row['id'])
        tag_ids = {row['id'] for row in tags}
        aliases = defaultdict(list)
        for tag in tags:
            aliases[tag_key(tag['name'])].append(tag)
        alias_candidates = [{'canonical': self._safe(key, 200),
                             'ids': [tag['id'] for tag in rows],
                             'names': [self._safe(tag['name'], 200) for tag in rows]}
                            for key, rows in sorted(aliases.items()) if len(rows) > 1]
        items, identity_groups, title_groups = [], defaultdict(list), defaultdict(list)
        total_bytes = source_refs = 0
        native_snapshots = {}
        for row in catalog:
            identifier = row['id']
            native = client._document_metadata(identifier)
            original = client.read_original(identifier)
            if (native.get('knowledge_base_id') != kb or original.get('knowledge_base_id') != kb
                    or not self._same_version(row['updated_at'], native.get('updated_at'), catalog=True)
                    or not self._same_version(native.get('updated_at'), original.get('updated_at'))):
                raise FlowError('整理期间原文范围或版本变化，停止整份预览')
            version = original['updated_at']
            native_snapshots[identifier] = self._native_snapshot(native, kb)
            content = original.get('content')
            if not isinstance(content, str):
                raise FlowError('整理原文未完整返回，停止预览')
            raw_size = len(content.encode('utf8'))
            total_bytes += raw_size
            if raw_size > self.MAX_DOCUMENT_BYTES or total_bytes > self.MAX_TOTAL_BYTES:
                raise FlowError('整理原文超出本轮字节预算，停止预览')
            assigned = self.flow.tags._rows(native.get('tags'), kb)
            issues = []
            if not assigned:
                issues.append('missing_tags')
            if any(tag['id'] not in tag_ids for tag in assigned):
                issues.append('unregistered_tags')
            if any(len(aliases[tag_key(tag['name'])]) > 1 for tag in assigned):
                issues.append('normalized_tag_alias_review')
            metadata = {}
            try:
                identity = record_identity(content)
                metadata = record_metadata(content)
                if not isinstance(metadata, dict):
                    raise ValueError
                identity_groups[identity].append(len(items))
            except (KnowledgeError, ValueError, IndexError, TypeError):
                issues.append('unstructured_record_review')
            sources = metadata.get('sources', [])
            refs = metadata.get('source_documents', [])
            if not isinstance(sources, list) or any(not isinstance(source, str) for source in sources):
                sources = []
                issues.append('metadata_invalid')
            if not sources and not refs:
                issues.append('missing_sources')
            if not isinstance(refs, list):
                refs = []
                issues.append('source_invalid')
            source_refs += len(refs)
            if source_refs > self.MAX_SOURCE_REFS:
                raise FlowError('整理来源引用超出本轮预算，停止预览')
            issues.extend(self._source_issues(refs, kb))
            status = metadata.get('status', 'unstructured')
            if status not in STATUSES:
                status = 'unstructured'
            if status not in ('adopted', 'reference'):
                issues.append('not_adopted')
            if native.get('parse_status') != 'completed':
                issues.append('processing_incomplete')
            # A legacy ref with no version makes resolve download source bytes.
            # Classify it for review here rather than bypass the byte budget.
            blocked = {'unstructured_record_review', 'missing_sources', 'metadata_invalid',
                       'source_invalid', 'source_unverified', 'source_version_missing'}
            resolved = None
            if not blocked.intersection(issues):
                try:
                    resolved = self.flow.resolve(identifier)
                except (FlowError, KnowledgeError):
                    raise FlowError('原文或来源未完整核验，停止整份整理预览') from None
                if not self._same_version(resolved['version'], version) or resolved['content_hash'] != fingerprint(content):
                    raise FlowError('整理期间原文内容变化，停止整份预览')
                if not resolved['eligible'] and status == 'adopted':
                    issues.append('adoption_blocked_review')
            title = self._safe(native.get('title'), 200)
            title_groups[tag_key(title)].append(len(items))
            items.append({'id': identifier, 'title': title, 'version': version, 'status': status,
                          'tags': [self._safe(tag['name'], 200) for tag in assigned],
                          'source_count': len(refs) if refs else len(sources), 'issues': sorted(set(issues)),
                          'eligible': bool(resolved and resolved['eligible']),
                          'reference_eligible': bool(resolved and resolved.get('reference_eligible'))})
        for indexes in identity_groups.values():
            if len(indexes) > 1:
                for index in indexes:
                    items[index]['issues'].append('duplicate_identity')
        for indexes in title_groups.values():
            if len(indexes) > 1:
                for index in indexes:
                    items[index]['issues'].append('normalized_title_duplicate_review')
        if (self._catalog_key(self._catalog(kb)) != catalog_snapshot
                or canonical(sorted(self.flow.tags.list(kb), key=lambda tag: tag['id'])) != canonical(tag_snapshot)):
            raise FlowError('整理期间目录或标签发生变化，停止整份预览')
        # The catalog cannot reveal a same-second edit. Recheck every precise
        # native version and assigned tags, including tag edits without a bump.
        for item in items:
            if self._native_snapshot(client._document_metadata(item['id']), kb) != native_snapshots[item['id']]:
                raise FlowError('整理期间精确版本或分配标签发生变化，停止整份预览')
        for item in items:
            item['issues'] = sorted(set(item['issues']))
        return {'knowledge_base_id': kb, 'complete': True, 'read_only': True, 'items': items,
                'coverage': {'catalog_total': len(catalog), 'examined': len(items), 'max_items': self.MAX_ITEMS,
                             'original_bytes': total_bytes, 'max_original_bytes': self.MAX_TOTAL_BYTES},
                'tag_alias_candidates': alias_candidates,
                'catalog_hash': fingerprint(canonical(catalog)),
                'instruction': '同名和标签别名只供逐条语义复核；更正沿discover/propose/commit更新原ID，不自动删除、合并或改正文。'}

    def record_detail(self, document_id, *, native=None):
        """The UI shares the adoption consumer, including coordinator withdrawals."""
        if native is None:
            native = self.flow.client.document_info(document_id)
        if native.get('knowledge_base_id') not in self.flow.client.kb_ids:
            raise FlowError('此详情入口只读取已允许工作或研究知识；原件请显式打开来源入口')
        # Shared resolve checks exact equality; validate the version token once.
        self._time(native.get('updated_at'))
        resolved = self.flow._resolve_current(document_id, native, require_same_library=True)
        return self._record_view(native, resolved)

    def _record_view(self, native, resolved):
        result = {**resolved, 'knowledge_base_id': native['knowledge_base_id'],
                'title': self._safe(native.get('title') or resolved['metadata'].get('title', resolved['document_id']), 200),
                'status': resolved['metadata']['status'], 'native': native,
                'read_only': True, 'adoption_is_automatic': False}
        self._cache_view(result)
        return result

    def _view_key(self, document_id, version):
        return (str(self.flow.state.directory), getattr(self.flow.client,'base',''), document_id, version)

    def _cache_view(self, detail):
        # Cache only version-bound presentation fields. Eligibility can change
        # through local governance without a native version change.
        meta = detail['metadata']
        view = {key:meta.get(key) for key in ('project','record_id','kind','tags','applies_to','excludes','limitations')}
        view.update(title=detail['title'],status=detail['status'],conclusion=self._conclusion(detail['content']))
        if len(canonical(view).encode('utf8')) > 8192:
            return
        with self._view_cache_lock:
            key = self._view_key(detail['document_id'],detail['version'])
            self._view_cache[key] = (time.monotonic(),view)
            self._view_cache.move_to_end(key)
            while len(self._view_cache)>128:
                self._view_cache.popitem(last=False)

    def _cached_view(self, document_id, version):
        with self._view_cache_lock:
            entry = self._view_cache.get(self._view_key(document_id,version))
            return dict(entry[1]) if entry and time.monotonic()-entry[0]<60 else {}

    @staticmethod
    def _conclusion(content):
        # A deterministic preview of rendered body, never a model conclusion or
        # an independent source of applicability/adoption truth.
        _, found, tail = content.partition('\n\n状态：')
        if not found:
            return ''
        body = tail.partition('\n\n')[2].partition('\n\n## 依据\n')[0]
        paragraph = body.strip().partition('\n\n')[0]
        return redact(paragraph[:500])

    def list_records(self, kb, *, page=1, page_size=20, keyword='', verify_current=True):
        """A bounded metadata page; full source text is never returned in listings."""
        client = self.flow.client
        client._kb(kb)
        if kb not in client.kb_ids:
            raise FlowError('来源原件须显式使用来源目录，不混入工作知识列表')
        if (type(page) is not int or page < 1 or type(page_size) is not int or not 1 <= page_size <= 100
                or not isinstance(keyword, str) or len(keyword) > 200 or type(verify_current) is not bool):
            raise FlowError('知识列表分页或关键词无效')
        if not verify_current:
            if keyword:
                catalog = self._catalog(kb)
                selected = [row for row in catalog if keyword.casefold() in (row.get('title') or '').casefold()]
                rows,total = selected[(page-1)*page_size:page*page_size],len(selected)
            else:
                reader = getattr(client,'catalog_documents',None) or client.documents
                listing = reader(kb,page=page,page_size=page_size)
                rows,total = listing['documents'],listing['total']
            if type(total) is not int or not 0<=total<=self.MAX_ITEMS or len(rows)>page_size:
                raise FlowError('知识目录分页总数无效')
            items=[];seen=set()
            for row in rows:
                if (not isinstance(row,dict) or row.get('knowledge_base_id',kb)!=kb
                        or not isinstance(row.get('id'),str) or row['id'] in seen
                        or not isinstance(row.get('updated_at'),str) or not row['updated_at']):
                    raise FlowError('知识目录返回越界或无效条目')
                seen.add(row['id'])
                view=self._cached_view(row['id'],row['updated_at'])
                items.append({**view,'id':row['id'],'document_id':row['id'],'knowledge_base_id':kb,
                    'title':self._safe(row.get('title') or row['id'],200),'version':row['updated_at'],
                    'status':view.get('status','unknown'),'eligible':None,'reference_eligible':None,
                    'eligibility_verified':False,'blocked_reasons':[],'reference_blocked_reasons':[],
                    'conclusion_is_excerpt':True,'parse_status':row.get('parse_status'),
                    'summary_status':row.get('summary_status')})
            return {'knowledge_base_id':kb,'items':items,'total':total,'catalog_total':total,
                'page':page,'page_size':page_size,'read_only':True,'eligibility_verified':False,
                'next_page':page+1 if page*page_size<total else None}
        catalog = self._catalog(kb)
        selected = [row for row in catalog if keyword.casefold() in (row.get('title') or '').casefold()]
        items = []
        page_rows=selected[(page - 1) * page_size:page * page_size]
        details=[];read_bytes=0
        with ThreadPoolExecutor(max_workers=min(4,max(1,len(page_rows)))) as pool:
            for offset in range(0,len(page_rows),4):
                batch=list(pool.map(lambda row:self.record_detail(row['id']),page_rows[offset:offset+4]))
                read_bytes+=sum(len(detail['content'].encode('utf8')) for detail in batch)
                if read_bytes>self.MAX_TOTAL_BYTES:
                    raise FlowError('知识列表超出本轮读取预算，请缩小页')
                details.extend(batch)
        for row,detail in zip(page_rows,details):
            if not self._same_version(row['updated_at'], detail['version'], catalog=True):
                raise FlowError('知识列表读取期间版本变化')
            meta = detail['metadata']
            items.append({key: detail[key] for key in ('document_id', 'knowledge_base_id', 'title', 'status',
                          'version', 'eligible', 'reference_eligible', 'blocked_reasons', 'reference_blocked_reasons')}
                         | {'id': row['id'], 'project': meta['project'], 'record_id': meta['record_id'],
                            'kind': meta.get('kind'), 'tags': meta.get('tags', []),
                            'applies_to': meta.get('applies_to', []), 'excludes': meta.get('excludes', []),
                            'limitations': meta.get('limitations', []),
                            'conclusion': self._conclusion(detail['content']), 'conclusion_is_excerpt': True,
                            'purpose': 'reference' if detail['status'] == 'reference' else 'adoption' if detail['eligible'] else 'review',
                            'parse_status': detail['native'].get('parse_status'),
                            'summary_status': detail['native'].get('summary_status')})
        return {'knowledge_base_id': kb, 'items': items, 'total': len(selected), 'catalog_total': len(catalog),
                'page': page, 'page_size': page_size, 'read_only': True,
                'next_page': page + 1 if page * page_size < len(selected) else None}

    def search_current(self, query, *, limit=10, mode='keyword', knowledge_base_ids=None,
                       allow_model_cost=False, purpose='adoption', document_cards=False):
        """Filter current originals, with an explicit bounded recall limitation.

        Purpose filtering does not verify two-arm evidence or relative effects.
        """
        if purpose not in ('adoption', 'reference') or type(limit) is not int or not 1 <= limit <= 30:
            raise FlowError('检索用途须为adoption/reference，结果数量须为1–30')
        client = self.flow.client
        if purpose == 'reference' and not knowledge_base_ids:
            raise FlowError('研究参考检索须明确选择知识库范围')
        candidates = client.search(query, mode=mode, limit=30, knowledge_base_ids=knowledge_base_ids,
                                   allow_model_cost=allow_model_cost)
        from .retrieval_reliability import validate_search_results
        scope = knowledge_base_ids or getattr(client, 'default_search_kb_ids', client.kb_ids)
        candidates = validate_search_results(candidates, scope, limit=30)
        originals, checked, unavailable = {}, {}, set()
        total_bytes = 0
        first_error = None
        for row in candidates['results']:
            document = row['knowledge_id']
            if document in originals or document in checked or document in unavailable:
                continue
            try:
                if document_cards:
                    native = client.document_info(document)
                    if native['knowledge_base_id'] != row['knowledge_base_id'] or native['knowledge_base_id'] not in client.kb_ids:
                        raise FlowError('检索候选与当前正文范围不一致')
                    self._time(native.get('updated_at'))
                    detail = self.flow._read_current_original(document, native, require_same_library=True)
                    originals[document] = native, detail
                else:
                    detail = checked[document] = self.record_detail(document)
            except (FlowError, KnowledgeError, LockBusy) as error:
                if not document_cards:
                    raise
                unavailable.add(document)
                first_error = first_error or error
                continue
            total_bytes += len(detail['content'].encode('utf8'))
            if total_bytes > self.MAX_TOTAL_BYTES:
                raise FlowError('现行知识检索超出本轮原文核对预算')
        if not originals and not checked and first_error is not None:
            raise first_error
        if originals:
            with self.flow.state.db() as db:
                for document,(native,detail) in originals.items():
                    checked[document] = self.flow._check_current_status(db,native,detail)
            checked = {doc:self._record_view(originals[doc][0],detail) for doc,detail in checked.items()}
        results, filtered, shown = [], 0, set()
        phrase = normalize('NFKC', query.strip()).casefold() if document_cards else ''
        for row in candidates['results']:
            document = row['knowledge_id']
            if document in unavailable or (document_cards and document in shown):
                continue
            detail = checked[document]
            if detail['knowledge_base_id'] != row['knowledge_base_id']:
                raise FlowError('检索候选与当前正文范围不一致')
            if not detail['eligible' if purpose == 'adoption' else 'reference_eligible']:
                filtered += 1
                continue
            shown.add(document)
            results.append({**row, 'title': detail.get('title') or row.get('title', ''), 'status': detail['status'], 'version': detail['version'],
                            'eligible': detail['eligible'], 'reference_eligible': detail['reference_eligible'],
                            'requires_applicability_assessment': True, 'candidates_only': True,
                            'requires_relative_comparison_check': True,
                            'snippet_version_verified': False, 'content_hash': detail['content_hash']})
            if document_cards:
                title = normalize('NFKC', results[-1]['title']).casefold()
                body = normalize('NFKC', detail['content']).casefold()
                results[-1]['full_query_match'] = phrase in title or phrase in body
        if document_cards:
            results.sort(key=lambda item: not item['full_query_match'])
        return {'results': results[:limit], 'count': min(len(results), limit), 'scanned': len(candidates['results']),
                'unavailable_count': len(unavailable),
                'filtered': filtered, 'recall_complete': False, 'native_limit': 30, 'purpose': purpose,
                'native_count': candidates.get('native_count', len(candidates['results'])),
                'native_truncated': candidates.get('native_truncated', False),
                'result_limited': len(results) > limit,
                'knowledge_base_ids': sorted(scope), 'requires_applicability_assessment': True,
                'requires_relative_comparison_check': True,
                'relative_comparison_note': '涉及相对效应结论时，须另核比较两臂的证据、条件与测量口径；'
                                            '同源候选的多个命中本身不构成比较证据，'
                                            '用途筛选不表示相对效应已量化或验证。',
                'coverage_note': '最多核对按分数排序的30个候选；native_count为原生本次返回数量，'
                                 'native_truncated表示核对前限量，result_limited表示用途筛选后限量；'
                                 'MCP未提供截取前数量时只计已返回候选。无分页召回，不将筛后结果或空结果视为全库结论。',
                'retrieval_status': 'candidates' if results else 'no_current_candidates'}
