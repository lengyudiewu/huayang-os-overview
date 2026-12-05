"""Bounded native tag operations; semantic classification remains with the Agent."""
import json
import unicodedata

from .knowledge import KnowledgeError, WriteNotSent, identifier


def tag_key(name):
    return ' '.join(unicodedata.normalize('NFKC', name).split()).casefold()


def tag_names(names):
    if not isinstance(names, list) or not 1 <= len(names) <= 3:
        raise KnowledgeError('每条知识须选 1–3 个已有或必要的新主题标签')
    if any(not isinstance(x, str) or not x.strip() or len(x) > 40 or
           any(ord(c) < 32 for c in x) for x in names):
        raise KnowledgeError('标签须为 1–40 字的非空单行名称')
    cleaned = [' '.join(unicodedata.normalize('NFKC', x).split()) for x in names]
    if len({tag_key(x) for x in cleaned}) != len(cleaned):
        raise KnowledgeError('标签重复；请复用同一名称')
    return cleaned


class KnowledgeTags:
    def __init__(self, client):
        self.client = client

    def _rows(self, rows, kb):
        if rows is None:
            return []
        if not isinstance(rows, list):
            raise KnowledgeError('标签列表格式无效')
        clean = []
        for row in rows:
            if not isinstance(row, dict) or row.get('knowledge_base_id') != kb:
                raise KnowledgeError('标签不属于当前知识库')
            identifier(row.get('id'))
            if not isinstance(row.get('name'), str) or not tag_key(row['name']):
                raise KnowledgeError('原生标签名称无效')
            clean.append({'id': row['id'], 'name': row['name'], 'knowledge_base_id': kb})
        if len({x['id'] for x in clean}) != len(clean):
            raise KnowledgeError('标签列表含重复标识')
        return clean

    def list(self, kb):
        self.client._kb(kb)
        result, seen, total = [], set(), None
        for page in range(1, 21):
            raw, _ = self.client._request(self.client.base + f'/api/v1/knowledge-bases/{kb}/tags?page={page}&page_size=100')
            try:
                data = json.loads(raw)
                if data.get('success') is not True:
                    raise ValueError
                value = data['data']
                count = value['total']
                if type(count) is not int or not 0 <= count <= 2000 or (total is not None and total != count):
                    raise ValueError
                total = count
                rows = self._rows(value['data'], kb)
            except (ValueError, KeyError, TypeError):
                raise KnowledgeError('标签目录变化或未完整返回') from None
            for row in rows:
                if row['id'] in seen:
                    raise KnowledgeError('标签分页重复，停止新增')
                seen.add(row['id'])
                result.append(row)
            if len(result) == total:
                return result
            if not rows or len(result) > total:
                break
        raise KnowledgeError('标签目录未核齐，停止新增')

    @staticmethod
    def _match(rows, name):
        matches = [x for x in rows if tag_key(x['name']) == tag_key(name)]
        if len(matches) > 1:
            raise KnowledgeError('已有同名标签存在歧义，请先整理')
        return matches[0] if matches else None

    def _document(self, kb, document, expected_version=None):
        self.client._kb(kb)
        data = self.client._document_metadata(document)
        if data['knowledge_base_id'] != kb:
            raise KnowledgeError('文档不属于目标知识库')
        if expected_version is not None and data.get('updated_at') != expected_version:
            raise KnowledgeError('文档版本变化，停止标签核对或写入')
        return self._rows(data.get('tags'), kb)

    def check(self, kb, document, names, *, intent=None, expected_version=None):
        names = tag_names(names)
        rows = self._document(kb, document, expected_version)
        missing = [name for name in names if not self._match(rows, name)]
        intent_confirmed = True
        if intent:
            if intent.get('operation') == 'assign':
                intent_confirmed = set(intent['ids']) <= {x['id'] for x in rows}
            elif intent.get('operation') == 'create':
                intent_confirmed = self._match(self.list(kb), intent['name']) is not None
            else:
                raise KnowledgeError('标签写入回执无效')
        return {'verified': not missing and intent_confirmed, 'missing': missing,
                'intent_confirmed': intent_confirmed, 'tags': rows}

    def _write(self, url, body, method):
        raw, _ = self.client._request(url, body=body, method=method, mutation=True, tag_write=True)
        try:
            if json.loads(raw).get('success') is not True:
                raise ValueError
        except (ValueError, AttributeError):
            raise KnowledgeError('标签写入结果未核实，先只读核对') from None

    def sync(self, kb, document, names, *, expected_version, intent, checkpoint):
        """Caller serializes writers and persists intent BEFORE each native write.

        Preserve existing labels. Unknown requests can only advance when their
        effect is read back; an absent tag is not proof that a request failed.
        """
        names = tag_names(names)
        self.client._write_guard()
        self._document(kb, document, expected_version)
        catalog = self.list(kb)
        if intent:
            if intent.get('operation') == 'create':
                known = self._match(catalog, intent['name']) is not None
            elif intent.get('operation') == 'assign':
                actual = {x['id'] for x in self._document(kb, document, expected_version)}
                known = set(intent['ids']) <= actual
            else:
                raise KnowledgeError('标签写入回执无效')
            if not known:
                raise KnowledgeError('上次标签写入结果仍未明，未重新发送')
            checkpoint(None)

        wanted = []
        for name in names:
            tag = self._match(catalog, name)
            if tag is None:
                self._document(kb, document, expected_version)
                checkpoint({'operation': 'create', 'name': name})
                write_error = None
                try:
                    self._write(self.client.base + f'/api/v1/knowledge-bases/{kb}/tags', {'name': name}, 'POST')
                except WriteNotSent:
                    checkpoint(None)
                    raise
                except KnowledgeError as exc:
                    write_error = str(exc)  # Read back once; never replay an uncertain creation.
                catalog = self.list(kb)
                tag = self._match(catalog, name)
                if tag is None:
                    raise KnowledgeError((write_error + '；' if write_error else '') + '新标签尚未核实，保留写入意图，未重发')
                checkpoint(None)
            wanted.append(tag['id'])

        actual = self._document(kb, document, expected_version)
        existing = {x['id'] for x in actual}
        if not set(wanted) <= existing:
            target = sorted(existing | set(wanted))
            checkpoint({'operation': 'assign', 'ids': target})
            write_error = None
            try:
                self._write(self.client.base + '/api/v1/knowledge/tags',
                            {'kb_id': kb, 'updates': {document: target}}, 'PUT')
            except WriteNotSent:
                checkpoint(None)
                raise
            except KnowledgeError as exc:
                write_error = str(exc)
            after = self._document(kb, document, expected_version)
            if not set(target) <= {x['id'] for x in after}:
                raise KnowledgeError((write_error + '；' if write_error else '') + '文档标签尚未核实，保留写入意图，未重发')
            checkpoint(None)
        return self.check(kb, document, names, expected_version=expected_version)
