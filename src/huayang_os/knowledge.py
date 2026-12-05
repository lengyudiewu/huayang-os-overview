"""Small client for the pinned WeKnora native MCP and original-file API.

No server, index, model routing or cached credentials live here. The current
profile uses an explicit service origin and explicitly enabled Markdown mutations.
Native endpoint/API scopes remain
the authority; the explicit local KB list also detects configuration drift.
"""

import hashlib
import http.client
import ipaddress
import json
import sqlite3
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
from uuid import UUID, uuid4

from .knowledge_scopes import KnowledgeScopes, SCOPE_FIELDS
from .locking import is_sqlite_busy


class KnowledgeError(Exception):
    """Safe failure metadata; retryable is diagnostic, never replay permission."""
    def __init__(self, message, *, category='unknown', phase='request', http_status=None,
                 retryable=False, code=None):
        super().__init__(message)
        self.category=category
        self.phase=phase
        self.http_status=http_status
        self.retryable=retryable
        self.code=code

    def failure(self):
        # Do not serialize exception text, request headers, URLs, or response bodies.
        return {'category':self.category,'phase':self.phase,'http_status':self.http_status,
                'retryable':self.retryable,'code':self.code}


class WriteNotSent(KnowledgeError):
    """Controlled failure before dispatching this mutation, never a network verdict."""

    PHASES = frozenset(("preflight", "request_preparation"))

    def __init__(self, phase, message=None):
        if phase not in self.PHASES:
            raise ValueError("Invalid pre-dispatch phase")
        self.phase = phase
        super().__init__(message or "本次写请求未进入发送入口；未自动重试，原回执及保全文件保留",phase=phase)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def identifier(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
    except (ValueError, AttributeError):
        raise KnowledgeError("请使用原生接口返回的 UUID 标识") from None
    return value


class KnowledgeClient:
    """JSON-response, stateless Streamable HTTP profile of WeKnora v0.8.2."""

    TOOLS = frozenset(("list_knowledge_bases", "list_documents", "search_knowledge", "read_document"))
    WRITE_TOOLS = frozenset(("add_document", "update_document", "delete_document"))
    WIKI_TOOLS = frozenset(('wiki_search','wiki_read_page','wiki_index'))
    # Native hybrid search can aggregate more hits than match_count requests.
    # Bound validation work to 300 rows per library, independently of the
    # caller's result limit and the existing 6 MiB HTTP response limit.
    MAX_REST_SEARCH_CANDIDATES = 300

    def __init__(self, config, vault):
        expected = {"base_url", "mcp_endpoint_id", "mcp_credential_id", "api_credential_id", "knowledge_base_ids"}
        if not isinstance(config, dict) or set(config) - ({"write_enabled", "tag_credential_id", "source_knowledge_base_ids", "wiki_enabled"} | SCOPE_FIELDS) != expected:
            raise KnowledgeError("知识接口配置字段不完整或含未知字段")
        self.write_enabled = config.get("write_enabled", False)
        if type(self.write_enabled) is not bool:
            raise KnowledgeError("write_enabled 必须明确为 true 或 false")
        self.enabled_tools = self.TOOLS | self.WRITE_TOOLS if self.write_enabled else self.TOOLS
        self.wiki_enabled=config.get('wiki_enabled',False)
        if type(self.wiki_enabled) is not bool:
            raise KnowledgeError('wiki_enabled须为布尔值')
        if self.wiki_enabled:
            self.enabled_tools=self.enabled_tools | self.WIKI_TOOLS
        try:
            url = urllib.parse.urlsplit(config["base_url"])
            local = url.hostname == "localhost"
            if not local:
                try:
                    local = ipaddress.ip_address(url.hostname or "").is_loopback
                except ValueError:
                    local = False
            valid = (bool(url.hostname) and url.scheme in ("http", "https")
                     and (url.scheme == "https" or (local and url.port != 0))
                     and not (url.username or url.password or url.query or url.fragment)
                     and url.path in ("", "/"))
            url.port  # Validate malformed and out-of-range ports before storing the origin.
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise KnowledgeError("知识接口须为明确的回环 HTTP 地址（可省略默认80端口）或 HTTPS 地址，不能含凭据、路径或查询")
        self.scopes = KnowledgeScopes.from_config(config)
        self.kb_ids, self.source_kb_ids = self.scopes.knowledge, self.scopes.sources
        self.default_search_kb_ids, self.mcp_kb_ids = self.scopes.default_search, self.scopes.mcp
        self.research_kb_ids = self.scopes.research
        self.base = config["base_url"].rstrip("/")
        self.mcp_url = self.base + "/mcp/" + identifier(config["mcp_endpoint_id"])
        self.mcp_credential = config["mcp_credential_id"]
        self.api_credential = config["api_credential_id"]
        self.tag_credential = config.get("tag_credential_id")
        if "tag_credential_id" in config and (not isinstance(self.tag_credential,str)
                or not 1 <= len(self.tag_credential) <= 80
                or any(not (c.isascii() and (c.isalnum() or c in '_-')) for c in self.tag_credential)):
            raise KnowledgeError("tag_credential_id 须为凭证中心的公开引用 ID")
        self.vault = vault
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self.request_id = 0
        self.protocol = None

    def _request(self, url, *, mcp=False, body=None, max_bytes=6 * 1024 * 1024, mutation=False, method=None, tag_write=False, content_type=None):
        try:
            if tag_write and (mcp or not mutation or not self.tag_credential):
                raise KnowledgeError("标签写入须配置限定知识库的独立 ingest 凭证引用")
            reference = self.tag_credential if tag_write else self.mcp_credential if mcp else self.api_credential
            secret = self.vault.api_secret(reference, actor="knowledge-ingest" if mutation else "knowledge-reader")
            headers = {"Accept": "application/json, text/event-stream" if mcp else "application/json"}
            headers["Authorization" if mcp else "X-API-Key"] = "Bearer " + secret if mcp else secret
            if self.protocol and mcp:
                headers["MCP-Protocol-Version"] = self.protocol
            if content_type and (not mutation or mcp or not tag_write or not isinstance(body,bytes)):
                raise KnowledgeError("文件写入仅接受明确的 ingest 请求")
            data = body if content_type else None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            if data is not None:
                headers["Content-Type"] = content_type or "application/json"
            request = urllib.request.Request(url, data=data, headers=headers, method=method)
        except sqlite3.OperationalError as error:
            if mutation:
                raise WriteNotSent("request_preparation") from None
            raise KnowledgeError("暂时无法从本地凭证库读取知识服务凭证",
                                 category="credential_read_failed", phase="preflight",
                                 retryable=is_sqlite_busy(error)) from None
        except Exception:
            if mutation:
                raise WriteNotSent("request_preparation") from None
            raise
        # After entering open, even refused connections and HTTP errors are
        # unknown. Never let a typed pre-send error escape from the transport.
        try:
            with self.opener.open(request, timeout=20) as response:
                raw = response.read(max_bytes + 1)
                content_type = response.headers.get_content_type()
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            category=('auth_or_permission' if code in (401,403) else 'rate_limited' if code==429
                      else 'dependency_unavailable' if code>=500 else 'request_rejected')
            raise KnowledgeError(f"WeKnora 请求被拒绝（HTTP {code}），未重试",
                                 category=category,http_status=code,retryable=code==429 or code>=500) from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, http.client.HTTPException):
            raise KnowledgeError("WeKnora 请求未完成；请核对服务与凭证，未重试",
                                 category='dependency_unavailable',retryable=True) from None
        except Exception:
            if mutation:
                raise KnowledgeError("写请求已进入发送入口，结果未明；未自动重试") from None
            raise
        if len(raw) > max_bytes:
            raise KnowledgeError("结果超过本次读取上限，请缩小范围")
        return raw, content_type

    def _rpc(self, method, params, *, notification=False):
        self.request_id += 1
        request_id = self.request_id
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            body["id"] = request_id
        mutation = method == "tools/call" and params.get("name") in self.WRITE_TOOLS
        raw, content_type = self._request(self.mcp_url, mcp=True, body=body, mutation=mutation)
        if notification:
            return None
        try:
            if content_type != "application/json":
                raise ValueError
            result = json.loads(raw)
            if result.get("jsonrpc") != "2.0" or result.get("id") != request_id:
                raise ValueError
        except (ValueError, AttributeError):
            raise KnowledgeError("原生 MCP 响应格式不符合固定版本约定",category='protocol_invalid') from None
        if "error" in result:
            raise KnowledgeError("原生 MCP 拒绝此请求",category='native_tool_error')
        if not isinstance(result.get("result"), dict):
            raise KnowledgeError("原生 MCP 缺少结果",category='protocol_invalid')
        return result["result"]

    def connect(self):
        result = self._rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                          "clientInfo": {"name": "huayang-os", "version": "0.1"}})
        if result.get("protocolVersion") != "2025-03-26":
            raise KnowledgeError("原生 MCP 协议版本发生变化，请先核对兼容性")
        self.protocol = result["protocolVersion"]
        try:
            self._rpc("notifications/initialized", {}, notification=True)
            names, cursors, cursor = set(), set(), None
            for _ in range(8):
                listing = self._rpc("tools/list", {"cursor": cursor} if cursor else {})
                names.update(tool["name"] for tool in listing.get("tools", []))
                cursor = listing.get("nextCursor")
                if not cursor:
                    break
                if cursor in cursors:
                    raise KnowledgeError("MCP 工具目录分页没有前进")
                cursors.add(cursor)
            else:
                raise KnowledgeError("MCP 工具目录超过读取上限")
            if not self.enabled_tools.issubset(names):
                raise KnowledgeError("MCP 工具权限缺少当前接入需要的工具")
        except Exception:
            self.protocol = None
            raise
        return {"server": result.get("serverInfo"), "tools": sorted(self.enabled_tools),
                "server_tools": sorted(names)}

    def _call(self, name, arguments):
        try:
            if name not in self.enabled_tools:
                raise KnowledgeError("当前会话接入未开放此工具")
            if not self.protocol:
                self.connect()
        except Exception:
            if name in self.WRITE_TOOLS:
                raise WriteNotSent("preflight") from None
            raise
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        if result.get("isError"):
            raise KnowledgeError(f"原生工具 {name} 拒绝请求",category='native_tool_error')
        data = result.get("structuredContent")
        if not isinstance(data, dict):
            raise KnowledgeError("原生工具缺少结构化结果",category='protocol_invalid')
        return data

    def _kb(self, value):
        if value not in self.kb_ids | self.source_kb_ids:
            raise KnowledgeError("知识库不在本次接入范围内")
        return value

    def libraries(self):
        data = self._call("list_knowledge_bases", {})
        rows = data.get("knowledge_bases", [])
        if (not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows)
                or len(rows) != len(self.mcp_kb_ids) or {row.get('id') for row in rows} != self.mcp_kb_ids):
            raise KnowledgeError("原生知识库范围发生变化，请核对连接配置")
        rows = list(rows) + [self.library_info(kb) for kb in sorted(self.kb_ids - self.mcp_kb_ids)]
        return {**data, 'knowledge_bases': rows, 'total': len(rows), 'scope': self.scope_status()}

    def scope_status(self):
        return self.scopes.public()

    def library_info(self, kb_id):
        """Allowlisted native fields only; never expose embedded storage secrets."""
        self._kb(kb_id)
        raw, _ = self._request(self.base + '/api/v1/knowledge-bases/' + kb_id)
        try:
            response = json.loads(raw)
            data = response['data']
            if response.get('success') is not True or not isinstance(data, dict) or data.get('id') != kb_id:
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise KnowledgeError('知识库详情返回无效', category='protocol_invalid') from None
        keys = ('id', 'name', 'description', 'type', 'created_at', 'updated_at', 'knowledge_count',
                'chunk_count', 'processing_count', 'profile_config', 'generated_profile', 'indexing_strategy')
        result = {key: data[key] for key in keys if key in data}
        strategy = data.get('indexing_strategy')
        if isinstance(data.get('capabilities'), list):
            result['capabilities'] = data['capabilities']
        elif isinstance(strategy, dict):
            result['capabilities'] = [name for name in ('keyword', 'vector', 'wiki') if strategy.get(name + '_enabled') is True]
        else:
            result['capabilities'] = []  # Unknown index capability never authorizes a fallback model.
        profile = data.get('generated_profile')
        result['summary_state'] = {'status': profile.get('status', 'unknown') if isinstance(profile, dict) else 'unknown',
                                   'enabled': data.get('profile_config', {}).get('enabled') if isinstance(data.get('profile_config'), dict) else None,
                                   'object': 'knowledge_base_profile'}
        return result

    def documents(self, kb_id, *, page=1, page_size=20, keyword=''):
        if type(page) is not int or page < 1 or type(page_size) is not int or not 1 <= page_size <= 100:
            raise KnowledgeError("文档列表分页参数无效")
        if kb_id in self.source_kb_ids:
            return self.source_documents(kb_id,page=page,page_size=page_size,keyword=keyword)
        self._kb(kb_id)
        if not isinstance(keyword, str) or len(keyword) > 200:
            raise KnowledgeError('目录关键词过长')
        if kb_id not in self.mcp_kb_ids:
            return self._rest_documents(kb_id, page=page, page_size=page_size, keyword=keyword)
        arguments = {"knowledge_base_id": kb_id, "page": page, "page_size": page_size}
        if keyword:
            arguments['keyword'] = keyword
        return self._call("list_documents", arguments)

    def _rest_documents(self, kb_id, *, page=1, page_size=20, keyword=''):
        self._kb(kb_id)
        query = urllib.parse.urlencode({'page': page, 'page_size': page_size, 'keyword': keyword})
        raw, _ = self._request(self.base + '/api/v1/knowledge-bases/' + kb_id + '/knowledge?' + query)
        try:
            data = json.loads(raw)
            rows = data['data']
            total = data.get('total', data.get('pagination', {}).get('total'))
            if (data.get('success') is not True or not isinstance(rows, list)
                    or type(total) is not int or total < 0 or len(rows) > page_size
                    or any(not isinstance(row, dict) or row.get('knowledge_base_id') != kb_id for row in rows)):
                raise ValueError
            for row in rows:
                identifier(row.get('id'))
        except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
            raise KnowledgeError('原生目录返回无效或越界', category='protocol_invalid') from None
        return {'documents': rows, 'total': total, 'page': page, 'page_size': page_size, 'search_field': 'title/file_name'}

    def catalog_documents(self, kb_id, *, page=1, page_size=100):
        """Read scoped REST metadata without MCP's subsecond version truncation.

        This is a catalogue page, not search. The coordinator still verifies
        every page and a stable total before making a duplicate decision.
        REST errors must not fall back to the coarser MCP directory.
        """
        self._kb(kb_id)
        if (type(page) is not int or page < 1 or type(page_size) is not int
                or not 1 <= page_size <= 100):
            raise KnowledgeError('精确目录分页参数无效')
        query = urllib.parse.urlencode({'page': page, 'page_size': page_size})
        raw, _ = self._request(self.base + '/api/v1/knowledge-bases/' + kb_id + '/knowledge?' + query)
        try:
            data = json.loads(raw)
        except (ValueError, TypeError, UnicodeError):
            raise KnowledgeError('精确目录返回无效', category='protocol_invalid', phase='catalog') from None
        if not isinstance(data, dict) or data.get('success') is not True or not isinstance(data.get('data'), list):
            raise KnowledgeError('精确目录返回无效', category='protocol_invalid', phase='catalog')
        pagination = data.get('pagination', {})
        if not isinstance(pagination, dict):
            raise KnowledgeError('精确目录分页信息无效', category='protocol_invalid', phase='catalog')
        total = data.get('total', pagination.get('total'))
        if (type(total) is not int or not 0 <= total <= 2000
                or 'total' in pagination and (type(pagination['total']) is not int or pagination['total'] != total)):
            raise KnowledgeError('精确目录缺少有界完整总数', category='protocol_invalid', phase='catalog')
        rows, seen = [], set()
        if len(data['data']) > page_size or (page - 1) * page_size + len(data['data']) > total:
            raise KnowledgeError('精确目录页与总数不符', category='protocol_invalid', phase='catalog')
        for row in data['data']:
            if (not isinstance(row, dict) or row.get('knowledge_base_id') != kb_id
                    or not isinstance(row.get('updated_at'), str) or not row['updated_at']
                    or row.get('title') is not None and not isinstance(row['title'], str)):
                raise KnowledgeError('精确目录返回越界或无效元数据', category='protocol_invalid', phase='catalog')
            document = identifier(row.get('id'))
            if document in seen:
                raise KnowledgeError('精确目录文档标识重复', category='protocol_invalid', phase='catalog')
            seen.add(document)
            rows.append({key: row.get(key) for key in ('id', 'knowledge_base_id', 'title', 'updated_at')})
        return {'documents': rows, 'total': total, 'page': page, 'page_size': page_size}

    def source_documents(self,kb_id,*,page=1,page_size=20,keyword=''):
        """Explicit source-title directory, never the default full-text search."""
        if kb_id not in self.source_kb_ids or type(page) is not int or page<1 or type(page_size) is not int or not 1<=page_size<=100:
            raise KnowledgeError('来源目录范围或分页无效')
        if not isinstance(keyword,str) or len(keyword)>200:
            raise KnowledgeError('来源目录关键词过长')
        query=urllib.parse.urlencode({'page':page,'page_size':page_size,'keyword':keyword})
        raw,_=self._request(self.base+'/api/v1/knowledge-bases/'+kb_id+'/knowledge?'+query)
        data=json.loads(raw)
        if data.get('success') is not True or not isinstance(data.get('data'),list):
            raise KnowledgeError('来源目录返回无效')
        if any(row.get('knowledge_base_id')!=kb_id for row in data['data']):
            raise KnowledgeError('来源目录返回越界数据')
        total=data.get('total',data.get('pagination',{}).get('total'))
        if type(total) is not int or total<0:
            raise KnowledgeError('来源目录缺少完整总数')
        return {'documents':data['data'],'total':total,'page':page,'page_size':page_size,'search_field':'title/file_name'}

    def search(self, query, *, limit=10, mode="keyword", knowledge_base_ids=None, allow_model_cost=False):
        if not isinstance(query, str) or not query.strip() or len(query) > 2000:
            raise KnowledgeError("请填写 1–2000 字的检索词")
        if type(limit) is not int or not 1 <= limit <= 30:
            raise KnowledgeError("检索数量须在 1–30 之间")
        if mode not in ("keyword", "semantic", "hybrid"):
            raise KnowledgeError("检索模式须为 keyword、semantic 或 hybrid")
        selected = self.default_search_kb_ids if knowledge_base_ids is None else knowledge_base_ids
        if not isinstance(selected, (list, tuple, frozenset)) or not selected:
            raise KnowledgeError("检索范围不能为空")
        scope = sorted({self._kb(value) for value in selected})
        if set(scope)-self.kb_ids:
            raise KnowledgeError('来源库不参加默认知识检索；请按原件引用或来源目录按需读取')
        if mode != "keyword" and allow_model_cost is not True:
            raise KnowledgeError("语义或混合检索可能产生模型费用，须在已授权预算内明确允许")
        # Upstream falls back to embedding for FAQ/vector-only libraries even
        # with mode=keyword. Recheck prerequisites on every search, not at setup.
        for kb in self.libraries()["knowledge_bases"]:
            if (kb["id"] in scope and mode == "keyword" and allow_model_cost is not True
                    and (kb.get("type") != "document" or "keyword" not in kb.get("capabilities", []))):
                raise KnowledgeError("此知识库不能保证关键词检索；已在搜索前停止，未请求语义回退")
        if set(scope) <= self.mcp_kb_ids:
            data = self._call("search_knowledge", {"query": query, "mode": mode, "limit": limit,
                                                   "knowledge_base_ids": scope})
        else:
            data = self._rest_search(query, scope, mode=mode, limit=limit)
        if data.get("mode_fallbacks") and allow_model_cost is not True:
            raise KnowledgeError("内核发生检索模式回退，可能已产生模型调用；停止后续请求并核对知识库配置")
        from .retrieval_reliability import validate_search_results
        return {**validate_search_results(data,scope,limit=limit), 'candidates_only': True,
                'instruction': '检索片段仅供发现候选；现行状态沿resolve核对，日常使用沿search_current过滤。'}

    def _rest_search(self, query, scope, *, mode, limit):
        """Explicit permitted libraries outside MCP; the same native search index."""
        import math
        results = []
        for kb in scope:
            raw, _ = self._request(self.base + '/api/v1/knowledge-bases/' + kb + '/hybrid-search',
                body={'query_text': query, 'match_count': limit, 'disable_vector_match': mode == 'keyword',
                      'disable_keywords_match': mode == 'semantic'}, method='POST')
            try:
                response = json.loads(raw)
                rows = response.get('data')
                # Native hybrid search serializes an empty result slice as null.
                if response.get('success') is True and 'data' in response and rows is None:
                    rows = []
                if (response.get('success') is not True or not isinstance(rows, list)
                        or len(rows) > self.MAX_REST_SEARCH_CANDIDATES):
                    raise ValueError
                for row in rows:
                    if not isinstance(row, dict) or row.get('knowledge_base_id', kb) != kb:
                        raise ValueError
                    identifier(row.get('knowledge_id'))
                    if not isinstance(row.get('content'), str):
                        raise ValueError
                    score = row.get('score', 0)
                    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
                        raise ValueError
                    results.append({**row, 'knowledge_base_id': kb, 'score': score})
            except (ValueError, TypeError, AttributeError, UnicodeError, OverflowError, KnowledgeError):
                raise KnowledgeError('研究检索返回无效或越界', category='protocol_invalid') from None
        results.sort(key=lambda row: (-row['score'], row['knowledge_id'], str(row.get('id') or '')))
        return {'results': results[:limit], 'count': min(len(results), limit), 'knowledge_base_ids': scope,
                'mode': mode, 'transport': 'native_rest', 'recall_complete': False,
                'native_count': len(results), 'native_truncated': len(results) > limit}

    def wiki(self,action,*,knowledge_base_id=None,query=None,slug=None,limit=20):
        if not self.wiki_enabled or action not in ('index','search','read'):
            raise KnowledgeError('Wiki只读入口未启用或操作无效')
        if type(limit) is not int or not 1<=limit<=50:
            raise KnowledgeError('Wiki分页数量须为1–50')
        selected = {knowledge_base_id} if knowledge_base_id is not None else self.default_search_kb_ids
        if not selected <= self.mcp_kb_ids:
            raise KnowledgeError('Wiki仅使用已暴露的MCP知识范围；研究正文请沿原生阅读入口')
        if action=='search':
            if not isinstance(query,str) or not 1<=len(query)<=2000:
                raise KnowledgeError('Wiki检索词无效')
            return self._call('wiki_search',{'query':query,'regex':False,'limit':limit,
                'knowledge_base_ids':[knowledge_base_id] if knowledge_base_id else sorted(self.default_search_kb_ids)})
        if knowledge_base_id is None:
            raise KnowledgeError('Wiki阅读和目录需要明确知识库')
        if action=='read':
            if not isinstance(slug,str) or not 1<=len(slug)<=300:
                raise KnowledgeError('Wiki页面标识无效')
            return self._call('wiki_read_page',{'knowledge_base_id':knowledge_base_id,'slug':slug})
        return self._call('wiki_index',{'knowledge_base_id':knowledge_base_id,'limit':limit})

    def read(self, knowledge_id, *, offset=0, limit=10):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise KnowledgeError("正文分页参数无效")
        data = self._call("read_document", {"knowledge_id": identifier(knowledge_id), "offset": offset, "limit": limit})
        self._kb(data.get("knowledge_base", {}).get("id"))
        return data

    def read_all(self, knowledge_id, *, limit=10, max_pages=10):
        if type(max_pages) is not int or not 1 <= max_pages <= 10:
            raise KnowledgeError("一次最多追读 10 页；更长文档请按 next_offset 接续")
        pages, chunks, seen = [], [], set()
        offset, snapshot = 0, None
        for _ in range(max_pages):
            page = self.read(knowledge_id, offset=offset, limit=limit)
            current = (page.get("total_chunks"), page.get("document", {}).get("updated_at"))
            if snapshot is not None and current != snapshot:
                raise KnowledgeError("追读期间文档已变化，请重新读取")
            snapshot = current
            rows = page.get("chunks", [])
            if page.get("offset") != offset or page.get("knowledge_id") != knowledge_id:
                raise KnowledgeError("正文分页标识不一致")
            for row in rows:
                chunk_id = row.get("chunk_id")
                if not chunk_id or chunk_id in seen:
                    raise KnowledgeError("正文分页出现缺失或重复分块，未作为完整结果返回")
                seen.add(chunk_id)
            chunks.extend(rows)
            pages.append(page)
            next_offset = page.get("next_offset")
            if next_offset is None:
                if len(chunks) != page.get("total_chunks"):
                    raise KnowledgeError("正文分页未覆盖全部有效分块")
                break
            if type(next_offset) is not int or next_offset != offset + len(rows) or next_offset <= offset:
                raise KnowledgeError("正文分页未向前推进")
            offset = next_offset
        return {"knowledge_id": knowledge_id, "knowledge_base": pages[0]["knowledge_base"],
                "document": pages[0]["document"], "chunks": chunks, "pages": len(pages),
                "total_chunks": pages[0]["total_chunks"], "complete": next_offset is None,
                "next_offset": next_offset}

    def _document_metadata(self, knowledge_id):
        url = self.base + "/api/v1/knowledge/" + identifier(knowledge_id)
        raw, _ = self._request(url)
        try:
            response = json.loads(raw)
            data = response["data"]
            if response.get("success") is not True or data["id"] != knowledge_id:
                raise ValueError
            self._kb(data["knowledge_base_id"])
        except (ValueError, KeyError, TypeError):
            raise KnowledgeError("原文元数据无效") from None
        return data

    def document_info(self, knowledge_id):
        data = self._document_metadata(knowledge_id)
        keys = ("id", "knowledge_base_id", "title", "type", "parse_status", "summary_status",
                "created_at", "updated_at", "file_name", "file_type", "custom_metadata", "source", "tags")
        result={key: data.get(key) for key in keys}
        if data.get('parse_status')=='failed' and isinstance(data.get('error_message'),str) and data['error_message']:
            from .retrieval_reliability import classify_parse_failure
            result['parse_failure']=classify_parse_failure(data['error_message'])
        return result

    def export_original(self, knowledge_id, destination):
        path = Path(destination)
        if path.exists():
            raise KnowledgeError("导出目标已存在，请选择新文件名")
        raw, receipt = self._original_bytes(knowledge_id)
        # Use the caller's explicit filename, never a server-provided filesystem path.
        with path.open("xb") as stream:
            stream.write(raw)
        return {**receipt, "path": str(path.resolve())}

    def read_original(self, knowledge_id):
        """Read bounded UTF-8 source for verification without creating another knowledge store."""
        raw, receipt = self._original_bytes(knowledge_id)
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise KnowledgeError("此原件不是 UTF-8 文本，请使用原件导出") from None
        return {**receipt, "content": content}

    def _original_bytes(self, knowledge_id):
        data = self._document_metadata(knowledge_id)
        url = self.base + "/api/v1/knowledge/" + identifier(knowledge_id)
        raw, _ = self._request(url + "/download", max_bytes=32 * 1024 * 1024)
        after, _ = self._request(url)
        try:
            latest = json.loads(after)
            if (latest.get("success") is not True or latest["data"]["id"] != knowledge_id
                    or latest["data"]["knowledge_base_id"] != data["knowledge_base_id"]
                    or latest["data"].get("updated_at") != data.get("updated_at")):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise KnowledgeError("下载期间原文状态发生变化或无法核对，未保存为已确认版本") from None
        return raw, {"knowledge_id": knowledge_id, "knowledge_base_id": data["knowledge_base_id"],
                "title": data.get("title"), "updated_at": data.get("updated_at"),
                "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def _write_guard(self, *, may_use_model=False, allow_model_cost=False):
        if not self.write_enabled:
            raise KnowledgeError("当前连接未启用文档写入")
        if may_use_model and allow_model_cost is not True:
            raise KnowledgeError("发布/更新可能产生向量与摘要费用；须在已授权预算内明确允许")

    @staticmethod
    def _markdown(content, title=None):
        if not isinstance(content, str) or not content.strip() or len(content.encode("utf-8")) > 65536:
            raise KnowledgeError("本入口每次只接收 1–65536 字节的 Markdown 正文")
        if title is not None and (not isinstance(title, str) or not title.strip() or len(title) > 200):
            raise KnowledgeError("标题须为 1–200 字")

    def _mutate(self, name, arguments):
        # WeKnora's tools have no idempotency key or compare-and-swap revision.
        # A lost/invalid response may follow a committed mutation: never retry it.
        # NativeRecordClient overrides this method for the separately authorized
        # REST writer. The generic MCP writer cannot expand its endpoint scope.
        if name == 'add_document' and arguments.get('knowledge_base_id') is not None:
            if arguments['knowledge_base_id'] not in self.mcp_kb_ids:
                raise WriteNotSent('preflight', 'MCP未暴露此写入目标；请沿NativeRecordClient和KnowledgeFlow提交')
        elif name in ('update_document', 'delete_document') and self.kb_ids != self.mcp_kb_ids:
            try:
                info = self.document_info(arguments.get('knowledge_id'))
                if info['knowledge_base_id'] not in self.mcp_kb_ids:
                    raise KnowledgeError('MCP未暴露此写入目标；请沿NativeRecordClient和KnowledgeFlow提交')
            except KnowledgeError as exc:
                raise WriteNotSent('preflight', str(exc)) from None
        try:
            data = self._call(name, arguments)
        except WriteNotSent:
            raise
        except KnowledgeError:
            raise KnowledgeError("未确认写入结果，请先按标题或原文档ID查询；未自动重试，原文保全文件保持不动") from None
        return data

    def add_document(self, kb_id, title, content, *, allow_model_cost=False):
        try:
            self._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
            self._markdown(content, title)
            self._kb(kb_id)
            if kb_id not in self.kb_ids:
                raise KnowledgeError('提炼知识不能写到来源库')
            self.libraries()
        except KnowledgeError as exc:
            raise WriteNotSent("preflight", str(exc)) from None
        except Exception:
            raise WriteNotSent("preflight") from None
        data = self._mutate("add_document", {"knowledge_base_id": kb_id, "title": title,
                                             "content": content, "publish": True})
        document_id = data.get("document", {}).get("id")
        if not document_id or data.get("knowledge_base_id") != kb_id:
            raise KnowledgeError("新增请求返回标识不完整，请先列文档核对，勿重复发布")
        identifier(document_id)
        return data

    def upload_source_file(self, kb_id, filename, raw, *, allow_model_cost=False):
        """Native file storage, using the existing KB-scoped ingest credential."""
        try:
            self._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
            self._kb(kb_id)
            if not self.tag_credential:
                raise KnowledgeError("来源上传需要限定知识库的 ingest 凭证引用")
            if (not isinstance(filename,str) or not 1 <= len(filename) <= 180
                    or any(c in filename for c in '\\/:\"\r\n') or any(ord(c)<32 for c in filename)
                    or not filename.endswith(('.txt','.md'))):
                raise KnowledgeError("来源文件名须为不含路径的 txt/md 名称")
            if not isinstance(raw,bytes) or not 1 <= len(raw) <= 262144:
                raise KnowledgeError("本来源入口每次接收最多256KiB已审阅文本原件")
            boundary='huayang-'+uuid4().hex
            body=(f'--{boundary}\r\nContent-Disposition: form-data; name="enable_multimodel"\r\n\r\nfalse\r\n'
                  f'--{boundary}\r\nContent-Disposition: form-data; name="process_config"\r\n\r\n'
                  '{"summary_enabled":false}\r\n'
                  f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                  'Content-Type: text/plain; charset=utf-8\r\n\r\n').encode('utf8')+raw+f'\r\n--{boundary}--\r\n'.encode()
        except Exception as exc:
            raise WriteNotSent('preflight',str(exc)) from None
        response,_=self._request(self.base+f'/api/v1/knowledge-bases/{kb_id}/knowledge/file',
            body=body,mutation=True,tag_write=True,method='POST',content_type=f'multipart/form-data; boundary={boundary}')
        try:
            result=json.loads(response)
            data=result['data']
            if result.get('success') is not True or data['knowledge_base_id'] != kb_id:
                raise ValueError
            identifier(data['id'])
        except (ValueError,KeyError,TypeError):
            raise KnowledgeError('文件请求结果未明，按原指纹核对，不能重发') from None
        return {'id':data['id'],'knowledge_base_id':kb_id}

    def _backup_before_change(self, knowledge_id, expected_updated_at, backup_path, *, manual_only=False):
        if not isinstance(expected_updated_at, str) or not expected_updated_at.strip():
            raise KnowledgeError("请先用info取得当前updated_at，再指定要修改的版本")
        data = self._document_metadata(knowledge_id)
        if data.get("updated_at") != expected_updated_at:
            raise KnowledgeError("文档版本已变化，未修改；请重新读取后决定")
        if data.get("parse_status") not in ("completed", "failed", "cancelled"):
            raise KnowledgeError("文档仍在处理或状态不明确，未修改")
        if data.get("summary_status") in ("pending", "processing"):
            raise KnowledgeError("摘要仍在刷新，未修改")
        if manual_only and data.get("type") != "manual":
            raise KnowledgeError("本更新入口只替换手工 Markdown，不能改写上传文件或URL原件")
        self.libraries()
        backup = self.export_original(knowledge_id, backup_path)
        if backup.get("updated_at") != expected_updated_at:
            raise KnowledgeError("保全期间版本发生变化，未修改；已取得的原文副本保留")
        return backup

    def update_document(self, knowledge_id, content, *, expected_updated_at, backup_path,
                        title=None, allow_model_cost=False):
        self._write_guard(may_use_model=True, allow_model_cost=allow_model_cost)
        self._markdown(content, title)
        backup = self._backup_before_change(knowledge_id, expected_updated_at, backup_path, manual_only=True)
        arguments = {"knowledge_id": knowledge_id, "content": content, "publish": True}
        if title is not None:
            arguments["title"] = title
        data = self._mutate("update_document", arguments)
        if data.get("document", {}).get("id") != knowledge_id:
            raise KnowledgeError("更新结果标识不一致，请按原ID核对，勿重复更新")
        return {**data, "original_backup": backup}

    def delete_document(self, knowledge_id, *, expected_updated_at, backup_path, confirm_delete=False):
        self._write_guard()
        if confirm_delete is not True:
            raise KnowledgeError("删除须明确指定confirm_delete；原文保全成功后才会提交")
        backup = self._backup_before_change(knowledge_id, expected_updated_at, backup_path)
        data = self._mutate("delete_document", {"knowledge_id": knowledge_id})
        if data.get("deleted") is not True or data.get("knowledge_id") != knowledge_id:
            raise KnowledgeError("未确认删除结果，请先按原ID核对，勿重复删除；原文副本保留")
        return {**data, "original_backup": backup,
                "recovery": "原文可重新入库并产生新ID；此副本不恢复原ID、修订历史、权限或其他派生数据"}
