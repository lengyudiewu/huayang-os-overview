"""Restricted manual-record writes over the existing authenticated native client.

Default working-knowledge search stays within the verified MCP scope; explicit
research-library search may use native REST reads through KnowledgeClient.
Catalogue metadata uses scoped REST for exact versions.
A native write is dispatched once; uncertain
responses stay uncertain and must be reconciled through the original record ID.
"""
from .knowledge import KnowledgeClient, KnowledgeError, WriteNotSent, identifier
from .native_user import NativeUserClient, NativeWriteNotSent, NativeWriteUnknown


class NativeRecordClient(KnowledgeClient):
    def __init__(self, config, vault, *, native=None):
        super().__init__(config, vault)
        self.native = native
        self._native_factory = None
        self.enabled_tools = self.TOOLS | (self.WIKI_TOOLS if self.wiki_enabled else frozenset())

    @classmethod
    def from_runtime(cls, runtime, actor='knowledge-flow'):
        client = cls(runtime.knowledge_config(), runtime.vault())
        client._native_factory = lambda: NativeUserClient(runtime, actor=actor)
        return client

    def _mutate(self, name, arguments):
        try:
            self._write_guard()
            if name not in ('add_document', 'update_document'):
                raise KnowledgeError('原生记录入口仅支持手工新增和原ID更新')
            allowed = {'title', 'content', 'publish',
                       'knowledge_base_id' if name == 'add_document' else 'knowledge_id'}
            if not isinstance(arguments, dict) or arguments.keys() - allowed or arguments.get('publish') is not True:
                raise KnowledgeError('原生记录写入参数不受支持')
            self._markdown(arguments.get('content'), arguments.get('title'))
            expected_id = None
            if name == 'add_document':
                kb = identifier(arguments.get('knowledge_base_id'))
                path, method = f'/api/v1/knowledge-bases/{kb}/knowledge/manual', 'POST'
            else:
                expected_id = identifier(arguments.get('knowledge_id'))
                current = self._document_metadata(expected_id)
                if current.get('type') != 'manual':
                    raise KnowledgeError('只能更新手工知识')
                kb = current.get('knowledge_base_id')
                path, method = f'/api/v1/knowledge/manual/{expected_id}', 'PUT'
            if kb not in self.kb_ids:
                raise KnowledgeError('原生记录只能写入配置中的正式知识库')
            payload = {'content': arguments['content'], 'status': 'publish', 'channel': 'web',
                       'process_config': {'summary_enabled': False, 'enable_multimodel': False,
                           'graph_enabled': False, 'question_generation_config': {'enabled': False}}}
            if 'title' in arguments:
                payload['title'] = arguments['title']
            if self.native is None:
                if self._native_factory is None:
                    raise KnowledgeError('原生记录写入客户端尚未绑定')
                self.native = self._native_factory()
            if self.native.base_url != self.base:
                raise KnowledgeError('原生写入目标与受限知识连接不一致')
        except Exception as exc:
            raise WriteNotSent('preflight', str(exc)) from None
        try:
            response = self.native.request(path, method=method, body=payload)
        except NativeWriteNotSent:
            raise WriteNotSent('request_preparation') from None
        except NativeWriteUnknown as exc:
            raise KnowledgeError('原生写入结果未明，请按原ID核对；未自动重试',
                category=exc.category, phase=exc.phase, http_status=exc.status,
                code='native_write_unknown') from None
        except Exception:
            raise KnowledgeError('原生写入结果未明，请按原ID或标题核对；未自动重试',
                category='unknown', phase='native_write', code='native_write_unknown') from None
        try:
            data = response['data']
            if response.get('success') is not True or not isinstance(data, dict):
                raise ValueError
            doc = identifier(data.get('id'))
            if data.get('knowledge_base_id') != kb or (expected_id is not None and doc != expected_id):
                raise ValueError
        except (KeyError, TypeError, ValueError, KnowledgeError):
            raise KnowledgeError('原生响应标识未核实，请先读回核对；未自动重试',
                category='protocol_invalid', phase='native_response', code='native_identity_invalid') from None
        return {'knowledge_base_id': kb, 'document': data}

    def retirement_factory(self, flow):
        """Use this exact native connection, including installed transport guards."""
        from .supersession_retirement import NativeSupersessionCleanup
        if getattr(flow.client,'_client',flow.client) is not self:
            raise KnowledgeError('原生替代停用须沿同一受限记录连接')
        if self.native is None:
            if self._native_factory is None:
                return None
            self.native=self._native_factory()
        if self.native.base_url!=self.base:
            raise KnowledgeError('原生替代停用目标实例不一致')
        return NativeSupersessionCleanup(flow,self.native)

    def delete_document(self, *args, **kwargs):
        raise WriteNotSent('preflight', '原生记录入口不支持删除；请沿原ID更新停用状态')
