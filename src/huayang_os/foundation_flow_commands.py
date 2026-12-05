"""Allowlisted additions to the existing knowledge-flow CLI, without new writers."""
from .flow_state import FlowError
from .flow_budget import check_budget
from .personal_memory import PersonalMemory
from .knowledge_maintenance import KnowledgeMaintenance
from .retrieval_reliability import probe_retrieval


MEMORY_ARGUMENTS = {
    'status': (set(), set()),
    'list': (set(), {'query', 'limit', 'max_pages', 'offset'}),
    'resolve': ({'native_id'}, set()),
    'pending': (set(), set()),
    'upsert': ({'memory_key', 'content', 'classification', 'evidence'}, {'expected_version', 'importance'}),
    'forget': ({'memory_key', 'expected_version', 'confirmed'}, set()),
    'reconcile': ({'operation_id'}, set()),
}
RETRIEVAL_ARGUMENTS = {'knowledge_base_id', 'positive_document_id', 'expected_version', 'positive_query', 'negative_query'}


def _arguments(payload, required, optional=()):
    if not required <= set(payload) or set(payload) - required - set(optional):
        raise FlowError('基础功能请求缺少必要字段或包含未允许参数')


def handle_foundation_command(command, payload, runtime, state, flow):
    """No native configuration switches are changed by any of these commands.

    Read actions never call the budget gateway. Write allowance is supplied only
    after the existing budget checker succeeds, never trusted from request JSON.
    """
    if not isinstance(payload, dict):
        raise FlowError('基础功能请求须为JSON对象')
    if command == 'personal-memory':
        action = payload.get('action')
        if not isinstance(action, str) or action not in MEMORY_ARGUMENTS:
            raise FlowError('未允许的个人记忆操作')
        arguments = {key: value for key, value in payload.items() if key != 'action'}
        required, optional = MEMORY_ARGUMENTS[action]
        _arguments(arguments, required, optional)
        if action == 'forget' and arguments['confirmed'] is not True:
            raise FlowError('忘记记忆须有用户明确授权')
        if action in ('upsert', 'forget'):
            check_budget(runtime)
            arguments['allow_model_cost'] = True
        memory = PersonalMemory(runtime, actor='knowledge-flow:personal-memory', state=state)
        if action == 'pending':
            return {'pending': memory.pending(), 'remote_reads': 0, 'model_calls': 0}
        return getattr(memory, action)(**arguments)
    if command == 'maintenance':
        _arguments(payload, {'action', 'kb'})
        if payload['action'] != 'preview' or flow is None:
            raise FlowError('整理仅允许在现有flow上进行只读preview')
        return KnowledgeMaintenance(flow).preview(payload['kb'])
    if command == 'retrieval-check':
        _arguments(payload, RETRIEVAL_ARGUMENTS)
        if flow is None:
            raise FlowError('检索检查须使用现有flow客户端')
        return probe_retrieval(flow.client, **payload)
    raise FlowError('未允许的基础功能命令')
