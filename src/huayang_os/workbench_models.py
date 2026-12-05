"""Authenticated workbench facade for the existing model binding authority."""

from .credentials import CredentialError
from .locking import LockBusy


class _OwnerAuthorizationError(CredentialError):
    """Only the local owner guard may produce this marker."""


class _OwnerGuard:
    def __init__(self, factory):
        self.factory = factory

    def __enter__(self):
        try:
            self.context = self.factory()
            return self.context.__enter__()
        except CredentialError as exc:
            if exc.status == 401:
                raise _OwnerAuthorizationError('工作台登录已失效，请重新登录。', 401) from None
            raise

    def __exit__(self, *args):
        # A business/upstream error from the body is never marked as local auth.
        return self.context.__exit__(*args)


def _guard_option(mutation_guard):
    return {'mutation_guard': lambda: _OwnerGuard(mutation_guard)} if mutation_guard is not None else {}


class ModelSettings:
    def __init__(self, runtime):
        self.runtime = runtime

    def snapshot(self):
        from . import model_bindings as bindings
        from .native_knowledge_queue import EFFORT, MODEL, PURPOSES
        config = bindings.load_config(self.runtime)
        public = self.runtime.vault().list()
        credentials = [
            {key: item.get(key) for key in ('id', 'name', 'kind', 'enabled', 'version')}
            for item in public
            if item.get('kind') == 'model_api'
        ]
        application_credentials = [{key: item.get(key) for key in ('id', 'name', 'kind', 'enabled', 'version')}
                                   for item in public if item.get('kind') == 'api' and item.get('service') == 'LiteLLM']
        return {'configuration': config,
                'native_knowledge': {'model_id': MODEL, 'reasoning_effort': EFFORT,
                                     'purposes': sorted(PURPOSES)},
                'connection_sha256': {identifier: bindings.canonical_sha256(connection)
                                      for identifier, connection in config['connections'].items()},
                'configured': bindings.configuration_installed(self.runtime),
                'credentials': credentials, 'application_credentials': application_credentials,
                'catalog': bindings.catalog(self.runtime)}

    def save(self, payload, *, actor, mutation_guard=None):
        from . import model_bindings as bindings
        if (not isinstance(payload, dict)
                or set(payload) != {'configuration', 'expected_revision'}
                or type(payload['expected_revision']) is not int):
            raise CredentialError('模型配置请求无效', 400)
        options = _guard_option(mutation_guard)
        config = bindings.save_config(self.runtime, payload['configuration'],
                                      expected_revision=payload['expected_revision'], actor=actor, **options)
        # A directory refresh must not turn a successful CAS into an ambiguous save.
        return {'configuration': config, 'configured': True,
                'connection_sha256': {identifier: bindings.canonical_sha256(connection)
                                      for identifier, connection in config['connections'].items()}}

    def refresh(self):
        from . import model_bindings as bindings
        return {'catalog': bindings.catalog(self.runtime, refresh=True)}

    def provision(self, payload, *, actor, mutation_guard=None):
        from . import model_bindings as bindings
        if not isinstance(payload, dict) or set(payload) != {
                'connection_id', 'provider_model', 'gateway_model', 'expected_connection_sha256'}:
            raise CredentialError('模型接入请求无效', 400)
        if not bindings._hash(payload['expected_connection_sha256']):
            raise CredentialError('模型接入请求无效', 400)
        options = _guard_option(mutation_guard)
        return bindings.ensure_api_route(self.runtime, actor=actor, **payload, **options)


def public_error(exc):
    """Do not echo upstream bodies, credential fields, or filesystem paths."""
    from .model_bindings import ModelSettingsSaveError
    if isinstance(exc, ModelSettingsSaveError):
        message = ('本次修改尚未写入，原配置仍有效。' if exc.outcome == 'unchanged'
                   else '保存结果暂未确认，请重新读取当前配置。')
        return CredentialError(message, exc.status)
    code = (409 if isinstance(exc, LockBusy) else exc.status if isinstance(exc, CredentialError) else
            getattr(exc, 'status', 400 if isinstance(exc, ValueError) else 503))
    if code == 401 and not isinstance(exc, _OwnerAuthorizationError):
        code = 503
    if code not in (400, 401, 403, 404, 409, 422, 503):
        code = 503
    messages = {
        401: '工作台登录已失效，请重新登录。',
        400: '模型配置无效，请检查所选模型及参数。',
        403: '所选模型不符合当前连接、套餐或任务要求。',
        404: '模型或凭证引用不存在，请重新加载。',
        409: '配置或路由已发生变化，请重新加载后再保存。',
        422: '模型能力或套餐范围尚未确认，请先完成模型接入。',
        503: '模型配置服务暂不可用，请重新读取当前配置。',
    }
    return CredentialError(messages[code], code)
