"""Safe adapter for pinned LiteLLM's native process-local embedding cache.

The pinned partial-hit merge mutates only a kwargs copy. Permit all-hit reuse
or full provider batches, never that partial merge. Native storage/TTL/logging
are retained; only text/float responses are eligible. No raw text is stored.
"""
from contextvars import ContextVar
from collections.abc import Mapping
from copy import deepcopy
import hashlib
import json
import math
from uuid import uuid4

from fastapi import HTTPException
from litellm.caching.caching import Cache

TTL = 60
_epoch = uuid4().hex
_snapshot = ContextVar('huayang_embedding_cache_snapshot', default=None)


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def eligible(request):
    values = request.get('input')
    return (request.get('encoding_format') in (None, 'float')
        and (isinstance(values, str) or
            isinstance(values, list) and bool(values) and all(isinstance(v, str) for v in values)))


class ScopedEmbeddingCache(Cache):
    @staticmethod
    def _namespace(kwargs):
        cache = kwargs.get('cache')
        namespace = cache.get('namespace') if isinstance(cache, Mapping) else None
        return namespace if isinstance(namespace, str) and namespace.startswith(_epoch+':') else None

    async def async_get_cache(self, **kwargs):
        # Native lookup tasks inherit the deployment task's immutable snapshot.
        # Copy returned rows because LiteLLM reconstructs per-request indices.
        snapshot = _snapshot.get()
        return deepcopy(snapshot.get(kwargs.get('cache_key'))) if snapshot is not None else None

    def get_cache_key(self, **kwargs):
        namespace = self._namespace(kwargs)
        if namespace is None:
            # Native SpendLogs also calls this public utility with its logging
            # payload, which has no deployment cache configuration. A utility
            # must not block billing. This label is never eligible for storage
            # or snapshot reads; actual reuse still requires configured scope.
            return 'Cache OFF'
        return namespace+':'+digest({k: kwargs.get(k) for k in
            ('model', 'input', 'dimensions', 'encoding_format', 'api_version', 'user')})

    async def async_add_cache_pipeline(self, result, dynamic_cache_object=None, **kwargs):
        if self._namespace(kwargs) is None or kwargs.get('caching') is not True:
            return
        return await super().async_add_cache_pipeline(result, dynamic_cache_object=dynamic_cache_object, **kwargs)

    async def async_add_cache(self, result, dynamic_cache_object=None, **kwargs):
        if self._namespace(kwargs) is None or kwargs.get('caching') is not True:
            return
        return await super().async_add_cache(result, dynamic_cache_object=dynamic_cache_object, **kwargs)

    def add_cache(self, result, **kwargs):
        if self._namespace(kwargs) is None or kwargs.get('caching') is not True:
            return
        return super().add_cache(result, **kwargs)


def configure_request(kwargs, scope):
    import litellm
    _snapshot.set(None)
    # Do not let an unrelated global cache handle unsupported input encodings.
    kwargs['caching'] = False
    if not eligible(kwargs): return
    secret = kwargs.get('api_key')
    if not isinstance(secret, str) or not secret:
        # Environment/client-held credentials are not cache-eligible because
        # their current version cannot be isolated here. Keep normal admission.
        return
    if litellm.cache is None:
        litellm.cache = ScopedEmbeddingCache(type='local', ttl=TTL,
            supported_call_types=['aembedding'])
    # Fail closed instead of replacing an administrator's unrelated cache.
    if not isinstance(litellm.cache, ScopedEmbeddingCache):
        raise HTTPException(503, '向量缓存配置与已验证版本不符')
    identity = {k: kwargs.get(k) for k in ('litellm_credential_name',
        'custom_llm_provider', 'api_base', 'api_version', 'model', 'dimensions', 'encoding_format', 'user')}
    identity.update(scope=scope, secret_version=hashlib.sha256(secret.encode()).hexdigest(), protocol=1)
    kwargs['cache'] = {'namespace': _epoch+':'+digest(identity), 'ttl': TTL}
    kwargs['caching'] = True
    values = kwargs['input']; values = [values] if isinstance(values, str) else values
    snapshot = {}
    for value in values:
        key = litellm.cache.get_cache_key(**{**kwargs, 'input': value})
        snapshot[key] = litellm.cache.get_cache(cache_key=key)
    if any(value is None for value in snapshot.values()): snapshot = {}
    _snapshot.set(snapshot)


def validate_response(request, response):
    if not eligible(request): return response
    values = request.get('input'); count = 1 if isinstance(values, str) else len(values)
    rows = getattr(response, 'data', None)
    if not isinstance(rows, list) or len(rows) != count:
        raise HTTPException(502, '向量响应数量不完整')
    dimension = request.get('dimensions'); seen = set(); observed = None
    for row in rows:
        index = row.get('index') if isinstance(row, dict) else getattr(row, 'index', None)
        vector = row.get('embedding') if isinstance(row, dict) else getattr(row, 'embedding', None)
        if (type(index) is not int or not 0 <= index < count or index in seen
                or not isinstance(vector, list) or not vector
                or any(type(v) not in (float, int) or not math.isfinite(v) for v in vector)):
            raise HTTPException(502, '向量响应结构无效')
        seen.add(index)
        if observed is None: observed = len(vector)
        if len(vector) != observed or dimension is not None and len(vector) != dimension:
            raise HTTPException(502, '向量响应维度不符')
    # Native cache stores result.data[i] for input[i]; sort before it writes.
    response.data = sorted(rows, key=lambda r: r.get('index') if isinstance(r, dict) else r.index)
    return response
