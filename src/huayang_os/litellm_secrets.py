"""Resolve native reusable-credential references before each LiteLLM attempt."""

import asyncio
import os
import re
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from uuid import uuid4

from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger
from huayang_os.gateway import request_json
from huayang_os.credentials import CredentialError
from huayang_os.embedding_reliability import (EmbeddingGate, GateError, EMBEDDING_CALLS,
                                             LEASE_FIELD, REQUEST_FIELD, actual_policy, token_upper_bound)


@dataclass(frozen=True)
class Admission:
    lease: str
    request_id: str
    scope: str


# A request-local server capability. Metadata is only a correlation value;
# possession of client-supplied strings never grants admission or release.
_admission=ContextVar('huayang_embedding_admission',default=None)


def embedding_call(call_type):
    return getattr(call_type,'value',call_type) in EMBEDDING_CALLS


def gate():
    path=os.environ.get('HUAYANG_EMBEDDING_STATE')
    if not path:raise GateError('embedding_reliability_not_enabled',503)
    return EmbeddingGate(path)


def metadata_containers(data):
    if not isinstance(data,Mapping):return
    for container in (data,data.get('litellm_params',{})):
        if isinstance(container,Mapping):
            for name in ('metadata','litellm_metadata'):
                metadata=container.get(name)
                if isinstance(metadata,Mapping):yield metadata


def trusted_admission(data):
    admission=_admission.get()
    if admission is None:return None
    for metadata in metadata_containers(data):
        if (metadata.get(LEASE_FIELD)==admission.lease
                and metadata.get(REQUEST_FIELD)==admission.request_id):return admission
    return None


class CredentialResolver(CustomLogger):
    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        _admission.set(None)
        # Both SDK metadata variants and the nested copy are client-controlled
        # at this boundary. Scrub on chat too, without changing chat admission.
        for metadata in metadata_containers(data):
            if isinstance(metadata,dict):
                metadata.pop(LEASE_FIELD,None)
                metadata.pop(REQUEST_FIELD,None)
        # This runs before Router merges the administrator's deployment config.
        # Client fallbacks can later expand into kwargs, so their routing settings
        # must not provide an indirect path to selecting another provider's key.
        forbidden = {"litellm_credential_name", "fallbacks", "context_window_fallbacks",
                     "content_policy_fallbacks", "router_settings_override"}
        if forbidden.intersection(data):
            raise HTTPException(400, "模型连接和凭证由管理员配置，调用请求不能覆盖")
        if embedding_call(call_type):
            unsafe = {'cache', 'caching', 'cache_key', 'preset_cache_key', 'extra_body', 'extra_headers',
                'api_key', 'api_base', 'base_url', 'custom_llm_provider', 'client', 'model_info', 'deployment_id',
                'api_version', 'mock_response', 'mock_tool_calls', 'num_retries', 'max_retries', 'timeout',
                'router_settings', 'aembedding', 'acompletion'}
            nested = data.get('litellm_params', {})
            if unsafe.intersection(data) or (isinstance(nested, Mapping)
                    and set(nested) - {'metadata', 'litellm_metadata'}):
                raise HTTPException(400, '向量缓存和模型连接仅由服务器配置')
            for metadata in metadata_containers(data):
                if isinstance(metadata, dict):
                    for key in ('redis_namespace', 'caching_groups', 'cache_key', 'preset_cache_key'):
                        metadata.pop(key, None)
            try:
                scope,policy=actual_policy(user_api_key_dict,data.get('model'))
                metadata=data.setdefault('metadata',{})
                if not isinstance(metadata,dict):raise GateError('invalid_embedding_metadata',400)
                request_id=uuid4().hex
                lease=await gate().acquire(scope,token_upper_bound(data.get('input')),policy,request_id=request_id)
                _admission.set(Admission(lease,request_id,scope))
                metadata[LEASE_FIELD]=lease
                metadata[REQUEST_FIELD]=request_id
            except GateError as exc:
                raise HTTPException(exc.status,str(exc)) from None
        return data

    async def async_pre_call_deployment_hook(self, kwargs, call_type):
        if embedding_call(call_type):
            admission=trusted_admission(kwargs)
            if not admission:raise HTTPException(503,'嵌入请求缺少已验证限额预留')
            import litellm
            if litellm.DEFAULT_MAX_RETRIES != 0:
                raise HTTPException(503, '向量供应商隐式重试尚未关闭')
            try:gate().claim(admission.lease,admission.scope,admission.request_id)
            except GateError as exc:raise HTTPException(exc.status,str(exc)) from None
            # LiteLLM and the provider SDK have distinct retry settings.
            # One reservation permits one HTTP attempt, including unknown 503s.
            kwargs['max_retries'] = 0
            kwargs['num_retries'] = 0
            kwargs['client'] = None
        name = kwargs.get("litellm_credential_name", "")
        if not isinstance(name, str) or not name.startswith("huayang-"):
            # Only the confirmed dynamic Vault mapping path is cache-eligible.
            if embedding_call(call_type): kwargs['caching'] = False
            return kwargs
        identifier = name[len("huayang-"):]
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", identifier):
            raise HTTPException(400, "凭证引用无效")
        try:
            result = await asyncio.to_thread(request_json,
                os.environ["HUAYANG_CREDENTIAL_URL"].rstrip("/") + "/" + identifier,
                token=os.environ["HUAYANG_RESOLVE_TOKEN"], timeout=5)
        except CredentialError:
            raise HTTPException(503, "模型凭证不可用，请检查凭证设置") from None
        kwargs["api_key"] = result["secret"]
        # Router may have selected a client before this hook. Its stored headers
        # must not survive a key rotation or bypass a freshly resolved key.
        kwargs["client"] = None
        if embedding_call(call_type):
            from huayang_os.embedding_cache import configure_request
            configure_request(kwargs, admission.scope)
        return kwargs

    async def async_post_call_failure_deployment_hook(self,request_data,exception,call_type,**kwargs):
        if embedding_call(call_type) and (admission:=trusted_admission(request_data)):
            code='AllocationQuota.FreeTierOnly' if re.search(
                r'(?<![A-Za-z0-9_.])AllocationQuota\.FreeTierOnly(?![A-Za-z0-9_.])',str(exception)) else None
            await gate().fail(admission.lease,status=getattr(exception,'status_code',None),code=code,
                              request_id=admission.request_id)

    async def async_post_call_success_deployment_hook(self,request_data,response,call_type):
        if embedding_call(call_type) and (admission:=trusted_admission(request_data)):
            from huayang_os.embedding_cache import validate_response
            if request_data.get('caching') is True: validate_response(request_data, response)
            await gate().release(admission.lease,request_id=admission.request_id)
        return response

    async def async_post_call_success_hook(self, user_api_key_dict, data, response):
        # Native all-hit short circuits the deployment success hook.
        if admission:=trusted_admission(data):
            await gate().release(admission.lease, request_id=admission.request_id)
        return response

    async def async_post_call_failure_hook(self,request_data,original_exception,user_api_key_dict,traceback_str=None):
        if admission:=trusted_admission(request_data):
            await gate().release(admission.lease,request_id=admission.request_id)


credential_resolver = CredentialResolver()
