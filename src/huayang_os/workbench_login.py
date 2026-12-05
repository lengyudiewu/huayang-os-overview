"""Bridge an authorized workbench administrator to the existing native UI login."""
import base64
import hashlib
import hmac
from http.cookies import SimpleCookie, CookieError
import json
import math
import time
from urllib.parse import urlsplit

from .credentials import CredentialError
from .gateway import request_json


def knowledge_session(app, actor):
    """Use the bound existing owner; this bridge cannot register or elevate users."""
    binding = app.owner_binding
    if (binding.get('schema_version') != 1 or binding.get('credential_id') != 'weknora-owner'
            or not isinstance(binding.get('user_id'), str) or not binding['user_id']
            or type(binding.get('tenant_id')) is not int or binding['tenant_id'] <= 0):
        raise CredentialError('知识库管理员映射尚未配置', 503)
    row = app.vault.get(binding['credential_id'])
    if (row.get('enabled') is not True or row.get('service') != 'WeKnora'
            or row.get('kind') not in ('application', 'website') or not row.get('account')
            or row.get('address', '').rstrip('/') != app.frontend_url.rstrip('/')):
        raise CredentialError('知识库管理员凭证已停用或目标不匹配', 409)
    target = urlsplit(app.auth_url)
    if (target.scheme not in ('http','https') or not target.netloc
            or target.path != '/api/v1/auth/me' or target.username or target.password
            or target.query or target.fragment):
        raise CredentialError('知识库内部地址未配置', 503)
    base = target.scheme + '://' + target.netloc
    password = app.vault.reveal(binding['credential_id'], actor=actor)
    try:
        login = request_json(base + '/api/v1/auth/login', method='POST',
                             body={'email':row['account'], 'password':password})
        token = login.get('token') if isinstance(login, dict) and login.get('success') is True else None
        if not isinstance(token, str) or not token or len(token) > 16384 or any(ord(c) < 32 for c in token):
            raise CredentialError('知识库没有返回有效登录会话', 502)
        identity = request_json(app.auth_url, token=token)
        data = identity.get('data', {})
        user, tenant = data.get('user', {}), data.get('tenant', {})
        if (identity.get('success') is not True or user.get('id') != binding['user_id']
                or user.get('is_system_admin') is not True or type(tenant.get('id')) is not int
                or tenant.get('id') != binding['tenant_id']):
            raise CredentialError('知识库管理员或空间与现有映射不符', 403)
        if app.vault.get(binding['credential_id']) != row:
            raise CredentialError('知识库管理员凭证已变化，请重试', 409)
        # These are native browser credentials, never the owner's password.
        # The response is authenticated, same-origin and no-store.
        public_user = {key:user[key] for key in ('id','username','email','avatar','is_system_admin','created_at','updated_at') if key in user}
        public_tenant = {key:tenant[key] for key in ('id','name','created_at','updated_at') if key in tenant}
        refresh = login.get('refresh_token')
        if refresh is not None and (not isinstance(refresh, str) or len(refresh) > 16384 or any(ord(c) < 32 for c in refresh)):
            raise CredentialError('知识库返回的刷新会话无效', 502)
        # The native UI refreshes memberships from auth/me during startup.
        return {'ready':True, 'token':token, 'refresh_token':refresh,
                'user':public_user, 'tenant':public_tenant}
    except CredentialError as exc:
        if exc.status in (403, 409, 502): raise
        raise CredentialError('知识库暂时无法登录，请核对现有管理员凭证', 503) from None
    except (ValueError, TypeError, AttributeError):
        raise CredentialError('知识库返回的登录信息无效', 502) from None
    finally:
        password = None


def native_claims(cookie, signing_key):
    """Only reuse an unexpired cookie signed by this configured LiteLLM instance."""
    try:
        cookies = SimpleCookie(); cookies.load(cookie)
        token = cookies['token'].value
        if len(token) > 16384:
            return None
        head, body, signature = token.split('.')
        decode = lambda value: base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
        expected = hmac.new(signing_key.encode(), (head + '.' + body).encode(), hashlib.sha256).digest()
        header = json.loads(decode(head))
        if not isinstance(header, dict) or header.get('alg') != 'HS256' or not hmac.compare_digest(expected, decode(signature)):
            return None
        value = json.loads(decode(body))
        if (not isinstance(value, dict) or type(value.get('exp')) not in (int, float)
                or not math.isfinite(value['exp']) or value['exp'] <= time.time() + 30
                or value.get('user_role') != 'proxy_admin'
                or not isinstance(value.get('key'), str) or not value['key'].startswith('sk-')):
            return None
        return token, value
    except (ValueError, KeyError, TypeError, CookieError, UnicodeError):
        return None


def session_cookie(token, frontend_url, *, clear=False):
    cookie = SimpleCookie(); cookie['token'] = '' if clear else token
    cookie['token']['path'] = '/'
    cookie['token']['samesite'] = 'Lax'
    if urlsplit(frontend_url).scheme == 'https': cookie['token']['secure'] = True
    if clear: cookie['token']['max-age'] = 0
    # The native LiteLLM UI reads this cookie in JS; HttpOnly would break login.
    return cookie.output(header='').strip()


def model_session(app, actor, cookie_header):
    front, public = urlsplit(app.frontend_url or ''), urlsplit(app.gateway_url or '')
    if not front.hostname or (front.scheme, front.hostname) != (public.scheme, public.hostname):
        raise CredentialError('当前模型入口需要与工作台使用同一主机和协议', 409)
    identifier = getattr(app, 'models_credential_id', '')
    if not identifier:
        raise CredentialError('模型管理登录尚未配置', 503)
    row = app.vault.get(identifier)
    target = urlsplit(row.get('address', ''))
    if (row.get('enabled') is not True or row.get('kind') != 'application'
            or row.get('service') != 'LiteLLM' or not row.get('account')
            or (target.scheme, target.netloc) != (public.scheme, public.netloc)
            or target.path.rstrip('/') not in ('', '/ui') or target.query or target.fragment):
        raise CredentialError('模型管理凭证已停用或与当前服务不匹配', 409)
    previous = native_claims(cookie_header, app.gateway.key)
    if previous:
        try:
            info = request_json(app.gateway.url + '/key/info', token=previous[1]['key'])
            if isinstance(info.get('info'), dict) and info['info'].get('blocked') is not True:
                if app.vault.get(identifier) != row:
                    raise CredentialError('模型管理凭证已变化，请重试', 409)
                return session_cookie(previous[0], app.frontend_url), True
        except CredentialError as exc:
            if exc.status == 409:
                raise
            if exc.status not in (401, 403):
                raise CredentialError('模型服务暂时无法核对登录状态', 503) from None
    password = app.vault.reveal(identifier, actor=actor)
    if app.vault.get(identifier) != row:
        raise CredentialError('模型管理凭证已变化，请重试', 409)
    try:
        result = request_json(app.gateway.url + '/v2/login', method='POST',
                              body={'username': row['account'], 'password': password})
    except CredentialError:
        raise CredentialError('模型管理暂时无法登录，请核对凭证中心中的现有账号', 503) from None
    finally:
        password = None
    token = result.get('token') if isinstance(result, dict) else None
    # Ignore the upstream redirect URL; the iframe target comes from RuntimeConfig.
    verified = native_claims('token=' + token, app.gateway.key) if isinstance(token, str) else None
    if not verified:
        raise CredentialError('模型服务没有返回有效的管理员登录会话', 502)
    if app.vault.get(identifier) != row:
        raise CredentialError('模型管理凭证已变化，请重试', 409)
    return session_cookie(token, app.frontend_url), False
