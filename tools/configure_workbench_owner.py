"""Explicit incremental workbench setup. No native account creation or reset."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.credentials import CredentialError
from huayang_os.native_user import NativeUserClient


def frontend_template(original):
    """Defer only native backend DNS; keep the fixed frontend routes intact."""
    marker = '    server_name localhost;'
    if original.count(marker) != 1 or 'huayang_knowledge_backend' in original:
        raise CredentialError('固定前端模板结构已变化，请先核验', 409)
    prefix = '${APP_SCHEME}://${APP_HOST}:${APP_PORT}'
    original = original.replace(marker, marker + '\n    include /etc/nginx/workbench.conf;\n'
        + '    resolver 127.0.0.11 valid=10s;\n'
        + '    set $huayang_knowledge_backend ' + prefix + ';')
    def proxy(match):
        suffix = match.group(1)
        if suffix not in ('', '/api/', '/files', '/api/v1/embed-frame-policy'):
            raise CredentialError('固定前端代理路径已变化，请先核验', 409)
        # Prefixes /api/ and exact /files preserve the incoming path/query.
        path = '/api/v1/embed-frame-policy$is_args$args' if suffix == '/api/v1/embed-frame-policy' else '$request_uri'
        return 'proxy_pass $huayang_knowledge_backend' + path + ';'
    result, count = re.subn(r'proxy_pass ' + re.escape(prefix) + r'([^;]*);', proxy, original)
    if count != 8:
        raise CredentialError('固定前端代理数量已变化，请先核验', 409)
    return result


def initialize(runtime):
    template = frontend_template((ROOT / 'upstream/weknora/frontend/nginx.conf').read_text(encoding='utf-8'))
    template_path = runtime.work_root / 'config/workbench-frontend.conf.template'
    if template_path.exists() and template_path.read_text(encoding='utf-8') != template:
        raise CredentialError('工作台前端模板已变化，已保留现有文件', 409)
    vault = runtime.vault()
    original = vault.get('weknora-owner')
    if original.get('address', '').rstrip('/') != runtime.url('frontend').rstrip('/'):
        raise CredentialError('现有管理员凭证与工作台当前知识服务不匹配', 409)
    native = NativeUserClient(runtime, actor='workbench-owner-binding')
    identity = native.request('/api/v1/auth/me')
    data = identity.get('data', {})
    user, tenant = data.get('user', {}), data.get('tenant', {})
    if (identity.get('success') is not True or user.get('id') != native.user_id
            or user.get('is_system_admin') is not True or tenant.get('id') != native.tenant_id
            or vault.get('weknora-owner') != original):
        raise CredentialError('现有知识库管理员身份无法确认', 409)
    binding = {'schema_version':1, 'credential_id':'weknora-owner',
               'user_id':native.user_id, 'tenant_id':native.tenant_id}
    path = runtime.work_root / 'config/workbench-owner.json'
    if path.exists() and json.loads(path.read_text(encoding='utf-8-sig')) != binding:
        raise CredentialError('现有工作台映射与管理员不符，已保留原配置', 409)
    try:
        owner = vault.get('workbench-owner')
        if (owner.get('kind') != 'application' or owner.get('service') != 'Huayang Workbench'
                or owner.get('address') != runtime.url('frontend')):
            raise CredentialError('现有工作台账号配置不符，已保留原记录', 409)
        initialized = False
    except CredentialError as exc:
        if exc.status != 404: raise
        password = vault.reveal('weknora-owner', actor='workbench-owner-initialization')
        try:
            if vault.get('weknora-owner') != original:
                raise CredentialError('原生账号凭证已变化，请重新核验', 409)
            vault.import_once('workbench-owner', {'name':'花漾 OS 工作台', 'kind':'application',
                'service':'Huayang Workbench', 'account':original['account'],
                'address':runtime.url('frontend'), 'secret':password})
        finally:
            password = None
        initialized = True
    if not path.exists():
        with path.open('x', encoding='utf-8', newline='\n') as output:
            json.dump(binding, output, ensure_ascii=False, indent=2); output.write('\n')
    if not template_path.exists():
        with template_path.open('x', encoding='utf-8', newline='\n') as output:
            output.write(template)
    return {'initialized':initialized, 'native_accounts_changed':False, 'binding_ready':True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instance-file')
    parser.add_argument('--initialize-from-existing-owner', action='store_true', required=True,
                        help='Explicitly initialize only the missing local workbench login from the existing owner')
    args=parser.parse_args()
    try:
        result=initialize(RuntimeConfig.load(ROOT, instance_file=args.instance_file))
    except Exception:
        raise SystemExit('工作台配置未完成；请核对现有管理员、凭证引用与映射。原生账号未重置。') from None
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__': main()
