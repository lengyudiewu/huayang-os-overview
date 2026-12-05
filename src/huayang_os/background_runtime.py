"""Container transport projection preserving public credential identities."""
import json
import os
from pathlib import Path
from urllib.request import Request
from urllib.parse import urlsplit

from .gateway import request_json
from .native_user import NativeUserClient
from .native_records import NativeRecordClient


class MappedOpener:
    def __init__(self, opener, runtime):
        self.opener, self.runtime = opener, runtime

    def open(self, request, *args, **kwargs):
        if isinstance(request, Request):
            target = self.runtime.transport_url(request.full_url)
            if target != request.full_url:
                request = Request(target, data=request.data, headers=dict(request.header_items()), method=request.get_method())
        return self.opener.open(request, *args, **kwargs)


class MappedNativeUser(NativeUserClient):
    def _send(self, *args, **kwargs):
        if not isinstance(self.opener, MappedOpener):
            self.opener = MappedOpener(self.opener, self.runtime)
        return super()._send(*args, **kwargs)


class WorkbenchRuntime:
    def __init__(self, vault, *, config_path, work_root, public_knowledge, public_gateway,
                 internal_knowledge, internal_gateway, root='/opt/huayang'):
        self._vault = vault
        self.root, self.work_root = Path(root), Path(work_root)
        self.config_path = Path(config_path)
        self.public_knowledge, self.public_gateway = public_knowledge, public_gateway
        self.internal_knowledge, self.internal_gateway = internal_knowledge, internal_gateway

    def vault(self):
        return self._vault

    def url(self, service):
        return {'frontend':self.public_knowledge, 'gateway':self.public_gateway}[service]

    def knowledge_config(self):
        value = json.loads(self.config_path.read_text(encoding='utf-8-sig'))
        value['base_url'] = self.public_knowledge
        return value

    def transport_url(self, url):
        for public, internal in ((self.public_knowledge,self.internal_knowledge),
                                 (self.public_gateway,self.internal_gateway)):
            if url == public or url.startswith(public + '/'):
                return internal + url[len(public):]
        # This mapper never expands the source allowlist or follows redirects.
        return url

    def request_json(self, url, **kwargs):
        return request_json(self.transport_url(url), **kwargs)

    def native_user_client(self, actor):
        return MappedNativeUser(self, actor=actor)

    def native_record_client(self):
        client = NativeRecordClient.from_runtime(self, actor='knowledge-background')
        client.opener = MappedOpener(client.opener, self)
        client._native_factory = lambda: self.native_user_client('knowledge-background')
        return client

    def knowledge_skill_entries(self):
        data = json.loads((self.work_root/'config/skills.json').read_text(encoding='utf8'))
        if data.get('schema_version') != 1:
            raise ValueError('invalid skill configuration')
        entries = []
        for entry in data['entries']:
            item = dict(entry)
            name = item['name']
            if 'framework_root' in item:
                item.update(source_root=str(self.root/'.agents/skills'/name), framework_root=str(self.root))
            else:
                item['source_root'] = '/data/local-skills/' + name
            entries.append(item)
        return entries

    def knowledge_agents_paths(self):
        """The explicit user-global read-only mount is never project AGENTS."""
        active = os.environ.get('HUAYANG_GLOBAL_AGENTS_PATH')
        if active != '/data/global-AGENTS.md':
            raise ValueError('The user-global AGENTS projection is unavailable')
        return {'huayang-global-rules': Path(active)}
