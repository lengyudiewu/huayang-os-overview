"""Merge the reviewed knowledge hook definitions and global policy into Codex."""
import argparse
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.flow_hooks import merge_hooks, policy_block, BEGIN, END
from huayang_os.flow_state import FlowError
from huayang_os.global_agents import linked_global_agents, replace_windows_policy
from huayang_os.locking import file_lock


def atomic(path, data, *, recheck=None, preserve_permissions=False):
    temporary = path.with_name(path.name+'.'+uuid4().hex+'.next')
    created = False
    try:
        with temporary.open('xb') as stream:
            created = True
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if recheck is not None:
            recheck()
        if preserve_permissions and os.name == 'nt':
            replace_windows_policy(path, temporary)
        else:
            if preserve_permissions:
                import stat
                temporary.chmod(stat.S_IMODE(path.stat().st_mode))
            temporary.replace(path)
    finally:
        if created:
            temporary.unlink(missing_ok=True)


def policy_target(path):
    try:
        return linked_global_agents(path) if path.is_symlink() else path.resolve()
    except (OSError, RuntimeError, ValueError):
        raise FlowError('全局规则文件链接无法解析，未覆盖') from None


def read_optional(path):
    return path.read_bytes() if path.exists() else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('preview','install','check'))
    args = parser.parse_args()
    runtime = RuntimeConfig.load(ROOT)
    target = Path(os.environ.get('CODEX_HOME',str(Path.home()/'.codex')))
    target.mkdir(parents=True,exist_ok=True)
    with file_lock(runtime.work_root/'knowledge-flow/install.lock'):
        hooks_path, agents_path = target/'hooks.json', target/'AGENTS.md'
        agents_target = policy_target(agents_path)
        hooks_raw = read_optional(hooks_path)
        agents_raw = read_optional(agents_target)
        hooks = json.loads(hooks_raw.decode('utf-8-sig')) if hooks_raw else {}
        merged = merge_hooks(hooks,ROOT,Path(sys.executable))
        text = agents_raw.decode('utf-8-sig') if agents_raw else ''
        block = policy_block(ROOT,Path(sys.executable))
        if BEGIN in text or END in text:
            if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(END) < text.index(BEGIN):
                raise FlowError('全局规则标记不完整，未覆盖')
            old = text[text.index(BEGIN):text.index(END)+len(END)]
            if old != block:
                raise FlowError('已有自动流程规则被修改，先审阅差异')
        else:
            text = text.rstrip()+'\n\n'+block+'\n'
        expected_hooks = (json.dumps(merged,ensure_ascii=False,indent=2)+'\n').encode('utf8')
        expected_agents = text.encode('utf8')
        matches = hooks_raw == expected_hooks and agents_raw == expected_agents
        if args.command == 'install' and not matches:
            def recheck_policy():
                if policy_target(agents_path) != agents_target or read_optional(agents_target) != agents_raw:
                    raise FlowError('全局规则文件或链接目标刚刚改变，未覆盖')

            def recheck_hooks():
                if read_optional(hooks_path) != hooks_raw:
                    raise FlowError('用户配置刚刚改变，未安装')

            backup = runtime.work_root/'knowledge-flow/install-backup'
            backup.mkdir(parents=True,exist_ok=True)
            for name,raw in (('hooks.json',hooks_raw),('AGENTS.md',agents_raw)):
                if raw is not None:
                    dest = backup/(uuid4().hex+'-'+name)
                    with dest.open('xb') as stream:
                        stream.write(raw)
            # Recheck input bytes: do not overwrite a concurrent editor.
            recheck_hooks()
            recheck_policy()
            if agents_raw != expected_agents:
                atomic(agents_target, expected_agents, recheck=recheck_policy,
                       preserve_permissions=agents_raw is not None)
            if hooks_raw != expected_hooks:
                atomic(hooks_path, expected_hooks, recheck=recheck_hooks)
            matches = True
        print(json.dumps({'configuration_matches':matches,'hooks_path':str(hooks_path),'policy_path':str(agents_path),
              'hook_events':list(merged['hooks']),'requires_codex_hook_trust_review':True,
              'trust_changed':False,'native_event_execution_verified':False},ensure_ascii=False,indent=2))
        return 0 if matches or args.command == 'preview' else 2


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf8')
    raise SystemExit(main())
