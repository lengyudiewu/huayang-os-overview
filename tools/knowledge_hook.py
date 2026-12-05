"""Codex stdin/stdout adapter; only local durable bookkeeping."""
import json
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from huayang_os.config import RuntimeConfig
from huayang_os.flow_hooks import CONTINUATION, instruction
from huayang_os.hook_inbox import receive, local_version_notice, drain, status, record_failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--status-receipt')
    group.add_argument('--drain-receipt')
    args = parser.parse_args()
    directory = None
    receipt = None
    payload = None
    stage = 'read_input'
    try:
        if args.status_receipt or args.drain_receipt:
            runtime = RuntimeConfig.load(ROOT)
            directory = runtime.work_root/'knowledge-flow'
            if args.status_receipt:
                result = status(directory, args.status_receipt)
            else:
                from huayang_os.flow_state import FlowState
                result = drain(FlowState(directory), limit=100, receipt_id=args.drain_receipt)
            print(json.dumps(result, ensure_ascii=False))
            return
        raw = sys.stdin.buffer.read(1048577)
        if len(raw) > 1048576:
            raise ValueError('hook input too large')
        payload = json.loads(raw.decode('utf8'))
        stage = 'runtime_config'
        runtime = RuntimeConfig.load(ROOT)
        directory = runtime.work_root/'knowledge-flow'
        event = payload.get('hook_event_name')
        command = payload.get('tool_input', {})
        command = command.get('command', command.get('cmd', '')) if isinstance(command, dict) else ''
        if (event == 'UserPromptSubmit' and payload.get('prompt', '').startswith(CONTINUATION) or
                event == 'PostToolUse' and isinstance(command, str) and
                any(name in command for name in ('knowledge_flow.py', 'knowledge_hook.py', 'connect_knowledge_flow.py'))):
            result = {}
        else:
            stage = 'receive'
            receipt = receive(directory, payload)
            result = {}
            if event in ('SessionStart', 'UserPromptSubmit'):
                note = ('本地已可靠收件，状态=' + receipt['state'] + '；尚未表示知识入库。回执=' +
                        receipt['receipt_id'] + '。' + instruction(ROOT, receipt['event_id']))
                if receipt['state'] == 'pending':
                    note += (' 原事件待后台登记；当前任务若需settle/note，先用同一Hook工具 '
                             '--drain-receipt ' + receipt['receipt_id'] + ' 有界接续，未完成继续保持pending。')
                if not receipt['evidence_complete']:
                    note += ' 原输入需过滤或超过片段上限，待补最小证据，未声称完整保存。'
                stage = 'version_notice'
                try:
                    note += local_version_notice(directory, payload['session_id'], ROOT)
                except Exception:
                    note += ' 本轮规则与技能版本核对待继续；涉及的执行规则请按需重读。'
                result = {'hookSpecificOutput': {'hookEventName': event, 'additionalContext': note}}
    except Exception as error:
        if directory is not None:
            try:
                record_failure(directory, stage, error, payload)
            except Exception:
                pass
        # Failure must be visible, but raw inputs/errors can contain credentials.
        result = {'systemMessage':'花漾知识事件未能可靠记录；请运行 knowledge_flow.py status 核对，不能声称已经保存。'}
    print(json.dumps(result,ensure_ascii=False))


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf8')
    main()
