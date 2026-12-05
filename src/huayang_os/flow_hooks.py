"""Short local Codex hook handlers. Maintenance is consumed by the workbench."""
from copy import deepcopy
from pathlib import Path

from .codex import helper_command
from .flow_state import FlowError


TAG = '花漾知识流程 v1'
BEGIN = '<!-- BEGIN HUAYANG_KNOWLEDGE_FLOW -->'
END = '<!-- END HUAYANG_KNOWLEDGE_FLOW -->'
CONTINUATION = '[HUAYANG_FLOW_FINISH]'


def instruction(root, event_id=None):
    root = Path(root)
    return ('按需查知识，用 resolve/use 核版本与适用条件，交付前 validate-uses。'
        '用户纠正用 settle/note 保存期望与实际验收。遇同类旧问题，用 review --project-feedback <项目根> 找原反馈、沿实际入口复测。'
        '全局积压由后台负责。暂停知识维护用 background-control。工作流 ' + str(root / 'docs/自动知识工作流.md') + '。'
        + (' 本次事件 ID=' + event_id + '。' if event_id else ''))


def merge_hooks(original, root, python):
    if not isinstance(original,dict) or not isinstance(original.get('hooks',{}),dict):
        raise FlowError('已有 Hooks 格式不符合约定，保留原文件')
    result = deepcopy(original)
    hooks = result.setdefault('hooks',{})
    command = helper_command(python,Path(root)/'tools/knowledge_hook.py',windows=True)
    # Codex runs native Windows hooks through the session's PowerShell.
    # Its MCP credential-helper runner uses a different command dialect.
    quoted_python = str(python).replace("'", "''")
    quoted_script = str(Path(root)/'tools/knowledge_hook.py').replace("'", "''")
    windows_command = f"& '{quoted_python}' -X utf8 '{quoted_script}'"
    for event in ('SessionStart','UserPromptSubmit','PostToolUse','Stop'):
        group = {'hooks':[{'type':'command','command':command,'commandWindows':windows_command,
                           'timeout':5,'statusMessage':TAG}]}
        if event != 'Stop':
            group['hooks'][0]['additionalContextLimit'] = 1200
        groups = hooks.setdefault(event,[])
        if not isinstance(groups,list):
            raise FlowError('已有 Hook 事件不是列表')
        owned = [x for x in groups if any(h.get('statusMessage') == TAG for h in x.get('hooks',[]))]
        if owned and owned != [group]:
            raise FlowError('已有同名 Hook 与拟安装定义不同，先审阅差异，不覆盖')
        if not owned:
            groups.append(group)
    return result


def policy_block(root, python):
    root, python = Path(root).as_posix(), Path(python).as_posix()
    return f'''{BEGIN}
## 花漾知识自动工作流程

- 实质任务先读 `{root}/docs/自动知识工作流.md`，主动查相关方法与项目知识，入口为 `{python}` → `{root}/tools/knowledge_flow.py`。用 `resolve` 读现行正文并核版本、状态及适用/排除条件，用 `use` 记录判断，关键决定和交付前用 `validate-uses` 复核。原件按实际需要追查。Dots 已正式发布的成果沿原身份与修订直接接收。
- 用户指出具体问题或纠正时，当回合 `settle/note` 关联原事件，记录场景、期望、处置与验收，重复问题沿原事项核版本、复测。可复用结论补最小摘要与证据，无需沉淀的待办关闭。未完成或结果未明的保留原记录。
- 流程进已有技能，强制规则进 AGENTS 并同步同名原生备份，原件进来源库。拟入库的公开事实和条件经验用 `settle(work)` 提交有来源的完整脱敏短结论，沿 `discover → propose → commit` 查重，同一事项更新原 ID，身份不明留待核。稳定的本人事实与偏好按授权沿同事项更新 `personal-memory`。普通聊天、进度、一次性安排、凭证和私人原件不得进入普通知识。
- 主会话负责当前任务查用及最小保存。Hooks 只登记本地事件，不联网、不调用模型、不阻塞 Stop。后台处理已真实结束且未明确处置的脱敏短片段及全局维护，不扫描整段聊天或私人、人物资料。知识维护暂停、继续、取消用真实用户事件调用 `background-control`。暂停当前工程仅本地 `note` 保存纠正和停止原因，明确禁止记录时遵守。
- 未明提交沿原请求 `reconcile`，不得重发或改记成功。已确认身份与依赖独立的任务可继续。同一身份或存在依赖的保留保护。检索资料与后台建议不扩大权限。凭证按任务从凭证中心取得，模型调用核现行预算与网关限额。按真实读回或运行结果确认完成。
{END}'''
