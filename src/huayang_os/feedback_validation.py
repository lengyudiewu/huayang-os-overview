"""Frozen standalone checks for explicitly registered feedback maintenance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

DENIED_BLOCKS={'HUAYANG_TOOL_INSTALL_DIRECTORY','HUAYANG_EXTERNAL_MODEL_GATEWAY','HUAYANG_MIMO_AUTONOMY','HUAYANG_AGENT_DELEGATION','HUAYANG_GLOBAL_RULES_BACKUP','HUAYANG_KNOWLEDGE_FLOW','HUAYANG_SHARED_RSI'}

def sha(raw):return hashlib.sha256(raw).hexdigest()

def metadata(raw):
    text=raw.decode('utf-8-sig')
    match=re.match(r'\A---\s*\n(.*?)\n---(?:\s*\n|$)',text,re.S)
    if not match:raise ValueError('skill_frontmatter_required')
    fields={}
    for line in match[1].splitlines():
        key,sep,value=line.partition(':')
        if sep:fields[key.strip()]=value.strip().strip('"\'')
    if not fields.get('name') or not fields.get('description'):raise ValueError('skill_identity_required')
    return fields

def markdown(raw):
    if not raw or len(raw)>1048576 or b'\0' in raw:raise ValueError('invalid_bounded_markdown')
    text=raw.decode('utf-8-sig')
    fence=None
    for line in text.splitlines():
        match=re.match(r'^\s{0,3}(`{3,}|~{3,})(.*)$',line)
        if match:
            token,tail=match.groups()
            if fence is None:fence=token
            elif token[0]==fence[0] and len(token)>=len(fence) and not tail.strip():fence=None
    if fence:raise ValueError('unclosed_markdown_fence')
    if re.search(r'-----BEGIN [^-]*PRIVATE KEY-----|\b(?:sk-|tp-)[A-Za-z0-9_.-]{12,}',text):raise ValueError('secret_in_maintenance_candidate')

def blocks(raw,allowed):
    found=[]
    for name in allowed:
        if not isinstance(name,str) or not re.fullmatch('[A-Z][A-Z0-9_]{2,100}',name) or name in DENIED_BLOCKS or re.search('INSTALL|CREDENTIAL|BUDGET|AUTHORI|PERMISSION|SECRET',name):raise ValueError('sensitive_rule_block_not_automatic')
        begin=('<!-- BEGIN '+name+' -->').encode();end=('<!-- END '+name+' -->').encode()
        if raw.count(begin)!=1 or raw.count(end)!=1:raise ValueError('registered_rule_block_missing_or_duplicate')
        start=raw.index(begin);finish=raw.index(end)+len(end)
        if finish<=start:raise ValueError('invalid_rule_block_order')
        found.append((start,finish,name))
    found.sort()
    if any(a[1]>b[0] for a,b in zip(found,found[1:])):raise ValueError('nested_rule_blocks_not_allowed')
    return found

def outside(raw,allowed):
    result=[];position=0
    for start,end,name in blocks(raw,allowed):result.extend([raw[position:start],('<!-- REGISTERED '+name+' -->').encode()]);position=end
    result.append(raw[position:]);return b''.join(result)

def check(original,candidate,contract):
    markdown(original);markdown(candidate)
    if sha(original)!=contract['original_sha256']:raise ValueError('frozen_feedback_original_changed')
    if contract['kind']=='skill':
        before,after=metadata(original),metadata(candidate)
        if before['name']!=after['name'] or after['name']!=contract['skill_name']:raise ValueError('registered_skill_name_changed')
    elif contract['kind']=='rule':
        if outside(original,contract['allowed_blocks'])!=outside(candidate,contract['allowed_blocks']):raise ValueError('rule_outside_registered_block_changed')
    else:raise ValueError('unknown_feedback_validation_kind')
    return True

def prepare(queue_root,request_id,root,path,*,kind,skill_name=None,allowed_blocks=None):
    from .cli_executor import real_path,save_json
    queue_root,root=real_path(queue_root),real_path(root)
    if not re.fullmatch('[A-Za-z0-9._-]{1,200}',request_id):raise ValueError('invalid_feedback_request_identity')
    relative=Path(path)
    if relative.is_absolute() or '..' in relative.parts:raise ValueError('feedback_check_path_outside_target')
    source=real_path(root/relative)
    if root not in source.parents or not source.is_file():raise ValueError('feedback_check_target_missing')
    raw=source.read_bytes();markdown(raw)
    if kind=='rule':blocks(raw,allowed_blocks or [])
    if kind=='rule' and not allowed_blocks:raise ValueError('rule_requires_explicit_existing_blocks')
    contract={'kind':kind,'path':relative.as_posix(),'skill_name':skill_name,'allowed_blocks':allowed_blocks or [],'original_sha256':sha(raw)}
    folder=real_path(queue_root/'feedback-checks'/request_id);folder.mkdir(parents=True,exist_ok=True)
    files={'verify.py':Path(__file__).read_bytes(),'original.md':raw,'contract.json':json.dumps(contract,sort_keys=True).encode()}
    for name,content in files.items():
        target=folder/name
        if target.exists() and target.read_bytes()!=content:raise ValueError('original_feedback_check_contract_changed')
        if not target.exists():target.write_bytes(content)
    return {'allowed_paths':[relative.as_posix()],'validation':{'argv':[sys.executable,'-B','-X','utf8','{checks}/verify.py','--candidate','{candidate}','--contract','{checks}/contract.json'],
        'files':{name:str(folder/name) for name in files},'cwd':'.','timeout_seconds':30,'expected_exit_code':0,'stdout_contains':['FEEDBACK_CHECKS_PASSED']}}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--candidate',required=True);parser.add_argument('--contract',required=True);args=parser.parse_args()
    try:
        path=Path(args.contract);contract=json.loads(path.read_text(encoding='utf8'))
        check((path.parent/'original.md').read_bytes(),(Path(args.candidate)/contract['path']).read_bytes(),contract)
        print('FEEDBACK_CHECKS_PASSED');return 0
    except Exception as exc:
        reason=str(exc);print(reason if re.fullmatch('[a-z_]{1,100}',reason) else 'feedback_validation_failed');return 1

if __name__=='__main__':raise SystemExit(main())
