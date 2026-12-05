"""Frozen native edit protocols; no model selection or execution permissions."""
from copy import deepcopy

from .cli_executor import canonical, digest

FULL_CONTENT_SCHEMA = {'type':'object','additionalProperties':False,'required':['summary','edits'],'properties':{
    'summary':{'type':'string'},'edits':{'type':'array','items':{'type':'object','additionalProperties':False,
    'required':['path','base_sha256','content'],'properties':{'path':{'type':'string'},'base_sha256':{'type':'string'},'content':{'type':'string'}}}}}}
REVIEW_SCHEMA = {'type':'object','additionalProperties':False,'required':['approved','reason'],
                 'properties':{'approved':{'type':'boolean'},'reason':{'type':'string'}}}
REPLACE_ONCE_SCHEMA = deepcopy(FULL_CONTENT_SCHEMA)
_item = REPLACE_ONCE_SCHEMA['properties']['edits']['items']
_item['required'] = ['path','base_sha256','replacements']
_item['properties'].pop('content')
_item['properties']['replacements'] = {'type':'array','minItems':1,'maxItems':100,'items':{
    'type':'object','additionalProperties':False,'required':['old','new'],
    'properties':{'old':{'type':'string','minLength':1,'maxLength':1048576},
                  'new':{'type':'string','maxLength':1048576}}}}
REPLACE_ONCE_SCHEMA['properties']['edits'].update(minItems=1,maxItems=100)


def protocol_for(task):
    value = task['spec'].get('native_execution',{}).get('edit_protocol','full_content_v1')
    if value not in ('full_content_v1','replace_once_v1'):
        raise ValueError('Unknown frozen native edit protocol')
    return value


def schema_for(task,label):
    if label=='review':return deepcopy(REVIEW_SCHEMA)
    if label!='implement':raise ValueError('Unknown native execution label')
    return deepcopy(REPLACE_ONCE_SCHEMA if protocol_for(task)=='replace_once_v1' else FULL_CONTENT_SCHEMA)


def implementation_instruction(task):
    if protocol_for(task)=='replace_once_v1':
        return ('Return exact old/new replacements against the supplied ORIGINAL UTF-8 bytes and base_sha256. '
                'Each old must be nonempty and occur exactly once, counting overlapping occurrences; '
                'original spans must not overlap. Preserve BOM/CRLF and untouched bytes. '
                'Do not normalize, use regex/fuzzy matches, add paths, or return full file contents. ')
    return 'Return exact UTF-8 file replacements with the provided base_sha256. '


def prepare_edits(task,originals,response):
    """Validate every target and compute bytes before any caller writes a file."""
    if (not isinstance(response,dict) or set(response)!={'summary','edits'}
            or not isinstance(response['summary'],str) or not isinstance(response['edits'],list)
            or len(canonical(response).encode('utf8'))>33554432):
        raise ValueError('Malformed or oversized model edit response')
    allowed=task['spec']['allowed_paths'];edits=response['edits']
    if not 1<=len(edits)<=min(100,len(allowed)):raise ValueError('Edit count exceeds bound')
    protocol=protocol_for(task);targets={};total=0
    for edit in edits:
        fields={'path','base_sha256','replacements' if protocol=='replace_once_v1' else 'content'}
        if (not isinstance(edit,dict) or set(edit)!=fields or not isinstance(edit['path'],str)
                or edit['path'] not in allowed or edit['path'] in targets):
            raise ValueError('Unauthorized, duplicate or malformed file edit')
        name=edit['path'];item=originals[name]
        original=item['content'].encode('utf8',errors='strict')
        if digest(original)!=item['sha256'] or edit['base_sha256']!=item['sha256']:
            raise ValueError('Original edit base mismatch')
        if protocol=='full_content_v1':
            if not isinstance(edit['content'],str):raise ValueError('Malformed replacement content')
            target=edit['content'].encode('utf8',errors='strict')
        else:
            if task['details']['source_versions'].get(name)!=item['sha256']:
                raise ValueError('Frozen source differs from original edit base')
            replacements=edit['replacements']
            if not isinstance(replacements,list) or not 1<=len(replacements)<=100:
                raise ValueError('Replacement count exceeds bound')
            spans=[]
            for replacement in replacements:
                if (not isinstance(replacement,dict) or set(replacement)!={'old','new'}
                        or any(not isinstance(replacement[k],str) for k in ('old','new'))):
                    raise ValueError('Malformed exact replacement')
                old,new=(replacement[k].encode('utf8',errors='strict') for k in ('old','new'))
                if not old or len(old)>1048576 or len(new)>1048576:
                    raise ValueError('Exact replacement bytes exceed bound')
                start=original.find(old)
                if start<0 or original.find(old,start+1)>=0:
                    raise ValueError('Replacement must match original exactly once')
                end=start+len(old)
                if any(start<other_end and other_start<end for other_start,other_end,_ in spans):
                    raise ValueError('Original replacement spans overlap')
                spans.append((start,end,new))
            target=original
            for start,end,new in sorted(spans,reverse=True):target=target[:start]+new+target[end:]
        target.decode('utf8',errors='strict')
        total+=len(target)
        if len(target)>1048576 or total>33554432:raise ValueError('Candidate output exceeds bound')
        targets[name]=target
    return targets
