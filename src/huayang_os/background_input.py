"""A narrow inspection-only exception for verified public Python references.

The source collector's existing originals/metadata/hash structure is checked;
no new caller-supplied `public` or `verified` flag grants an exception.
"""
import ast
from copy import deepcopy
import hashlib
import re

from .flow_state import canonical, redact
from .published_contract import digest, validate_unit_shape


_ASSIGNMENT = re.compile(r'''(?im)((?:api[_-]?key|password|passwd|secret|token|密码|密钥)["']?\s*[=:：]\s*["']?)[^\s,;"'\}\]]+''')


def _strict(value):
    if isinstance(value, str):
        return redact(value) == value and redact(canonical(value)) == canonical(value)
    if isinstance(value, list):
        return all(_strict(item) for item in value)
    if isinstance(value, dict):
        return (all(_strict(item) for item in value.values())
                and redact(canonical(value)) == canonical(value))
    return True


def _reference(value):
    """Only a name/attribute chain or literal None; never a call or its args."""
    if value is None or isinstance(value, ast.Constant) and value.value is None:
        return True
    if isinstance(value, ast.Name):
        return True
    return isinstance(value, ast.Attribute) and _reference(value.value)


def _annotation(value):
    if value is None or _reference(value):
        return True
    return (isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr)
            and _annotation(value.left) and _annotation(value.right))


def _assignment_value(value):
    if _reference(value):
        return True
    # The observed public source reads an attribute from a zero-argument
    # accessor. Do not extend this to calls with args, indexing or defaults.
    return (isinstance(value, ast.Attribute) and isinstance(value.value, ast.Call)
            and not value.value.args and not value.value.keywords
            and all(isinstance(node, (ast.Name, ast.Attribute, ast.Load))
                    for node in ast.walk(value.value.func))
            and _reference(value.value.func))


def _inspect_code(content):
    """Mask proven nonliteral assignments only in a disposable check copy."""
    tree = ast.parse(content)
    lines = content.splitlines(keepends=True)
    starts, position = [], 0
    for line in lines:
        starts.append(position)
        position += len(line)
    def offset(line, column):
        # Python AST columns count UTF-8 bytes, not Python characters.
        return starts[line-1] + len(lines[line-1].encode('utf8')[:column].decode('utf8'))
    def span(node):
        return offset(node.lineno, node.col_offset), offset(node.end_lineno, node.end_col_offset)
    bindings = []
    def add(target, value, annotation=None, *, accessor=False):
        if (_assignment_value(value) if accessor else _reference(value)) and _annotation(annotation):
            start, end = span(target)
            # AST identifiers are NFKC normalized. Never let their normalized
            # length widen a source span into an annotation or nearby comment.
            if isinstance(target, ast.Name) and content[start:end] != target.id:
                return
            if isinstance(target, ast.arg):
                end = start + len(target.arg)
                if content[start:end] != target.arg:
                    return
            elif isinstance(target, ast.Attribute):
                start = end - len(target.attr)
                if content[start:end] != target.attr:
                    return
            bindings.append((start, end))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, (ast.Name, ast.Attribute)) and _reference(target):
                    add(target, node.value, accessor=True)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, (ast.Name, ast.Attribute)) and _reference(node.target):
            add(node.target, node.value, node.annotation, accessor=True)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                        and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*|密码|密钥', key.value)):
                    add(key, value)
        elif isinstance(node, ast.keyword) and node.arg and _reference(node.value):
            start, _ = span(node)
            end = start + len(node.arg)
            if content[start:end] == node.arg:
                bindings.append((start, end))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args.posonlyargs + node.args.args
            defaults = [None] * (len(args)-len(node.args.defaults)) + node.args.defaults
            args += node.args.kwonlyargs
            defaults += node.args.kw_defaults
            for arg, default in zip(args, defaults):
                add(arg, default, arg.annotation)
    inspection = list(content)
    for match in _ASSIGNMENT.finditer(content):
        if not any(start <= match.start() < end for start, end in bindings):
            return None
        inspection[match.start():match.end()] = ' ' * (match.end()-match.start())
    inspected = ''.join(inspection)
    return inspected if _strict(inspected) else None


def _public_hashes(subject):
    """Cross-bind collector locators to selected metadata and immutable input."""
    from .background_sources import PublicGitHubSource
    unit = subject['unit']
    validate_unit_shape(unit)
    if (not re.fullmatch('[0-9a-f]{40}', subject['commit'])
            or digest(unit) != subject['unit_payload_sha256']):
        return set()
    selected = {}
    for reference in unit['evidence_refs']:
        report = reference['report_ref']
        key = (report.get('results_commit', subject['commit']), report['result_id'], report['payload_sha256'])
        selected.setdefault(key, set()).update(reference['source_ids'])
    eligible = set()
    for report in subject['reports']:
        if not re.fullmatch('[0-9a-f]{40}', report['commit']):
            continue
        key = (report['commit'], report['result_id'], report['payload_sha256'])
        if key not in selected:
            continue
        payload = digest({'metadata': report['metadata'],
            'report_sha256': hashlib.sha256(report['report'].encode('utf8')).hexdigest(),
            'assets': [{'path': path, 'sha256': hashlib.sha256(text.encode('utf8')).hexdigest()}
                       for path, text in sorted(report['assets'].items())]})
        if payload != report['payload_sha256']:
            continue
        sources = {row['evidence_id']: row for row in report['metadata']['sources']}
        for original in report['originals']:
            if (set(original) != {'evidence_id', 'role', 'url', 'sha256'}
                    or original['role'] != 'public_original' or original['evidence_id'] not in selected[key]):
                continue
            basis = sources.get(original['evidence_id'], {})
            if basis.get('original') != {'kind': 'url', 'url': original['url']} or basis.get('preserved'):
                continue
            _, _, path = PublicGitHubSource.identity(original['url'])
            if path.endswith('.py'):
                eligible.add(original['sha256'])
    return eligible


def input_is_safe(subject):
    try:
        if _strict(subject):
            return True
        if not isinstance(subject, dict) or subject.get('kind') != 'published_unit':
            return False
        eligible = _public_hashes(subject)
        inspection = deepcopy(subject)
        for sha, document in subject['source_documents'].items():
            if (not re.fullmatch('[0-9a-f]{64}', sha) or set(document) != {'bytes', 'content'}
                    or not isinstance(document['content'], str) or type(document['bytes']) is not int):
                return False
            raw = document['content'].encode('utf8')
            if len(raw) != document['bytes'] or hashlib.sha256(raw).hexdigest() != sha:
                return False
            if not _strict(document['content']):
                if sha not in eligible:
                    return False
                inspected = _inspect_code(document['content'])
                if inspected is None:
                    return False
                inspection['source_documents'][sha]['content'] = inspected
        return _strict(inspection)
    except Exception:
        # Parser errors, malformed proof or uncertain syntax are never exported.
        return False
