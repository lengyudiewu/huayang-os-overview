"""Bounded discovery of descriptions connected to an affected framework target."""
from pathlib import Path
import os
import re

from .cli_executor import digest, real_path
from .improvements import _relative


PROTECTED = ('AGENTS.md', '.git/', '.venv/', '.build/', 'work/', 'upstream/',
             'src/huayang_os/persona', 'src/huayang_os/credentials.py',
             'src/huayang_os/config.py', 'src/huayang_os/cli_executor.py',
             'src/huayang_os/cli_worker.py', 'src/huayang_os/engineering_rsi.py',
             'src/huayang_os/rsi_discovery.py', 'src/huayang_os/description_maintenance.py',
             'src/huayang_os/rsi_validation.py', 'tools/rsi_checks.py',
             '.agents/skills/huayang-global-rules/')


def under(name, prefix):
    return name == prefix.rstrip('/') or name.startswith(prefix.rstrip('/') + '/')


def permitted(name, policy):
    name = _relative(name)
    if any(name.startswith(p) if p.endswith('persona') else under(name, p)
           for p in PROTECTED + tuple(policy.get('excluded_prefixes', []))):
        return False
    return any(under(name, p) for p in policy['allowed_prefixes'])


def validate_target(policy):
    required = {'policy_id', 'allowed_prefixes', 'excluded_prefixes', 'description_prefixes',
                'approved_dirty_versions', 'max_files', 'objective'}
    if not isinstance(policy, dict) or set(policy) != required:
        raise ValueError('Target policy must declare fixed scope and protections')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', policy['policy_id']):
        raise ValueError('Invalid target policy identity')
    for key in ('allowed_prefixes', 'excluded_prefixes', 'description_prefixes'):
        values = policy[key]
        if not isinstance(values, list) or len(values) > 40 or not all(isinstance(x, str) for x in values):
            raise ValueError('Target paths must be bounded literal prefixes')
        for name in values:
            _relative(name.rstrip('/'))
    if (not policy['allowed_prefixes'] or type(policy['max_files']) is not int
            or not 1 <= policy['max_files'] <= 30 or not isinstance(policy['objective'], str)
            or not 1 <= len(policy['objective']) <= 4000):
        raise ValueError('Invalid target bound or objective')
    approved = policy['approved_dirty_versions']
    if not isinstance(approved, dict) or len(approved) > 1500:
        raise ValueError('Dirty exceptions require exact reviewed file versions')
    for name, version in approved.items():
        if not permitted(name, policy) or not re.fullmatch(r'[a-f0-9]{64}', version):
            raise ValueError('Invalid reviewed dirty version')
    return policy


def related_context(root, policy, signal, *, max_bytes=524288, max_files=60):
    """Read only the authorized target; path hints and references rank first.

    This reports possible associated descriptions, not asserted contradictions.
    It never scans a different project, private store, history or generated output.
    """
    root = real_path(root)
    hints = [name for name in signal.get('path_hints', []) if permitted(name, policy)]
    terms = set(re.findall(r'[A-Za-z_][A-Za-z_0-9.-]{2,60}', signal['summary']))
    terms.update(Path(name).stem for name in hints)
    terms.update(signal.get('topics', []))
    terms = {term.lower() for term in terms if len(term) >= 3}
    found, visited, inspected, inventory, source_pool = [], set(), 0, {}, {}
    def is_source(name):
        return name.startswith('src/') and Path(name).suffix.lower() in {'.py', '.js', '.html'}
    for prefix in policy['allowed_prefixes']:
        origin = real_path(root / prefix.rstrip('/'))
        if root not in origin.parents or not origin.exists():
            continue
        def safe_files():
            if origin.is_file():
                yield origin
                return
            for directory, directories, filenames in os.walk(origin, followlinks=False):
                kept = []
                for child in directories:
                    path = Path(directory) / child
                    try:
                        real_path(path)
                    except ValueError:
                        continue
                    if permitted(path.relative_to(root).as_posix(), policy):
                        kept.append(child)
                directories[:] = kept
                for child in filenames:
                    yield Path(directory) / child
        sources = safe_files()
        for path in sources:
            inspected += 1
            if inspected > 4000:
                break
            name = path.relative_to(root).as_posix()
            if name in visited or not permitted(name, policy):
                continue
            visited.add(name)
            if not path.is_file() or path.suffix.lower() not in {'.py', '.md', '.txt', '.json', '.js', '.html', '.yaml', '.yml', '.toml'}:
                continue
            path = real_path(path)
            if root not in path.parents or path.stat().st_size > 262144:
                continue
            raw = path.read_bytes()
            try:
                content = raw.decode('utf-8-sig')
            except UnicodeDecodeError:
                continue
            if len(inventory) >= 1000:
                break
            inventory[name] = digest(raw)
            if is_source(name):
                source_pool[name] = (path, len(raw))
            lower_name = name.lower()
            remaining_terms = [term for term in terms if term not in lower_name]
            score = (100 if name in hints else 0) + 3 * (len(terms) - len(remaining_terms))
            if remaining_terms:
                lower_content = content.lower()
                score += sum(term in lower_content for term in remaining_terms)
            if score:
                found.append((score, name, raw, content))
        if inspected > 4000:
            break
    files, descriptions, used = {}, [], 0
    for score, name, raw, content in sorted(found, key=lambda x: (-x[0], x[1])):
        if len(files) >= max_files or used + len(raw) > max_bytes:
            continue
        files[name] = {'sha256': digest(raw), 'content': content, 'selection_reason': 'path_or_term_match'}
        used += len(raw)
        if any(under(name, prefix) for prefix in policy['description_prefixes']):
            descriptions.append(name)
    matched_files = len(files)
    matched_sources = sum(is_source(name) for name in files)
    fallback_files, fallback_bytes, fallback_limited, changed_sources = 0, 0, False, 0
    if not matched_sources:
        # Chinese evidence may have no lexical match. Supply only existing
        # authorized source, not a synthetic match or all tests/descriptions.
        # The current production allowlist has six source files (~114 KiB).
        source_limit = min(6, policy['max_files'])
        for name, (path, size) in sorted(source_pool.items()):
            if name in files:
                continue
            if (fallback_files >= source_limit or len(files) >= max_files
                    or fallback_bytes + size > 131072 or used + size > max_bytes):
                fallback_limited = True
                continue
            path = real_path(path)
            with path.open('rb') as stream:
                raw = stream.read(262145)
            if len(raw) > 262144 or digest(raw) != inventory[name]:
                changed_sources += 1
                continue
            # Hash the same complete bytes supplied to triage. Adoption still
            # repeats the trusted host/current-file and CLI frozen checks.
            files[name] = {'sha256': inventory[name], 'content': raw.decode('utf-8-sig'),
                           'selection_reason': 'allowed_source_fallback'}
            fallback_files += 1
            fallback_bytes += len(raw)
            used += len(raw)
    selection_reason = ('path_or_term_matches' if matched_sources else
        'matches_with_allowed_source_fallback' if fallback_files and matched_files else
        'allowed_source_fallback' if fallback_files else
        'matches_without_source_context' if files else 'no_context_within_bounds')
    from .goal_context import focus_context
    return focus_context({'files': files, 'file_versions': inventory, 'description_matches': descriptions,
            'selection_reason': selection_reason,
            'coverage': {'inspected_paths': min(inspected, 4000), 'scan_limited': inspected > 4000,
                         'selected_files': len(files), 'selected_bytes': used,
                         'matched_files': matched_files, 'matched_source_files': matched_sources,
                         'fallback_source_files': fallback_files, 'fallback_source_bytes': fallback_bytes,
                         'fallback_limited': fallback_limited, 'fallback_changed_sources': changed_sources}},
                         signal, policy['objective'])
