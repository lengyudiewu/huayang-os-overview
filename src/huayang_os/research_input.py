"""Complete skill procedures, without the transitive recovery archive.

Package verification still covers every original byte. Model inspection covers
only the listed complete files; omitted dependencies are not absorption evidence.
"""
import posixpath

from .cli_executor import digest
from .flow_state import FlowError, canonical
from .skill_packages import _markdown_links


def skill_material(package):
    files = package['files']
    if 'SKILL.md' not in files:
        raise FlowError('skill_body_missing')
    bodies, pending = [], ['SKILL.md']
    # Follow snapshot entry wrappers, never a model-provided filesystem path.
    while pending:
        path = pending.pop(0)
        if path in bodies:
            continue
        bodies.append(path)
        for link in _markdown_links(files[path]):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), link))
            if target in files and posixpath.basename(target) == 'SKILL.md':
                pending.append(target)
        if len(bodies) > 4:
            raise FlowError('skill_entry_chain_exceeds_bound')
    selected, omitted_links = list(bodies), []
    for body in bodies:
        owner = posixpath.dirname(body)
        for link in _markdown_links(files[body]):
            target = posixpath.normpath(posixpath.join(owner, link))
            if target in selected or not target.endswith(('.md', '.markdown', '.mdown')):
                continue
            # These are the procedure's own directly required reference files.
            # Transitive framework docs, old evidence and source archives remain
            # package recovery material, not implicit model context.
            if target in files and (not owner or target.startswith(owner + '/')):
                selected.append(target)
            else:
                omitted_links.append({'source': body, 'path': target,
                    'reason': 'external_procedure_reference_not_inspected'})
    text = '\n\n'.join('## ' + name + '\n' + files[name].decode('utf8') for name in selected)
    if len(selected) > 12 or len(text.encode('utf8')) > 131072:
        raise FlowError('complete_skill_procedure_exceeds_bound')
    coverage = {'selection': 'complete_owned_skill_procedure_v1',
        'package_source_hash': package['source_hash'], 'package_file_count': len(files),
        'package_bytes': sum(len(value) for value in files.values()),
        'selected_files': [{'path': name, 'sha256': digest(files[name]), 'bytes': len(files[name]),
                            'complete': True} for name in selected],
        'omitted_file_count': len(files) - len(selected),
        'omitted_manifest_sha256': digest(canonical([
            {'path': name, 'sha256': digest(value), 'bytes': len(value)}
            for name, value in sorted(files.items()) if name not in selected]).encode('utf8')),
        'uninspected_references': omitted_links,
        'assessment_limit': 'Only listed complete procedures were inspected. Omitted files are not '
            'evidence of absorption. Keep the research if any useful claim or necessary condition '
            'requires an uninspected reference; do not infer full-package coverage.'}
    return text, coverage
