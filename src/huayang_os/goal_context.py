"""Goal-ranked complete regions for the existing public RSI context collector.

JevGPT-inspired structure, locally implemented: no TypeSafe transport, new model
call, semantic evidence claim or persistence. Original file hashes stay original.
"""
import ast
from functools import lru_cache
import hashlib
import io
from pathlib import Path
import re
import tokenize

# Import-time bytes identify this loaded implementation, even if disk changes
# while a long-lived process still holds the previous module object.
_LOADED_SOURCE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _definition_starts(content):
    """Find decorator statements, including opening @ before parenthesized AST nodes."""
    pending, starts, statement_start = {}, {}, True
    for token in tokenize.generate_tokens(io.StringIO(content).readline):
        if token.type in (tokenize.INDENT, tokenize.DEDENT, tokenize.NL, tokenize.COMMENT):
            continue
        if token.type == tokenize.NEWLINE:
            statement_start = True
            continue
        if statement_start:
            line, column = token.start
            if token.type == tokenize.OP and token.string == '@':
                pending.setdefault(column, line)
            else:
                start = pending.pop(column, line)
                if token.type == tokenize.NAME and token.string in ('def', 'async', 'class'):
                    starts[(line, column)] = start
            statement_start = False
    return starts


@lru_cache(maxsize=32)
def _regions(content, suffix, terms, maximum, references=None):
    lines = content.splitlines(keepends=True)
    spans = []
    preferred = set()
    if suffix == '.py':
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return (), 'unparseable_source_not_sliced'
        definition_starts = _definition_starts(content)
        # Include every lexical class/function owner, including local functions.
        # A.run must not become a suffix match for Outer.A.run or B.run.
        callables = []
        pending = [(tree, ())]
        while pending:
            node, ancestry = pending.pop()
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                ancestry = ancestry + (node.name,)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    start = definition_starts.get((node.lineno, node.col_offset), node.lineno)
                    callables.append((ancestry, start, node.end_lineno))
            pending.extend((child, ancestry) for child in ast.iter_child_nodes(node))
        by_leaf = {}
        for path, start, end in callables:
            by_leaf.setdefault(path[-1], set()).add(path)
        names = set()
        reference_terms = terms if references is None else references
        for reference in reference_terms:
            parts = tuple(reference.rstrip('.').split('.'))
            if all(part.isidentifier() for part in parts):
                names.add(parts)
        # Only dotted references with a callable leaf affect this file; ordinary
        # filenames must not suppress the existing goal-ranked fallback.
        qualified = {name for name in names if len(name) > 1 and name[-1] in by_leaf}
        qualified_leaves = {name[-1] for name in qualified}
        bare = {name[0] for name in names if len(name) == 1 and name[0] in by_leaf
                and name[0] not in qualified_leaves}
        ambiguous = {name for name in bare if len(by_leaf[name]) > 1}
        resolved = {path for path, _, _ in callables if path in qualified}
        resolved.update(next(iter(by_leaf[name])) for name in bare - ambiguous)
        # Without a qualifier, ambiguous bare names retain the original regional
        # fallback. With qualifiers, retain every ambiguous bare-name candidate,
        # but never weaken a qualified reference to its leaf name.
        if qualified or (resolved and not ambiguous):
            for path, start, end in callables:
                if path in resolved or path[-1] in ambiguous:
                    spans.append((start, end))
                    if path in resolved:
                        preferred.add((start, end))
        else:
            previous = 1
            for node in tree.body:
                end = node.end_lineno
                # A class can exceed the entire per-file budget while its relevant
                # methods fit. Keep each callable body complete, with original line
                # coordinates; omitted class members remain explicitly uninspected.
                if isinstance(node, ast.ClassDef) and len(''.join(lines[previous - 1:end]).encode('utf8')) > maximum:
                    for member in node.body:
                        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            start = definition_starts.get((member.lineno, member.col_offset), member.lineno)
                            spans.append((start, member.end_lineno))
                else:
                    spans.append((previous, end))
                previous = end + 1
            if previous <= len(lines): spans.append((previous, len(lines)))
    else:
        start = 1
        for i, line in enumerate(lines, 1):
            if not line.strip():
                spans.append((start, i)); start = i + 1
        if start <= len(lines): spans.append((start, len(lines)))
    ranked = []
    for start, end in spans:
        text = ''.join(lines[start - 1:end])
        byte_count = len(text.encode('utf8'))
        if byte_count > maximum:
            continue
        lower_text = text.lower() if terms else ''
        score = sum(term in lower_text for term in terms)
        # Preserve the original scores for fallback regions. Resolved identities
        # take priority independently of decorator length or incidental mentions.
        header = '\n'.join(text.splitlines()[:3]).lower()
        score += 8 * sum(term in header for term in terms)
        callable_name = re.search(r'\b(?:async\s+)?def\s+(\w+)\s*\(', header)
        if callable_name and callable_name.group(1) in terms:
            score += 100
        explicit = (start, end) in preferred
        if explicit:
            score += 100
        ranked.append((explicit, score, start, end, text, byte_count))
    chosen, used = [], 0
    for _, score, start, end, text, byte_count in sorted(ranked, key=lambda x: (-x[0], -x[1], x[2])):
        if not score or any(a <= start and end <= b for a, b, _ in chosen):
            continue
        # A complete parent already includes its nested callables. Replacing
        # selected children must remove their bytes and their extra separators.
        covered = [region for region in chosen
                   if start <= region[0] and region[1] <= end]
        size = byte_count + (1 if chosen else 0)
        size -= sum(len(region[2].encode('utf8')) + 1 for region in covered)
        if used + size <= maximum:
            chosen = [region for region in chosen
                      if not (start <= region[0] and region[1] <= end)]
            chosen.append((start, end, text)); used += size
    return tuple(sorted(chosen)), 'goal_ranked_complete_regions'


def focus_context(context, signal, objective, *, total_bytes=65536, per_file_bytes=16384):
    """Preserve complete short files, focus long files, report every omission.

    Qualified names resolve against full class/function ancestry before ranking.

    This changes only newly collected context, before discovery persists its
    immutable model request. Existing contexts/receipts are never re-compressed.
    """
    terms = tuple(sorted(set(re.findall(r'[\w.-]{3,64}', signal.get('summary', '') + ' ' + objective))
                         | {str(x) for x in signal.get('topics', [])}))
    terms = tuple(term.lower() for term in terms[:80])
    # Keep source identifier case and full names outside the ranking-term cap.
    reference_text = signal.get('summary', '') + ' ' + objective
    reference_text += ' ' + ' '.join(str(x) for x in signal.get('topics', []))
    references = tuple(sorted(set(re.findall(r'[\w.-]+', reference_text))))
    files, selected, omitted = {}, 0, []
    for name, source in context['files'].items():
        item = dict(source)
        text = item.get('content', '')
        raw_size = len(text.encode('utf8'))
        budget = min(per_file_bytes, max(0, total_bytes - selected))
        if raw_size <= budget:
            files[name] = item; selected += raw_size
            continue
        regions, reason = _regions(text, '.' + name.rsplit('.', 1)[-1], terms, budget,
                                   references=references)
        body = '\n'.join(region[2] for region in regions)
        item.update(content=body, content_is_excerpt=True,
                    selected_regions=[{'start_line': start, 'end_line': end} for start, end, _ in regions],
                    excerpt_sha256=hashlib.sha256(body.encode('utf8')).hexdigest(),
                    selection_reason=reason, original_bytes=raw_size)
        # Added separators are part of the overall byte budget too.
        if len(body.encode('utf8')) > budget:
            item.update(content='', selected_regions=[], excerpt_sha256=hashlib.sha256(b'').hexdigest())
        selected += len(item['content'].encode('utf8'))
        files[name] = item
        omitted.append({'field': 'files.' + name + '.content', 'reason': 'unselected_regions_not_read_by_model',
                        'original_sha256': item['sha256']})
    value = dict(context, files=files)
    value['omissions'] = list(context.get('omissions', [])) + omitted
    value['coverage'] = dict(context.get('coverage', {}), prompt_selected_bytes=selected,
                             prompt_full_bytes=sum(len(x.get('content', '').encode('utf8')) for x in context['files'].values()),
                             prompt_selection='bounded_complete_regions_v2',
                             selector_source_sha256=_LOADED_SOURCE_SHA256)
    return value
