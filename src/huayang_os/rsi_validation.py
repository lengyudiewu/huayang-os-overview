"""Freeze affected original tests and verify candidate replacements in isolation.

This file is also the standalone trusted checker copied outside the repository.
It imports only the standard library when executed directly. It neither calls a
model nor activates/restarts a service. Passing it proves these scoped checks.
"""
import argparse
import ast
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading
import unittest


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _plain(value):
    path = Path(value).absolute()
    for item in (path, *path.parents):
        if item.exists() and (item.is_symlink() or getattr(item.lstat(), 'st_file_attributes', 0)
                              & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)):
            raise ValueError('redirected_check_path')
    return path.resolve()


def _relative(value):
    if (not isinstance(value, str) or not value or '\\' in value or ':' in value
            or Path(value).is_absolute() or any(x in {'', '.', '..'} for x in value.rstrip('/').split('/'))):
        raise ValueError('invalid_check_relative_path')
    return value.rstrip('/')


def _within(name, prefix):
    return name == prefix.rstrip('/') or name.startswith(prefix.rstrip('/') + '/')


def _read(root, name, maximum=1048576):
    path = _plain(root / _relative(name))
    if root not in path.parents or not path.is_file() or path.stat().st_size > maximum:
        raise ValueError('missing_or_oversized_check_input')
    return path.read_bytes()


def _walk(root, prefixes, suffixes):
    seen = set()
    for prefix in prefixes:
        origin = _plain(root / _relative(prefix))
        if root not in origin.parents or not origin.exists():
            continue
        if origin.is_file():
            candidates = [origin]
        else:
            candidates = []
            for directory, dirs, names in os.walk(origin, followlinks=False):
                kept = []
                for name in dirs:
                    path = Path(directory) / name
                    try:
                        _plain(path)
                    except ValueError:
                        continue
                    if name not in {'__pycache__', '.git', '.venv', '.build', 'work', 'persona'} and not name.startswith('persona_'):
                        kept.append(name)
                dirs[:] = kept
                candidates.extend(Path(directory) / name for name in names)
                if len(candidates) > 2000:
                    raise ValueError('check_context_file_bound_exceeded')
        for path in candidates:
            name = path.relative_to(root).as_posix()
            if name in seen or path.suffix not in suffixes or Path(name).name.startswith('persona_') or Path(name).name == 'persona.py':
                continue
            _plain(path)
            seen.add(name)
            yield name


def _module_name(path):
    parts = Path(path).with_suffix('').parts
    if 'src' in parts:
        parts = parts[parts.index('src') + 1:]
    if parts and parts[-1] == '__init__':
        parts = parts[:-1]
    return '.'.join(parts)


def _imports_module(raw, module):
    try:
        tree = ast.parse(raw.decode('utf-8-sig'))
    except (SyntaxError, UnicodeDecodeError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name == module or alias.name.startswith(module + '.') for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            origin = node.module or ''
            if origin == module or origin.startswith(module + '.'):
                return True
            if any(origin + '.' + alias.name == module for alias in node.names):
                return True
    return False


def prepare_validation(repo, queue_root, request_id, paths, policy):
    """Host-only preparation; checks never come from model response or inbox.

    Exact trusted maps override the deterministic basename/import map. Original
    test bytes remain outside the candidate, including when that test is edited.
    Read-only source context is frozen separately and checked before/after use.
    """
    repo, queue_root = _plain(repo), _plain(queue_root)
    required = {'kind', 'python_executable', 'implementation_sha256', 'test_map',
                'test_roots', 'context_prefixes', 'max_inputs'}
    if (not isinstance(policy, dict) or set(policy) != required or policy['kind'] != 'affected_python_tests'
            or type(policy['max_inputs']) is not int or not 3 <= policy['max_inputs'] <= 32
            or not isinstance(policy['test_map'], dict) or len(policy['test_map']) > 200
            or not re.fullmatch(r'[A-Za-z0-9._-]{1,200}', request_id)):
        raise ValueError('invalid_trusted_test_policy')
    source = _plain(__file__)
    implementation = source.read_bytes()
    if _hash(implementation) != policy['implementation_sha256']:
        raise ValueError('trusted_validator_version_changed')
    executable = _plain(policy['python_executable'])
    if not Path(policy['python_executable']).is_absolute() or not executable.is_file() or executable.suffix.lower() in {'.cmd', '.bat'}:
        raise ValueError('invalid_trusted_python_executable')
    for key in ('test_roots', 'context_prefixes'):
        if not isinstance(policy[key], list) or not 1 <= len(policy[key]) <= 10:
            raise ValueError('invalid_trusted_context_scope')
        for name in policy[key]:
            _relative(name)
            if name.split('/')[0] in {'.git', '.venv', '.build', 'work', 'upstream'}:
                raise ValueError('private_or_generated_context_is_not_allowed')
    paths = sorted(set(_relative(name) for name in paths))
    if not 1 <= len(paths) <= 30:
        raise ValueError('invalid_candidate_file_bound')
    folder = _plain(queue_root / 'trusted-checks' / request_id)
    if queue_root not in folder.parents:
        raise ValueError('trusted_check_folder_outside_queue')
    frozen_path = folder / 'contract.json'
    policy_sha256 = _hash(json.dumps(policy, sort_keys=True, ensure_ascii=False).encode())
    if frozen_path.is_file():
        contract = json.loads(frozen_path.read_text(encoding='utf8'))
        if contract['allowed_paths'] != paths or contract['policy_sha256'] != policy_sha256:
            raise ValueError('original_frozen_test_contract_changed')
        files = {'verify.py': str(folder / 'verify.py'), 'contract.json': str(frozen_path)}
        files.update({'original-%03d.py' % index: str(folder / ('original-%03d.py' % index))
                      for index, name in enumerate(contract['original_tests'])})
        if (folder / 'verify.py').read_bytes() != implementation:
            raise ValueError('original_frozen_validator_changed')
        return _specification(executable, repo, folder, paths, contract, files)
    target_versions = {name: _hash(_read(repo, name)) for name in paths}
    available_tests = sorted(_walk(repo, policy['test_roots'], {'.py'}))
    available_tests = [name for name in available_tests if Path(name).name.startswith('test_')]
    test_bytes = {name: _read(repo, name) for name in available_tests}
    original_tests, coverage = set(), {}
    for path in paths:
        tests = policy['test_map'].get(path)
        if tests is not None:
            if not isinstance(tests, list) or not tests or any(name not in test_bytes for name in tests):
                raise ValueError('explicit_test_map_requires_existing_original_tests')
        elif path in test_bytes:
            tests = [path]
        elif Path(path).suffix == '.py':
            module, stem = _module_name(path), Path(path).stem
            tests = [name for name, raw in test_bytes.items()
                     if Path(name).name == 'test_' + stem + '.py' or _imports_module(raw, module)]
        else:
            tests = []
        if not tests and Path(path).suffix.lower() not in {'.md', '.txt', '.rst'}:
            raise ValueError('unsupported_scope_no_meaningful_original_test_mapping')
        coverage[path] = sorted(tests)
        original_tests.update(tests)
    if len(original_tests) + 2 > policy['max_inputs']:
        raise ValueError('affected_original_tests_exceed_frozen_input_bound')
    context_versions, total = {}, 0
    for name in _walk(repo, policy['context_prefixes'], {'.py'}):
        raw = _read(repo, name)
        total += len(raw)
        if len(context_versions) >= 1000 or total > 33554432:
            raise ValueError('trusted_source_context_bound_exceeded')
        context_versions[name] = _hash(raw)
    # The context must actually contain each behavioral module under evaluation.
    if any(Path(name).suffix == '.py' and name not in test_bytes and name not in context_versions for name in paths):
        raise ValueError('behavioral_target_is_missing_from_trusted_context')
    contract = {'schema_version': 1, 'repo': str(repo), 'allowed_paths': paths, 'policy_sha256': policy_sha256,
        'target_versions': target_versions, 'context_versions': context_versions,
        'original_tests': sorted(original_tests), 'test_versions': {name: _hash(test_bytes[name]) for name in original_tests},
        'coverage': coverage, 'context_prefixes': policy['context_prefixes']}
    folder.mkdir(parents=True, exist_ok=True)
    files = {'verify.py': implementation, 'contract.json': json.dumps(contract, ensure_ascii=False, sort_keys=True).encode()}
    for index, name in enumerate(contract['original_tests']):
        files['original-%03d.py' % index] = test_bytes[name]
    for name, raw in files.items():
        destination = folder / name
        if destination.exists():
            if destination.read_bytes() != raw:
                raise ValueError('original_frozen_test_contract_changed')
        else:
            with destination.open('xb') as stream:
                stream.write(raw)
    return _specification(executable, repo, folder, paths, contract, {name: str(folder / name) for name in files})


def _specification(executable, repo, folder, paths, contract, files):
    protected_context = {str(repo / name): version for name, version in contract['context_versions'].items() if name not in paths}
    return {'allowed_paths': paths, 'validation': {'argv': [str(executable), '-B', '-X', 'utf8',
        '{checks}/verify.py', '--candidate', '{candidate}', '--contract', '{checks}/contract.json'],
        'files': files, 'cwd': '.', 'timeout_seconds': 300,
        'expected_exit_code': 0, 'stdout_contains': ['RSI_CHECKS_PASSED'], 'context_versions': protected_context}}


def _same_live_inputs(repo, contract):
    for name, expected in (contract['context_versions'] | contract['target_versions']).items():
        if _hash(_read(repo, name)) != expected:
            raise ValueError('live_source_context_changed')


def _test_suite(paths, label):
    suite = unittest.TestSuite()
    for index, path in enumerate(paths):
        spec = importlib.util.spec_from_file_location('rsi_' + label + '_' + str(index), path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
    return suite


def _behavior_tree(raw):
    """Ignore comments/positions and docstrings when comparing Python behavior."""
    tree = ast.parse(raw.decode('utf-8-sig'))
    for node in ast.walk(tree):
        body = getattr(node, 'body', None)
        if (isinstance(body, list) and body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str)):
            node.body = body[1:]
    return tree


def _function_shapes(tree):
    found = {}
    def visit(node, parent=''):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = parent + '.' + child.name if parent else child.name
                if not isinstance(child, ast.ClassDef):
                    # Getters/setters share a qualified name; ordinal preserves both.
                    entries = found.setdefault(name, [])
                    first = min([child.lineno] + [item.lineno for item in child.decorator_list])
                    # Decorators/defaults execute at definition time. A decorator-
                    # only revision can be tested through its registry side effect;
                    # it does not require calling an otherwise unchanged body.
                    body = ast.Module(body=child.body, type_ignores=[])
                    entries.append((ast.dump(body, include_attributes=False), first))
                visit(child, name)
            elif isinstance(child, ast.Lambda):
                name = parent + '.<lambda>' if parent else '<lambda>'
                found.setdefault(name, []).append((ast.dump(child, include_attributes=False), child.lineno))
                visit(child, parent)
            else:
                visit(child, parent)
    visit(tree)
    return found


class _ExecutionObservation:
    """Observe real Python calls in the isolated candidate, not import metadata.

    This proves execution only. Frozen behavioral assertions still decide whether
    the observed result is correct, and an independent review assesses test scope.
    """
    def __init__(self, repo, overlay, candidate_bytes, contract):
        self.required, self.seen, self.ambiguous = {}, set(), set()
        for name, content in candidate_bytes.items():
            if Path(name).suffix != '.py' or name in contract['original_tests']:
                continue
            before, after = _behavior_tree(_read(repo, name)), _behavior_tree(content)
            if ast.dump(before, include_attributes=False) == ast.dump(after, include_attributes=False):
                continue
            filename = os.path.normcase(str(overlay / name))
            old, new = _function_shapes(before), _function_shapes(after)
            self.required[(filename, 0, '<module>')] = {'path': name, 'behavior': '<module>'}
            for label, entries in new.items():
                for index, (shape, first) in enumerate(entries):
                    previous = old.get(label, [])
                    if index >= len(previous) or previous[index][0] != shape:
                        key = (filename, first, label.rsplit('.', 1)[-1])
                        if key in self.required:
                            self.ambiguous.add(key)
                        self.required[key] = {'path': name, 'behavior': label}

    def observe(self, frame, event, arg):
        if event != 'call':
            return
        filename = os.path.normcase(frame.f_code.co_filename)
        line = 0 if frame.f_code.co_name == '<module>' else frame.f_code.co_firstlineno
        key = (filename, line, frame.f_code.co_name)
        if key in self.required:
            self.seen.add(key)

    def __enter__(self):
        self.old_profile, self.old_thread_profile = sys.getprofile(), threading.getprofile()
        self.threads_before = set(threading.enumerate())
        sys.setprofile(self.observe)
        threading.setprofile(self.observe)
        return self

    def __exit__(self, *_):
        self.unfinished_threads = [thread for thread in threading.enumerate()
                                   if thread not in self.threads_before and thread.is_alive()]
        sys.setprofile(self.old_profile)
        threading.setprofile(self.old_thread_profile)

    def missing(self):
        return [value | ({'reason': 'ambiguous_same_line_execution'} if key in self.ambiguous else {})
                for key, value in self.required.items() if key not in self.seen or key in self.ambiguous]


def verify_candidate(candidate, contract_path):
    candidate, contract_path = _plain(candidate), _plain(contract_path)
    raw = contract_path.read_bytes()
    if len(raw) > 2097152:
        raise ValueError('oversized_frozen_contract')
    contract = json.loads(raw)
    if contract.get('schema_version') != 1:
        raise ValueError('unsupported_frozen_contract')
    repo = _plain(contract['repo'])
    _same_live_inputs(repo, contract)
    candidate_bytes = {name: _read(candidate, name) for name in contract['allowed_paths']}
    for name, content in candidate_bytes.items():
        text = content.decode('utf-8-sig')
        if Path(name).suffix == '.py':
            ast.parse(text, filename=name)
    # Copy only code context to an ephemeral overlay. No symlinks, private runtime
    # stores or source writes; packages see candidate replacements at normal paths.
    with tempfile.TemporaryDirectory(prefix='rsi-check-', dir=candidate.parent) as temporary:
        overlay = Path(temporary)
        for name, expected in contract['context_versions'].items():
            content = _read(repo, name)
            if _hash(content) != expected:
                raise ValueError('live_source_context_changed')
            destination = overlay / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        for name, content in candidate_bytes.items():
            destination = overlay / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        frozen, changed = [], []
        for index, name in enumerate(contract['original_tests']):
            origin = contract_path.parent / ('original-%03d.py' % index)
            content = origin.read_bytes()
            if _hash(content) != contract['test_versions'][name]:
                raise ValueError('frozen_original_test_changed')
            destination = overlay / 'frozen-tests' / Path(name).name
            if destination.exists():
                raise ValueError('ambiguous_original_test_basename')
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
            frozen.append(destination)
            if name in candidate_bytes and _hash(candidate_bytes[name]) != contract['test_versions'][name]:
                changed.append(overlay / name)
        old_path, old_cwd = list(sys.path), Path.cwd()
        observation = _ExecutionObservation(repo, overlay, candidate_bytes, contract)
        try:
            # Keep dependency libraries; remove mutable project source/test roots
            # inherited through PYTHONPATH so no import silently uses live originals.
            sys.path[:] = [entry for entry in sys.path if not entry or not (
                Path(os.path.abspath(entry)) == repo or Path(os.path.abspath(entry)) == repo / 'src'
                or Path(os.path.abspath(entry)) == repo / 'tests')]
            sys.path[:0] = [str(overlay / 'src'), str(overlay / 'frozen-tests'), str(overlay / 'tests'), str(overlay)]
            os.chdir(overlay)
            with observation:
                suite = _test_suite(frozen, 'original')
                count = suite.countTestCases()
                if contract['original_tests'] and not count:
                    raise ValueError('mapped_original_tests_contain_no_unittest_cases')
                result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=1).run(suite)
                if contract['original_tests'] and result.testsRun <= len(result.skipped) + len(result.expectedFailures):
                    raise ValueError('mapped_original_tests_have_no_successful_observation')
                results = [result]
                # Candidate test imports cannot weaken the frozen original suite.
                if result.wasSuccessful() and changed:
                    results.append(unittest.TextTestRunner(stream=io.StringIO(), verbosity=1).run(_test_suite(changed, 'candidate')))
        finally:
            sys.path[:] = old_path
            os.chdir(old_cwd)
    _same_live_inputs(repo, contract)
    if any(_read(candidate, name) != content for name, content in candidate_bytes.items()):
        raise ValueError('candidate_changed_during_validation')
    tests_run = sum(result.testsRun for result in results)
    if any(not result.wasSuccessful() for result in results):
        print(json.dumps({'reason': 'affected_tests_failed', 'tests_run': tests_run,
            'failed': [{'test': test.id(), 'kind': kind} for result in results for kind, rows in
                [('failure', result.failures), ('error', result.errors)] for test, trace in rows]}, ensure_ascii=False))
        return False
    missing = observation.missing()
    if observation.unfinished_threads:
        print(json.dumps({'reason': 'test_spawned_threads_still_active', 'tests_run': tests_run}))
        return False
    if missing:
        print(json.dumps({'reason': 'changed_behavior_not_exercised', 'missing': missing,
                          'tests_run': tests_run}, ensure_ascii=False))
        return False
    print(json.dumps({'original_test_modules': len(contract['original_tests']), 'changed_test_modules': len(changed),
                      'tests_run': tests_run, 'scope': contract['allowed_paths'],
                      'executed_changed_behaviors': list(observation.required.values())}, ensure_ascii=False))
    print('RSI_CHECKS_PASSED')
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--contract', required=True)
    args = parser.parse_args(argv)
    try:
        return 0 if verify_candidate(args.candidate, args.contract) else 1
    except Exception as exc:
        message = str(exc)
        reason = message if re.fullmatch(r'[a-z_]{1,100}', message) else 'trusted_validation_failed'
        diagnostic = {'reason': reason, 'exception_type': type(exc).__name__}
        if isinstance(exc, ModuleNotFoundError) and re.fullmatch(r'[A-Za-z0-9_.]{1,200}', exc.name or ''):
            diagnostic['missing_module'] = exc.name
        print(json.dumps(diagnostic))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
