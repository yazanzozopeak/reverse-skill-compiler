"""Read-only local pattern candidates; never imports or executes checked code."""
import argparse
import ast
from pathlib import Path
import re
import sys
import tokenize

PY_RULES = frozenset({
    'aware-utc', 'monotonic-elapsed', 'bare-except', 'mutable-default-arg',
    'shell-true-subprocess', 'missing-timeout-requests', 'yaml-safe-loader',
    'sql-string-format', 'is-none-identity', 'pickle-loads-unsafe',
    'open-missing-encoding',
})
JS_RULES = frozenset({
    'unawaited-promise', 'innerhtml-assignment', 'eval-usage',
    'dangerously-set-innerhtml', 'new-function-eval',
})
CHECKS = PY_RULES | JS_RULES
JS_EXT = {'.js','.jsx','.ts','.tsx','.mjs','.cjs','.mts','.cts'}
SKIP_DIRS = frozenset({'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build'})


def dotted(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        prefix = dotted(n.value)
        return prefix + '.' + n.attr if prefix else ''
    return ''


def imports(tree):
    names = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for item in n.names:
                if item.asname:
                    names[item.asname] = item.name
                else:
                    root = item.name.split('.', 1)[0]
                    names[root] = root
        if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
            for item in n.names:
                names[item.asname or item.name] = n.module + '.' + item.name
    return names


def mutable(n):
    return isinstance(n,(ast.List,ast.Dict,ast.Set,ast.ListComp,ast.DictComp,ast.SetComp)) or (
        isinstance(n,ast.Call) and dotted(n.func) in {'list','dict','set'})


def interpolated_sql(n):
    if isinstance(n,ast.JoinedStr):
        return any(isinstance(v,ast.FormattedValue) for v in n.values)
    if isinstance(n,ast.BinOp) and isinstance(n.op,(ast.Mod,ast.Add)):
        return isinstance(n.left,ast.Constant) and isinstance(n.left.value,str)
    return (isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='format'
            and isinstance(n.func.value,ast.Constant) and isinstance(n.func.value.value,str))


def python_candidates(text, wanted):
    tree=ast.parse(text)
    aliases=imports(tree)
    for n in ast.walk(tree):
        if isinstance(n,ast.ExceptHandler) and n.type is None and 'bare-except' in wanted:
            yield n.lineno, 'bare-except'
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda)) and 'mutable-default-arg' in wanted:
            for value in n.args.defaults + n.args.kw_defaults:
                if mutable(value):
                    yield value.lineno, 'mutable-default-arg'
        if isinstance(n,ast.Compare) and 'is-none-identity' in wanted:
            for left,op,right in zip([n.left]+n.comparators,n.ops,n.comparators):
                if isinstance(op,(ast.Eq,ast.NotEq)) and any(isinstance(v,ast.Constant) and v.value is None for v in (left,right)):
                    yield n.lineno, 'is-none-identity'
        if not isinstance(n,ast.Call):
            continue
        func=dotted(n.func)
        first,sep,rest=func.partition('.')
        name=aliases[first]+sep+rest if first in aliases else ''
        keys={k.arg:k.value for k in n.keywords}
        if name=='datetime.datetime.utcnow' and 'aware-utc' in wanted:
            yield n.lineno, 'aware-utc'
        if name=='time.time' and 'monotonic-elapsed' in wanted:
            yield n.lineno, 'monotonic-elapsed'
        if name in {'subprocess.'+m for m in ('run','Popen','call','check_output','check_call')} and 'shell-true-subprocess' in wanted:
            s=keys.get('shell')
            if isinstance(s,ast.Constant) and s.value is True:
                yield n.lineno, 'shell-true-subprocess'
        if name in {'requests.'+m for m in ('get','post','put','delete','patch','head','options','request')} and 'missing-timeout-requests' in wanted and None not in keys:
            t=keys.get('timeout')
            if t is None or (isinstance(t,ast.Constant) and t.value is None):
                yield n.lineno, 'missing-timeout-requests'
        if name=='yaml.load' and 'yaml-safe-loader' in wanted:
            loader=keys.get('Loader', n.args[1] if len(n.args)>1 else None)
            if dotted(loader).split('.')[-1] not in {'SafeLoader','CSafeLoader'}:
                yield n.lineno, 'yaml-safe-loader'
        if name in {'pickle.loads','pickle.load'} and 'pickle-loads-unsafe' in wanted:
            yield n.lineno, 'pickle-loads-unsafe'
        if func=='open' and 'open-missing-encoding' in wanted and None not in keys:
            mode_node=keys.get('mode', n.args[1] if len(n.args)>1 else None)
            is_binary=isinstance(mode_node,ast.Constant) and isinstance(mode_node.value,str) and 'b' in mode_node.value
            if not is_binary and 'encoding' not in keys and len(n.args)<4:
                yield n.lineno, 'open-missing-encoding'
        if 'sql-string-format' in wanted and isinstance(n.func,ast.Attribute) and n.func.attr in ('execute','executemany') and n.args and interpolated_sql(n.args[0]):
            yield n.lineno, 'sql-string-format'


# Mask comments, strings and backtick literals before scanning a small JS/TS subset.
# This is deliberately not a parser: regex literals, template interpolation,
# scope, JSX and arbitrary types cannot be analyzed reliably.
JS_MASK=re.compile(r"""//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:(?:\\[\s\S])|[^"\\])*"|\x27(?:(?:\\[\s\S])|[^\x27\\])*\x27|`(?:(?:\\[\s\S])|[^`\\])*`""")
JS_RX={
    'innerhtml-assignment':re.compile(r'\.innerHTML\s*=(?!=)'),
    'eval-usage':re.compile(r'(?<![\w$.])eval\s*\('),
    'unawaited-promise':re.compile(r'^\s*Promise\.(?:all|race|any|allSettled|resolve|reject)\('),
    'dangerously-set-innerhtml':re.compile(r'\bdangerouslySetInnerHTML\b'),
    'new-function-eval':re.compile(r'\bnew\s+Function\s*\('),
}


def javascript_candidates(text,wanted):
    safe=JS_MASK.sub(lambda m: ''.join('\n' if c=='\n' else ' ' for c in m[0]),text)
    for i,line in enumerate(safe.splitlines(),1):
        for name,r in JS_RX.items():
            if name in wanted and r.search(line):
                yield i,name


def expand_targets(values, wanted):
    allowed_ext=({'.py'} if wanted&PY_RULES else set())|(JS_EXT if wanted&JS_RULES else set())
    for value in values:
        path=Path(value)
        if path.is_dir():
            for child in sorted(path.rglob('*')):
                if any(part in SKIP_DIRS or part.startswith('.') for part in child.relative_to(path).parts):
                    continue
                if child.is_file() and child.suffix.lower() in allowed_ext:
                    yield child
        else:
            yield path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files',nargs='+')
    args=parser.parse_args()
    wanted=set(globals().get('RULES',()) or [globals().get('RULE')])
    if not wanted or not wanted<=CHECKS:
        print('Run the generated checker, which includes vetted rule IDs.',file=sys.stderr)
        return 2
    rc=0
    for path in expand_targets(args.files, wanted):
        value=str(path)
        try:
            ext=path.suffix.lower()
            if not path.is_file() or path.stat().st_size>2_000_000:
                raise ValueError
            if ext=='.py' and wanted&PY_RULES:
                with tokenize.open(str(path)) as stream:
                    found=sorted(set(python_candidates(stream.read(2_000_001),wanted)))
            elif ext in JS_EXT and wanted&JS_RULES:
                found=sorted(set(javascript_candidates(path.read_text(encoding='utf-8'),wanted)))
            else:
                raise ValueError
        except (OSError,SyntaxError,UnicodeError,LookupError,ValueError,RecursionError):
            print(f'{value}: unsupported or unreadable input for selected rules',file=sys.stderr)
            rc=2
            continue
        for lineno,name in found:
            print(f'{value}:{lineno}: review use under rule {name}')
            rc=max(rc,1)
    return rc


if __name__=='__main__':
    sys.exit(main())
