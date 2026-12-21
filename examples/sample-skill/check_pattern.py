# Generated from the compiler rule library. Never code from a PR.
RULE = 'monotonic-elapsed'
"""Read-only, narrow AST checks of explicit Python file paths."""
import argparse
import ast
from pathlib import Path
import sys
import tokenize


def violations(tree):
    modules=set()
    classes=set()
    time_names=set()
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for item in n.names:
                if item.name==('datetime' if RULE=='aware-utc' else 'time'):
                    modules.add(item.asname or item.name)
        if isinstance(n,ast.ImportFrom) and n.level==0:
            for item in n.names:
                if n.module=='datetime' and item.name=='datetime':
                    classes.add(item.asname or item.name)
                if n.module=='time' and item.name=='time':
                    time_names.add(item.asname or item.name)
    def dotted(n):
        if isinstance(n,ast.Name):
            return n.id
        if isinstance(n,ast.Attribute):
            prefix=dotted(n.value)
            return prefix+'.'+n.attr if prefix else ''
        return ''
    banned=(classes and {k+'.utcnow' for k in classes} or set()) | {k+'.datetime.utcnow' for k in modules} if RULE=='aware-utc' else time_names | {k+'.time' for k in modules}
    return sorted({n.lineno for n in ast.walk(tree) if isinstance(n,ast.Call) and dotted(n.func) in banned})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('files',nargs='+')
    args=p.parse_args()
    rc=0
    for value in args.files:
        try:
            path=Path(value)
            if not path.is_file() or path.suffix!='.py' or path.stat().st_size>2_000_000:
                raise ValueError
            with tokenize.open(str(path)) as stream:
                tree=ast.parse(stream.read(2_000_001))
        except (OSError,SyntaxError,UnicodeError,LookupError,ValueError,RecursionError):
            print(f'{value}: could not parse bounded Python input',file=sys.stderr)
            rc=2
            continue
        for number in violations(tree):
            print(f'{value}:{number}: review use under rule {RULE}')
            rc=max(rc,1)
    return rc


if __name__=='__main__':
    sys.exit(main())
