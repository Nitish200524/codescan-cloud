"""Command line: python -m codescan <file or folder> ... [--format text|json|sarif|markdown] [--ai ollama] [--fail-on high]"""
import argparse
import json
import os
import sys

from . import report, scan_files
from .langs import EXT, LABEL

SKIP_DIRS = {'.git', 'node_modules', 'venv', '.venv', '__pycache__', 'dist', 'build', '.aws-sam', 'vendor', 'target', '.next', 'bin', 'obj'}
MAX_BYTES = 200_000
SEV = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
COLOR = {'Critical': '\033[95m', 'High': '\033[91m', 'Medium': '\033[93m', 'Low': '\033[94m'}


def collect(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for n in sorted(names):
                    if os.path.splitext(n)[1].lower() in EXT:
                        files.append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            print(f'codescan: not found: {p}', file=sys.stderr)
    out = []
    for f in files:
        try:
            if os.path.getsize(f) > MAX_BYTES:
                print(f'codescan: skipped (over {MAX_BYTES // 1000} KB): {f}', file=sys.stderr)
                continue
            with open(f, encoding='utf8', errors='replace') as fh:
                out.append({'name': os.path.relpath(f).replace('\\', '/'), 'code': fh.read()})
        except OSError as e:
            print(f'codescan: cannot read {f}: {e}', file=sys.stderr)
    return out


def text_report(res, color):
    out = []
    for f in res['findings']:
        c, r = (COLOR.get(f['severity'], ''), '\033[0m') if color else ('', '')
        out.append(f"{c}{f['severity'].upper():8}{r} {f.get('file', '')}:{f['line']}  {f['title']}  [{f['cwe']}, confidence {f['confidence']}]")
        out.append(f"           {f['code']}")
        if f.get('detail'):
            out.append(f"           why here: {f['detail']}")
        for t in f.get('trace', []):
            out.append(f"             line {t['line']}: {t['note']}")
        out.append(f"           fix: {f['fix']}")
        if f.get('fixed_code'):
            out += ['           ' + ln for ln in f['fixed_code'].splitlines()]
        ai = f.get('ai')
        if ai:
            out.append(f"           AI ({ai['provider']}): {ai['verdict']}: {ai['explanation']}")
        out.append('')
    s = res['summary']
    out.append(f"score {res['score']}/100   " + '  '.join(f'{k} {v}' for k, v in s.items()) + f"   ({len(res['files'])} file(s))")
    return '\n'.join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='codescan', description='Local static code reviewer (taint tracking + access-control logic checks).')
    ap.add_argument('paths', nargs='+', help='files or folders')
    ap.add_argument('--format', choices=['text', 'json', 'sarif', 'markdown'], default='text')
    ap.add_argument('--language', help='force a language for all files (python, javascript, ...)')
    ap.add_argument('--fail-on', choices=list(SEV), help='exit 1 if a finding of this severity or worse exists')
    ap.add_argument('--ai', choices=['ollama', 'openai', 'anthropic'], help='add AI comments from this provider')
    ap.add_argument('--model', help='model name for --ai')
    ap.add_argument('--allow-remote', action='store_true', help='confirm that code may be sent to a remote AI API')
    ap.add_argument('--no-color', action='store_true')
    a = ap.parse_args(argv)
    files = collect(a.paths)
    if not files:
        print('codescan: nothing to scan (supported: ' + ', '.join(sorted(LABEL.values())) + ')', file=sys.stderr)
        return 2
    res = scan_files(files, a.language)
    if a.ai:
        from . import llm
        try:
            llm.review(res, {f['name']: f['code'] for f in files}, a.ai, a.model, a.allow_remote)
        except (PermissionError, ValueError) as e:
            print(f'codescan: AI skipped: {e}', file=sys.stderr)
    if a.format == 'json':
        print(json.dumps(res, indent=2))
    elif a.format == 'sarif':
        print(json.dumps(report.to_sarif(res), indent=2))
    elif a.format == 'markdown':
        print(report.to_markdown(res))
    else:
        print(text_report(res, sys.stdout.isatty() and not a.no_color))
    if a.fail_on and any(SEV.get(f['severity'].lower(), 9) <= SEV[a.fail_on] for f in res['findings']):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
