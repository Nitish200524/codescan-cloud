"""Measure the analyzers against the labelled corpus in benchmark/cases.

A source line ending in `# VULN: rule[, rule]` (or `// VULN: ...`) must produce that rule on that exact line.
Every finding on any other line counts as a false positive. Only findings with confidence 'medium' or 'high' count
(low-confidence hints are leads for a human, not verdicts).

This corpus was written by the author alongside the rules, so the numbers describe regression behaviour on known
cases. They are NOT an estimate of accuracy on other people's code.

    python benchmark/eval.py            # table
    python benchmark/eval.py --holdout  # the held-out set
    python benchmark/eval.py --reported # simple samples a user reported as missed (first run: 4 of 10 fully found)
    python benchmark/eval.py --json     # machine-readable
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from codescan import scan_code  # noqa: E402

MARK = re.compile(r'(?:#|//)\s*VULN:\s*([\w, ]+)\s*$')


def evaluate(min_conf=('medium', 'high'), folder='cases'):
    per, totals = {}, dict(tp=0, fp=0, fn=0)
    detail = {'missed': [], 'extra': []}
    for f in sorted((ROOT / 'benchmark' / folder).glob('*')):
        if f.suffix.lower() in ('.json', '.md'):
            continue
        code = f.read_text(encoding='utf8')
        expected = set()
        for i, line in enumerate(code.splitlines(), 1):
            m = MARK.search(line)
            if m:
                expected |= {(r.strip(), i) for r in m.group(1).split(',') if r.strip()}
        res = scan_code(code, f.name)
        got = {(x['rule'], x['line']) for x in res['findings'] if x['confidence'] in min_conf}
        lang = res['language']
        d = per.setdefault(lang, dict(tp=0, fp=0, fn=0, cases=0))
        d['tp'] += len(expected & got)
        d['fp'] += len(got - expected)
        d['fn'] += len(expected - got)
        d['cases'] += len(expected)
        for k, v in (('tp', len(expected & got)), ('fp', len(got - expected)), ('fn', len(expected - got))):
            totals[k] += v
        detail['missed'] += [f'{f.name}:{ln} {r}' for r, ln in sorted(expected - got, key=lambda x: x[1])]
        detail['extra'] += [f'{f.name}:{ln} {r}' for r, ln in sorted(got - expected, key=lambda x: x[1])]
    return per, totals, detail


def pr(d):
    p = d['tp'] / (d['tp'] + d['fp']) if d['tp'] + d['fp'] else 1.0
    r = d['tp'] / (d['tp'] + d['fn']) if d['tp'] + d['fn'] else 1.0
    return p, r


if __name__ == '__main__':
    folder = 'holdout' if '--holdout' in sys.argv else 'reported' if '--reported' in sys.argv else sys.argv[sys.argv.index('--folder') + 1] if '--folder' in sys.argv else 'cases'
    per, totals, detail = evaluate(folder=folder)
    if '--json' in sys.argv:
        print(json.dumps({'per_language': per, 'total': totals, **detail}, indent=2))
        sys.exit(0)
    print(f'{"language":12}{"expected":>9}{"found":>7}{"missed":>8}{"extra":>7}{"precision":>11}{"recall":>8}')
    for lang, d in sorted(per.items()):
        p, r = pr(d)
        print(f'{lang:12}{d["tp"] + d["fn"]:>9}{d["tp"]:>7}{d["fn"]:>8}{d["fp"]:>7}{p:>11.2f}{r:>8.2f}')
    p, r = pr(totals)
    print(f'{"ALL":12}{totals["tp"] + totals["fn"]:>9}{totals["tp"]:>7}{totals["fn"]:>8}{totals["fp"]:>7}{p:>11.2f}{r:>8.2f}')
    if detail['missed']:
        print('\nmissed:', *detail['missed'], sep='\n  ')
    if detail['extra']:
        print('\nextra (false positives):', *detail['extra'], sep='\n  ')
