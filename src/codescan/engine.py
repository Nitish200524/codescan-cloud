"""Entry points: pick the right analyzer for a file and assemble the result."""
import ast

from . import report
from .finding import make
from .langs import detect_language, LABEL
from .specs import SECRET_FORMATS

SEV_RANK = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}


def _dedupe(findings):
    out, seen = [], set()
    for f in findings:
        k = (f['rule'], f['line'])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def _python_token_secrets(code):
    lines = code.splitlines()
    out = []
    for i, ln in enumerate(lines, 1):
        if ln.lstrip().startswith('#'):
            continue
        for name, rx in SECRET_FORMATS:
            if rx.search(ln):
                out.append(make('secret', i, lines, detail=f'A {name} is written into the source.', language='python'))
    return out


def analyze(code, language):
    """Raises SyntaxError for Python that does not parse."""
    if language == 'python':
        from .pyanalyzer import Analyzer
        out = Analyzer(code).run() + _python_token_secrets(code)
        lines = code.splitlines()
        from . import semantic
        semantic.python_extras(code, lines, lambda rule, line, **kw: out.append(make(rule, line, lines, language='python', **kw)))
        return out
    from .generic import analyze_generic
    return analyze_generic(code, language)


def scan_code(code, filename='', language=None):
    """Scan one file. Returns {language, score, summary, findings, lines}."""
    lang = detect_language(filename, code, language)
    findings = _dedupe(analyze(code, lang))
    findings.sort(key=lambda f: (SEV_RANK.get(f['severity'], 9), f['line']))
    for f in findings:
        if filename:
            f['file'] = filename
    return {'language': lang, 'label': LABEL.get(lang, lang), 'score': report.score(findings), 'summary': report.summary(findings),
            'findings': findings, 'lines': len(code.splitlines())}


def scan_files(files, language=None):
    """files: [{name, code, language?}]. Returns one combined result with a per-file list; files that fail to parse go to `errors`."""
    per, allf, errors = [], [], []
    for f in files:
        try:
            r = scan_code(f.get('code', ''), f.get('name', ''), f.get('language') or language)
        except SyntaxError as e:
            errors.append({'name': f.get('name', ''), 'error': f'Not valid Python (line {e.lineno}): {e.msg}'})
            continue
        except RecursionError:
            errors.append({'name': f.get('name', ''), 'error': 'File is too deeply nested to analyse'})
            continue
        per.append({'name': f.get('name', ''), 'language': r['language'], 'label': r['label'], 'score': r['score'], 'count': len(r['findings']), 'lines': r['lines']})
        allf += r['findings']
    allf.sort(key=lambda f: (SEV_RANK.get(f['severity'], 9), f.get('file', ''), f['line']))
    return {'score': report.score(allf), 'summary': report.summary(allf), 'findings': allf, 'files': per, 'errors': errors}


def scan(code):
    """Backwards-compatible: findings list for a Python snippet. Raises SyntaxError for invalid Python."""
    ast.parse(code)
    return scan_code(code, '', 'python')['findings']
