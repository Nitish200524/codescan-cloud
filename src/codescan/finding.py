"""Builds the finding dicts every analyzer returns (one shape for all languages)."""
from .rules import R, owasp_for

CONTEXT = 2          # lines of code shown above and below the hit
MAX_LINE = 200


def _clip(s):
    return s if len(s) <= MAX_LINE else s[:MAX_LINE] + '...'


def make(rule, line, lines, *, detail='', trace=(), confidence='high', severity=None, fixed_code=None,
         language='python', end_line=None, title=None, fix=None, why=None):
    """trace: iterable of (line, note). Secrets are never echoed back: the hit line is replaced."""
    meta = R[rule]
    line = max(1, min(line, max(1, len(lines))))
    hidden = rule == 'secret'
    code = '[secret hidden]' if hidden else (lines[line - 1].strip()[:160] if lines else '')
    ctx = []
    for n in range(max(1, line - CONTEXT), min(len(lines), line + CONTEXT) + 1):
        text = '[secret hidden]' if (hidden and n == line) else _clip(lines[n - 1].rstrip())
        ctx.append({'n': n, 'text': text, 'hit': n == line})
    steps = []
    for ln, note in trace:
        ln = max(1, min(ln, max(1, len(lines))))
        steps.append({'line': ln, 'note': note, 'code': '' if hidden else lines[ln - 1].strip()[:120]})
    return {
        'rule': rule,
        'title': title or meta['title'],
        'cwe': meta['cwe'],
        'owasp': owasp_for(meta['cwe']),
        'severity': severity or meta['severity'],
        'confidence': confidence,
        'line': line,
        'end_line': end_line or line,
        'code': code,
        'context': ctx,
        'why': why or meta['why'],
        'detail': detail,
        'trace': steps,
        'fix': fix or meta['fix'],
        'fixed_code': fixed_code,
        'language': language,
    }
