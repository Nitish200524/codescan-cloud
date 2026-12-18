"""Comment/string masking for brace-style languages (JS, TS, Java, Go, PHP, Ruby, C#, C, C++).

strip(code, lang) -> (nocomment, masked)
  nocomment: comments removed, strings untouched (used for secret detection and for showing code)
  masked:    comments removed AND string contents removed. Interpolated expressions inside strings
             (JS `${x}`, Ruby `#{x}`, C# `$"{x}"`, PHP "$x") are kept as ` + (x) + ` so that the taint code sees
             them as ordinary string concatenation. Line breaks are preserved, so line numbers stay valid.
"""
import re

HASH_COMMENT = {'ruby', 'php'}
SLASH_COMMENT = {'javascript', 'typescript', 'java', 'go', 'php', 'csharp', 'c', 'cpp'}
BACKTICK_TEMPLATE = {'javascript', 'typescript'}
REGEX_PREV = set('(,=:[!&|?{};+-*%<>~^')
SQL_LIT = re.compile(r'\b(select\s|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|union\s+select|\bwhere\s+\w|\border\s+by\b|\bfrom\s+\w)', re.I)
HTML_LIT = re.compile(r'<\s*/?\s*[a-zA-Z!][^>]*>?')
PHP_VAR = re.compile(r'\$\{?[A-Za-z_]\w*(?:->\w+|\[[^\]]*\])*\}?')


def _interp_js(s, i):
    """s[i] is just after '${'. Return (expr, new_index)."""
    depth, j = 1, i
    while j < len(s) and depth:
        if s[j] == '{':
            depth += 1
        elif s[j] == '}':
            depth -= 1
        j += 1
    return s[i:j - 1], j


def strip(code, lang):
    n = len(code)
    i = 0
    nc, mk = [], []
    last_sig = ''

    def both(x):
        nc.append(x)
        mk.append(x)

    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ''
        # comments
        if lang in SLASH_COMMENT and c == '/' and nxt == '/':
            while i < n and code[i] != '\n':
                i += 1
            continue
        if lang in SLASH_COMMENT and c == '/' and nxt == '*':
            j = code.find('*/', i + 2)
            j = n if j < 0 else j + 2
            both('\n' * code.count('\n', i, j))
            i = j
            continue
        if lang in HASH_COMMENT and c == '#' and not (lang == 'ruby' and nxt == '{'):
            while i < n and code[i] != '\n':
                i += 1
            continue
        if lang == 'ruby' and code.startswith('=begin', i) and (i == 0 or code[i - 1] == '\n'):
            j = code.find('\n=end', i)
            j = n if j < 0 else j + 5
            both('\n' * code.count('\n', i, j))
            i = j
            continue
        # regex literal (JS/TS) so that a '//' or quote inside it is not misread
        if lang in BACKTICK_TEMPLATE and c == '/' and nxt not in ('/', '*') and (last_sig == '' or last_sig in REGEX_PREV):
            j = i + 1
            in_cls = False
            while j < n and code[j] != '\n':
                if code[j] == '\\':
                    j += 2
                    continue
                if code[j] == '[':
                    in_cls = True
                elif code[j] == ']':
                    in_cls = False
                elif code[j] == '/' and not in_cls:
                    break
                j += 1
            if j < n and code[j] == '/':
                j += 1
                while j < n and code[j].isalpha():
                    j += 1
                nc.append(code[i:j])
                mk.append('/re/')
                last_sig = ')'
                i = j
                continue
        # strings
        if c in '"\'`':
            q = c
            triple = code.startswith(q * 3, i) and q != '`' and lang in ('java', 'csharp', 'php', 'ruby', 'go') and q == '"'
            raw_go = lang == 'go' and q == '`'
            csharp_dollar = lang == 'csharp' and i > 0 and code[i - 1] == '$' or (lang == 'csharp' and i > 1 and code[i - 2:i] in ('$@', '@$'))
            csharp_verbatim = lang == 'csharp' and i > 0 and code[i - 1] == '@' or (lang == 'csharp' and i > 1 and code[i - 2:i] in ('$@', '@$'))
            interp = (q == '`' and lang in BACKTICK_TEMPLATE) or (q == '"' and lang in ('ruby', 'php')) or csharp_dollar
            if lang in ('ruby', 'php') and q == "'":
                interp = False
            j = i + (3 if triple else 1)
            start = i
            parts = []   # interpolated expressions
            while j < n:
                ch = code[j]
                if triple:
                    if code.startswith('"""', j):
                        j += 3
                        break
                elif ch == q and not (csharp_verbatim and code[j + 1:j + 2] == q):
                    j += 1
                    break
                elif ch == q and csharp_verbatim:
                    j += 2
                    continue
                if ch == '\\' and not raw_go and not csharp_verbatim and q != '`' or ch == '\\' and q == '`' and lang in BACKTICK_TEMPLATE:
                    j += 2
                    continue
                if ch == '\n' and q != '`' and not triple and lang not in ('ruby', 'php') and not csharp_verbatim:
                    break        # unterminated: stop at line end so one bad quote cannot swallow the file
                if interp:
                    if lang in BACKTICK_TEMPLATE and ch == '$' and code[j + 1:j + 2] == '{':
                        expr, j2 = _interp_js(code, j + 2)
                        parts.append(expr)
                        j = j2
                        continue
                    if lang == 'ruby' and ch == '#' and code[j + 1:j + 2] == '{':
                        expr, j2 = _interp_js(code, j + 2)
                        parts.append(expr)
                        j = j2
                        continue
                    if lang == 'csharp' and ch == '{':
                        if code[j + 1:j + 2] == '{':
                            j += 2
                            continue
                        expr, j2 = _interp_js(code, j + 1)
                        parts.append(expr.split(':')[0])
                        j = j2
                        continue
                    if lang == 'php':
                        m = PHP_VAR.match(code, j)
                        if m and ch == '$':
                            parts.append(m.group(0).strip('{}'))
                            j = m.end()
                            continue
                        if ch == '{' and code[j + 1:j + 2] == '$':
                            expr, j2 = _interp_js(code, j + 1)
                            parts.append(expr)
                            j = j2
                            continue
                j += 1
            nc.append(code[start:j])
            lit = code[start:j]
            hint = '@SQL@' if SQL_LIT.search(lit) else ('@HTML@' if HTML_LIT.search(lit) else '')
            mk.append('"' + hint + ''.join(f'" + ({p.replace(chr(10), " ")}) + "' for p in parts) + '"' + '\n' * code.count('\n', start, j))
            last_sig = '"'
            i = j
            continue
        if c == "'" and lang in ('c', 'cpp', 'java', 'csharp', 'go'):
            pass
        both(c)
        if not c.isspace():
            last_sig = c
        i += 1
    return ''.join(nc), ''.join(mk)
