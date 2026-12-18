"""Multi-language analyzer (JavaScript, TypeScript, Java, Go, PHP, Ruby, C#, C, C++).

There is no full parser for these languages. Instead:
  1. comments and string contents are removed (lexer.strip), so text inside strings cannot trigger rules;
  2. lines are joined into logical statements and function boundaries are tracked;
  3. tainted variables are followed inside each function: a value read from the request flows through assignments and
     string building into a dangerous call;
  4. request handlers get the same access-control / business-logic checks as the Python engine;
  5. pattern rules cover weak crypto, disabled TLS, hardcoded secrets, CORS, cookies and similar.

Limits: no type information, no flow between functions or files, no framework magic beyond the patterns in specs.py.
Findings from this engine are 'medium' confidence unless a tainted value visibly reaches a sink.
"""
import re

from . import lexer, semantic
from .finding import make
from .specs import SPECS, FIXES, SECRET_FORMATS

IDENT = re.compile(r'\$?[A-Za-z_]\w*')
ASSIGN = re.compile(r'^\s*(?:(?:export\s+)?(?:const|let|var|final|val|auto|readonly|static|public|private|protected|my|local)\s+)*'
                    r'(?:[\w<>\[\],.?*&:]+\s+)*?(\$?[A-Za-z_]\w*)\s*(:=|\+=|\|\|=|\?\?=|=(?![=~>]))\s*(.+)$', re.S)
SQL_WORDS = re.compile(r'@SQL@')
KEYWORDS = {'return', 'if', 'else', 'while', 'for', 'new', 'throw', 'await', 'yield', 'case', 'echo', 'print', 'raise', 'in'}
CONTROL = re.compile(r'^\s*(?:\}\s*)?(?:if|for|while|switch|catch|else|return|do|try|using|lock|foreach|elseif|unless|until|case|when|synchronized|finally)\b')
MAX_STMTS = 20000
MULTI = re.compile(r'^\s*(\$?[A-Za-z_]\w*)\s*,\s*\$?[A-Za-z_]\w*\s*(:=|=(?![=~>]))\s*(.+)$', re.S)
DESTRUCT = re.compile(r'^\s*(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.+)$', re.S)
# constructors / path builders: the object they return still carries the taint into the call that finally uses it
PASS_THROUGH = re.compile(r'path\.(?:join|resolve)|filepath\.Join|Path\.Combine|File\.(?:join|expand_path)|new\s+File\b|Paths\.get|Path\.of|new\s+(?:[\w.]+\.)?URL\b|new\s+Uri\b|URI\.create|new\s+\w*Command\b|new\s+ProcessBuilder|HttpRequestMessage|new\s+Http(?:Get|Post)|\.CommandText|ProcessStartInfo|\.(?:FileName|Arguments)\s*=|new\s+(?:FileInputStream|FileReader|FileOutputStream)')
CONSUMER_RULES = {'sql', 'cmd', 'path', 'ssrf', 'eval', 'pickle', 'nosql', 'xxe'}
COMPARE = re.compile(r'==|!=|\.equals\(|\.Equals\(|\bis\b|\bif\b|\bunless\b|\bwhere\b|\bcompare|\bnot\b|\.eq\(|\bEquals\b|<>')
RESPONSE_STMT = re.compile(r'\breturn\b|\bthrow\b|\braise\b|\bres\.|\bresponse\.|\breply\.|http\.Error|\babort\b|\bhalt\b|BadRequest|NotFound|Conflict\s*\(|Forbid|Unauthorized|\bstatus\s*\(|\brender\b|\bredirect')


def balance(text):
    d = 0
    for ch in text:
        if ch in '([':
            d += 1
        elif ch in ')]':
            d -= 1
    return d


def logical_statements(masked, lang, spans=None):
    """[(line_no, text)] with continuation lines joined; spans[start] = last line of that statement."""
    lines = masked.split('\n')
    out, buf, start, depth = [], [], 0, 0
    for idx, ln in enumerate(lines, 1):
        s = ln.strip()
        if not s and not buf:
            continue
        if not buf:
            start = idx
        buf.append(s)
        depth += balance(s)
        joined = ' '.join(buf)
        obj_open = re.search(r'(\(|,|(?<![=>])=(?!>)|:|\[|\breturn|\bin|\bof)\s*\{$', s)
        is_block_open = (s.endswith('{') and not obj_open) or s in ('{', '}')
        last = s[-1:] if s else ''
        cont = depth > 0 or (last in '+-*/,.&|?:=' and not s.endswith(('++', '--', '=>')) and not is_block_open)
        nxt = lines[idx].strip() if idx < len(lines) else ''
        if (nxt[:1] in ('.', '+', '?') and not nxt.startswith(('++', '--', '??'))) or nxt.startswith(('&&', '||')):
            cont = True if lang != 'ruby' else cont
        if is_block_open or (s.endswith((';', '}', '{')) and depth <= 0):
            cont = False
        if cont and len(buf) < 14:
            continue
        out.append((start, joined))
        if spans is not None:
            spans[start] = idx
        buf, depth = [], 0
        if len(out) > MAX_STMTS:
            break
    if buf:
        out.append((start, ' '.join(buf)))
        if spans is not None:
            spans[start] = len(lines)
    return out


def call_args(text, start):
    d, i = 1, start
    while i < len(text) and d:
        if text[i] in '([{':
            d += 1
        elif text[i] in ')]}':
            d -= 1
        i += 1
    return text[start:i - 1] if d == 0 else text[start:]


def split_args(args):
    out, d, cur = [], 0, []
    for ch in args:
        if ch in '([{':
            d += 1
        elif ch in ')]}':
            d -= 1
        if ch == ',' and d == 0:
            out.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if ''.join(cur).strip():
        out.append(''.join(cur).strip())
    return out


class Region:
    def __init__(self, name, line, depth, header=''):
        self.name, self.line, self.depth, self.header = name, line, depth, header
        self.env = {}
        self.stmts = []
        self.opened = False
        self.handler = False
        self.method = ''
        self.sqlish = set()
        self.loads, self.money, self.effects = [], [], []


class Generic:
    def __init__(self, code, lang):
        self.lang = lang
        self.sp = SPECS[lang]
        self.nocomment, self.masked = lexer.strip(code, lang)
        self.lines = code.splitlines()
        self.nc_lines = self.nocomment.split('\n')
        self.findings = []
        self.seen = set()
        self.spans = {}
        self.stmts = logical_statements(self.masked, lang, self.spans)
        self.js = lang in ('javascript', 'typescript')
        sp = self.sp
        self.file_principal = bool(sp['file_principal_rx'] and sp['file_principal_rx'].search(self.masked))
        self.file_admin = bool(sp['file_admin_rx'] and sp['file_admin_rx'].search(self.masked))
        self.file_handler = bool(sp['file_handler_rx'] and sp['file_handler_rx'].search(self.masked))
        self.header_principal = sp.get('header_principal_rx')
        self.is_cpp_like = lang in ('c', 'cpp')
        self.cur_region = None
        self.stmt_hits = {}
        self.cur_match = ''
        self.func_starts = self._func_starts()

    # ---- helpers -------------------------------------------------------------------------------
    def raw(self, line):
        end = self.spans.get(line, line)
        return ' '.join(x.strip() for x in self.nc_lines[line - 1:end])

    def _func_starts(self):
        out = []
        n = len(self.stmts)
        for i, (line, text) in enumerate(self.stmts):
            next_open = i + 1 < n and self.stmts[i + 1][1].strip() == '{'
            try:
                if self.match_func(text, next_open) is not None or (self.lang == 'ruby' and re.match(r'def\s', text)):
                    out.append(line)
            except Exception:  # nosec B112 - analysis must survive odd input
                continue
        return out

    def window(self, line, n=30):
        """Source text of the function that contains `line` (falls back to +-n lines)."""
        before = [s for s in self.func_starts if s <= line]
        after = [s for s in self.func_starts if s > line]
        if before:
            start, end = before[-1], (after[0] - 1 if after else len(self.nc_lines))
            return '\n'.join(self.nc_lines[start - 1:end])
        return '\n'.join(self.nc_lines[max(0, line - n - 1):line + n])

    def emit(self, rule, line, **kw):
        if (rule, line) in self.seen:
            return
        self.seen.add((rule, line))
        kw.setdefault('fixed_code', FIXES.get((rule, self.lang)) or FIXES.get((rule, '*')))
        self.findings.append(make(rule, line, self.lines, language=self.lang, **kw))

    def source_in(self, text):
        m = self.sp['source_rx'].search(text)
        return m.group(0) if m else None

    def tainted(self, text, env, rule):
        sp = self.sp
        san = sp['sanitizers'].get(rule)
        if san and san.search(text):
            return None
        numeric_clean = rule not in ('amount', '*') and sp['numeric_rx'].search(text)
        src = self.source_in(text)
        if src:
            if numeric_clean:
                return None
            return {'steps': [('source', src)], 'clean': set(), 'obj': self.is_obj(text)}
        for m in IDENT.finditer(text):
            name = m.group(0)
            if m.start() > 0 and text[m.start() - 1] in '.' and self.lang != 'php':
                continue
            if m.start() > 1 and text[m.start() - 2:m.start()] == '->':
                continue
            t = env.get(name)
            if t is not None and rule not in t['clean']:
                if numeric_clean:
                    return None
                return t
        return None

    def is_obj(self, text):
        t = text.strip().rstrip(';')
        sp = self.sp
        try:
            rx = re.compile('(?:' + sp['source_rx'].pattern + r')(?:\(\))?(?:\.json\(\))?')
            if rx.fullmatch(t):
                return True
            if self.lang == 'ruby' and re.fullmatch(r'params(?:\[[^\]]*\])+', t):
                return True
        except re.error:
            pass
        return False

    # ---- binding ------------------------------------------------------------------------------
    def bind(self, region, line, text):
        text = self.norm(text)
        dm = DESTRUCT.match(text) if self.js else None
        if dm and self.source_in(dm.group(2)):
            for part in dm.group(1).split(','):
                nm = re.split(r'[:=]', part.strip())[-1 if ':' in part else 0].strip()
                if re.fullmatch(r'[A-Za-z_$][\w$]*', nm or '-'):
                    region.env[nm] = {'steps': [(line, f'`{dm.group(2).strip()[:40]}` (user-controlled input)'), (line, f'assigned to `{nm}`')], 'clean': set(), 'obj': False}
            return
        m = ASSIGN.match(text)
        if not m:
            return
        name, op, rhs = m.group(1), m.group(2), m.group(3)
        if name in KEYWORDS:
            return
        if SQL_WORDS.search(rhs):
            region.sqlish.add(name)
        elif op == '+=' and name in region.sqlish:
            pass
        elif any(i.group(0) in region.sqlish for i in IDENT.finditer(rhs)) and ('+' in rhs or 'format' in rhs.lower()):
            region.sqlish.add(name)
        t = None
        src = self.source_in(rhs)
        if src:
            t = {'steps': [(line, f'`{src.strip()[:40]}` (user-controlled input)'), (line, f'assigned to `{name}`')], 'clean': set(), 'obj': self.is_obj(rhs)}
        else:
            for mm in IDENT.finditer(rhs):
                if mm.start() > 0 and rhs[mm.start() - 1] == '.' and self.lang != 'php':
                    continue
                if mm.start() > 1 and rhs[mm.start() - 2:mm.start()] == '->':
                    continue
                e = region.env.get(mm.group(0))
                if e is not None:
                    t = {'steps': (e['steps'] + [(line, f'assigned to `{name}`')])[-6:], 'clean': set(e['clean']), 'obj': e.get('obj', False) and rhs.strip() == mm.group(0)}
                    break
        if t is None:
            if op in ('=', ':='):
                region.env.pop(name, None)
            return
        if self.sp['numeric_rx'].search(rhs):
            t['clean'] = set(self.sp['all_rules'])
        for rule, rx in self.sp['sanitizers'].items():
            if rx.search(rhs):
                t['clean'].add(rule)
        region.env[name] = t

    @staticmethod
    def norm(text):
        m = MULTI.match(text)
        return f'{m.group(1)} {m.group(2)} {m.group(3)}' if m and '(' not in m.group(1) else text

    # ---- function / region detection --------------------------------------------------------------
    def match_func(self, text, next_open):
        sp = self.sp
        if CONTROL.match(text):
            return None
        if not ('{' in text or next_open or self.lang == 'ruby'):
            return None
        if self.js and re.match(r'^\s*(?:export\s+)?(?:default\s+)?(?:class|interface|enum|namespace)\b', text):
            return None
        for rx in sp['func_rxs']:
            m = rx.search(text)
            if m:
                gd = m.groupdict()
                name = gd.get('name') or ''
                if self.is_cpp_like and name in ('if', 'for', 'while', 'switch', 'sizeof', 'return'):
                    return None
                if self.lang == 'java' and re.match(r'^\s*(?:new|return|throw|else)\b', text):
                    return None
                return name, gd.get('params') or ''
        return None

    def header_context(self, line, header):
        above = []
        i = line - 2
        while i >= 0 and i >= line - 8:
            s = self.nc_lines[i].strip() if i < len(self.nc_lines) else ''
            if s.startswith(('@', '[', '#[')) or (s.startswith('//') is False and re.match(r'^\w+\s*\(.*\)\s*,?$', s) and s.startswith('Route')):
                above.append(s)
                i -= 1
            elif not s:
                i -= 1
            else:
                break
        return ' '.join(reversed(above)) + ' ' + header

    def setup_region(self, r, header, params, line):
        sp = self.sp
        ctx = self.header_context(line, header)
        rt = sp['route_rx'].search(ctx)
        if rt:
            r.handler = True
            gd = rt.groupdict()
            r.method = (gd.get('method') or gd.get('method2') or '').upper()
        if sp['handler_param_rx'] is not None and sp['handler_param_rx'].search(header):
            r.handler = True
        if sp['request_param_rx'] is not None and sp['request_param_rx'].search(header):
            r.handler = True
        if self.lang == 'ruby':
            if self.file_handler and re.search(r'\b(?:show|index|create|update|destroy|edit|new|refund|pay|cancel|\w+)\b', r.name):
                r.handler = r.handler or True
        scan_text = (params + ')') if params else header
        for pm in sp['param_rx'].finditer(scan_text):
            nm = pm.groupdict().get('name')
            typ = (pm.groupdict().get('type') or '').strip()
            if not nm:
                continue
            explicit = bool(re.search(r'@(?:RequestParam|PathVariable|RequestBody|RequestHeader|ModelAttribute|CookieValue|QueryParam|PathParam|FormParam|Param|Query|Body|Headers)|\[From(?:Query|Body|Route|Form|Header)', pm.group(0)))
            if not explicit and not r.handler:
                continue
            if sp['skip_param_rx'] is not None and (sp['skip_param_rx'].search(typ) or sp['skip_param_rx'].search(nm)):
                continue
            if self.lang == 'csharp' and not explicit and typ in ('', 'var', 'new', 'return'):
                continue
            if self.lang == 'php' and typ and typ[0].isupper():
                continue
            if explicit:
                r.handler = True
            clean = set(sp['all_rules']) if sp['numeric_type_rx'].search(typ) else set()
            if self.lang == 'php':
                nm = '$' + nm
            r.env[nm] = {'steps': [(line, f'HTTP parameter `{nm}`' + (f' (type {typ})' if typ else ''))], 'clean': clean, 'obj': False}

    # ---- main loop ----------------------------------------------------------------------------
    def run(self):
        lang = self.lang
        depth = 0
        top = Region('<file>', 1, -1)
        stack = [top]
        self.top = top
        done = []
        n = len(self.stmts)
        for i, (line, text) in enumerate(self.stmts):
            cur = stack[-1]
            next_open = i + 1 < n and self.stmts[i + 1][1].strip() == '{'
            opens = closes = 0
            fn = None
            if lang == 'ruby':
                kw = re.match(r'(def|class|module|if|unless|while|until|case|begin|for)\b', text)
                do_end = bool(re.search(r'\bdo(\s*\|[^|]*\|)?\s*$', text))
                if re.match(r'end\b', text):
                    closes = 1
                if kw and not closes:
                    depth += 1
                    opens = 1
                if do_end:
                    depth += 1
                    opens = 1
                m = re.match(r'def\s+(?:self\.)?(\w+[?!]?)\s*(?:\(([^)]*)\))?', text)
                if m:
                    fn = (m.group(1), m.group(2) or '')
                else:
                    ms = re.match(r'(get|post|put|patch|delete)\s+""[^\n]*?\bdo\b', text)
                    if ms:
                        fn = (ms.group(1), '')
            else:
                opens, closes = text.count('{'), text.count('}')
                fn = self.match_func(text, next_open)
            if fn is not None:
                rdepth = depth - 1 if lang == 'ruby' else depth
                r = Region(fn[0] or '<anon>', line, rdepth, text)
                if self.js:
                    r.env = {k: dict(v) for k, v in cur.env.items()}
                self.setup_region(r, text, fn[1], line)
                if lang == 'ruby':
                    ms = re.match(r'(get|post|put|patch|delete)\s+""', text)
                    if ms:
                        r.handler, r.method = True, ms.group(1).upper()
                    elif re.match(r'def\s+(?:create|update|destroy|delete)\b', text):
                        r.method = 'POST'
                stack.append(r)
                cur = r
            cur.stmts.append((line, text))
            self.visit(cur, line, text)
            if lang != 'ruby':
                depth += opens - closes
                if depth > cur.depth and (opens or cur.opened):
                    cur.opened = True
            else:
                depth -= closes
            while len(stack) > 1:
                top_r = stack[-1]
                if lang == 'ruby':
                    popped = bool(closes) and depth <= top_r.depth
                else:
                    popped = top_r.opened and depth <= top_r.depth and closes > 0
                    if not popped and not top_r.opened and opens and closes and depth <= top_r.depth:
                        popped = True
                if not popped:
                    break
                stack.pop()
                if self.js and not top_r.handler and stack:
                    parent = stack[-1]
                    parent.stmts += top_r.stmts
                    parent.loads += top_r.loads
                    parent.money += top_r.money
                    parent.effects += top_r.effects
                    for k, v in top_r.env.items():
                        parent.env.setdefault(k, v)
                else:
                    done.append(top_r)
        done += stack[1:]
        done.append(top)
        for r in done:
            try:
                self.logic(r)
            except Exception:  # nosec B110 - analysis must survive odd input
                pass
            try:
                semantic.region_checks(self, r)
            except Exception:  # nosec B110 - analysis must survive odd input
                pass
        try:
            semantic.c_overflow(self)
        except Exception:  # nosec B110 - analysis must survive odd input
            pass
        return self.findings

    # ---- per statement ------------------------------------------------------------------------
    def visit(self, region, line, text):
        self.cur_region = region
        sp = self.sp
        raw = self.raw(line)
        self.stmt_hits = {}
        for rule, rx, opts in sp['sinks']:
            for m in rx.finditer(text):
                self.cur_match = m.group(0)
                try:
                    self.check_sink(region, rule, opts, m, line, text, raw)
                except Exception:  # nosec B112 - analysis must survive odd input
                    continue
        am = ASSIGN.match(self.norm(text))
        consumer_hits = {r for r, passthru in self.stmt_hits.items() if r in CONSUMER_RULES and not passthru}
        if consumer_hits and am:
            region.env.pop(am.group(1), None)         # the result of a query / command / read is not request data
        else:
            self.bind(region, line, text)
            if am and self.stmt_hits and am.group(1) in region.env:
                region.env[am.group(1)]['clean'] |= set(self.stmt_hits)    # report a flow once
        self.out_params(region, line, text)
        semantic.visit(self, region, line, text, raw)
        self.collect_facts(region, line, text)
        for rule, rx, detail in sp['lexical']:
            if rx.search(text):
                self.emit(rule, line, detail=detail)
        for rule, rx, detail in sp['lexical_raw']:
            if rx.search(raw):
                if rule == 'secret':
                    mm = rx.search(raw)
                    val = raw[mm.start():mm.end()]
                    if re.search(r'(changeme|change_me|example|your[_-]|xxx|<.+>|todo|dummy|sample|placeholder|\*{3,}|\$\{|%\(|process\.env|getenv|environ|ENV\[)', val, re.I):
                        continue
                self.emit(rule, line, detail=detail)

    def out_params(self, region, line, text):
        for rx, idx, mode in self.sp['out_params']:
            m = rx.search(text)
            if not m:
                continue
            args = split_args(call_args(text, m.end()))
            if len(args) <= idx:
                continue
            dst = IDENT.search(args[idx])
            if not dst:
                continue
            others = ' '.join(a for j, a in enumerate(args) if j != idx)
            if mode == 'always':
                region.env[dst.group(0)] = {'steps': [(line, f'`{dst.group(0)}` is filled from user input by `{m.group(0).strip("( ")}`')], 'clean': set(), 'obj': False}
            else:
                t = self.tainted(others, region.env, '*')
                if t is not None:
                    region.env[dst.group(0)] = {'steps': (t['steps'] + [(line, f'copied into `{dst.group(0)}`')])[-6:], 'clean': set(t['clean']), 'obj': False}

    def pick_arg(self, opts, m, text):
        which = opts.get('arg', 0)
        if opts.get('assign'):
            return text[m.end():]
        if opts.get('before'):
            return text[:m.start()]
        if text[m.end() - 1:m.end()] == '(':
            args = call_args(text, m.end())
        else:
            args = text[m.end():]
        if which == 'all':
            return args
        argl = split_args(args)
        if which == 'sqlarg':
            for a in argl:
                if '@SQL@' in a:
                    return a
            return argl[0] if argl else ''
        return argl[which] if len(argl) > which else (args if not argl else '')

    def check_sink(self, region, rule, opts, m, line, text, raw):
        sp = self.sp
        if opts.get('require') and not re.search(opts['require'], raw, re.I):
            return
        if opts.get('skip') and re.search(opts['skip'], text):
            return
        if opts.get('window_skip') and re.search(opts['window_skip'], self.window(line, 40)):
            return
        if opts.get('guard') and sp['path_guard_rx'] is not None and sp['path_guard_rx'].search(self.window(line, 12)):
            return
        a0 = self.pick_arg(opts, m, text)
        if not a0.strip() and not opts.get('always'):
            return
        t = self.tainted(a0, region.env, rule)
        has_ident = bool(re.search(r'[A-Za-z_$]\w*', re.sub(r'"[^"]*"', '', a0)))
        dynamic = bool(re.search(r'\+|\bformat\b|Sprintf|%s|\$\{|#\{', a0)) and has_ident
        conf = opts.get('confidence', 'high')
        msg = sp['messages'].get(rule, '')
        if not t and self.known_clean(a0, region.env, rule):
            return
        if opts.get('list_form_safe') and not t:
            parts = split_args(a0)
            if len(parts) > 1 and parts[0].startswith('"'):
                return
        if opts.get('list_form_safe') and t:
            parts = split_args(a0)
            if len(parts) > 1 and parts[0].startswith('"') and not self.tainted(parts[0], region.env, rule):
                # command given as a literal followed by separate arguments: no shell, so only argument injection is possible
                conf = 'low'

        if rule == 'sql':
            var_built = any(i.group(0) in region.sqlish for i in IDENT.finditer(a0))
            sqlish = '@SQL@' in a0 or var_built
            callee = m.group(0).rstrip('( ')
            query_like = bool(re.search(r'(?:query|execute|exec|raw|Query|Exec|Raw)$', callee))
            if opts.get('strict'):
                hash_like = bool(re.match(r'\s*(?:\{|\w+:\s|:\w+\s*=>|\w+\s*=>)', a0)) or not a0.strip()
                if hash_like or (opts.get('dynamic_only') and not dynamic):
                    return
                if t:
                    self.hit(rule, line, t, msg, text, conf)
                elif dynamic:
                    self.emit(rule, line, confidence='medium', trace=[(line, 'SQL text built at run time')],
                              detail='The query string is built from non-constant parts. No user-controlled source was traced to it; check where the inserted values come from.')
                return
            if t and (sqlish or query_like):
                self.hit(rule, line, t, msg, text, conf)
            elif sqlish and (dynamic or var_built) and (dynamic or '@SQL@' not in a0):
                self.emit(rule, line, confidence='medium', trace=[(line, 'SQL text built at run time')],
                          detail='The query is built from non-constant parts. No user-controlled source was traced to it; check where the inserted values come from.')
            return
        if rule == 'xss':
            if opts.get('plain_echo'):
                # res.send(<tainted string>) is served as text/html by Express: reflected XSS (objects go out as JSON, so skip whole-object echoes)
                if t and not self.is_obj(a0) and not t.get('obj') and re.search(r'[\w$]', a0) and not re.match(r'\s*[\[{]', a0):
                    self.hit(rule, line, t, msg, text, 'medium')
                return
            if opts.get('dynamic_html'):
                if t and ('@HTML@' in a0 or dynamic):
                    self.hit(rule, line, t, msg, text, conf)
                return
            if t:
                self.hit(rule, line, t, msg, text, conf)
            return
        if rule == 'nosql':
            if t and re.search(r'body|query', ' '.join(str(s[1]) for s in t['steps']) + a0) and not re.search(r'^\s*(?:req|request)\.params\b', a0):
                self.hit(rule, line, t, msg, text, 'medium')
            return
        if rule == 'massassign':
            argl = split_args(a0)
            for a in argl:
                tt = self.tainted(a, region.env, rule)
                if tt is not None and (self.is_obj(a) or (re.fullmatch(r'[A-Za-z_$]\w*', a.strip() or '-') and tt.get('obj'))):
                    privileged = bool(re.search(r'user|account|member|profile|admin|customer|employee|role', text + ' ' + region.header + ' ' + ' '.join(l['text'] for l in region.loads), re.I))
                    self.hit(rule, line, tt, msg + (' Here the model holds identity data, so a client can send `role=admin` (privilege escalation) or change another account\'s fields.' if privileged else ''),
                             text, 'medium', 'High' if privileged else None)
                    return
            return
        if t:
            if rule == 'cmd' and opts.get('arg') != 'all' and False:
                return
            self.hit(rule, line, t, opts.get('msg') or msg, text, conf)
            return
        if opts.get('always'):
            if rule == 'eval' and not (dynamic or has_ident):
                return
            if rule in ('pickle', 'xxe', 'eval') or dynamic:
                self.emit(rule, line, confidence='medium',
                          detail={'pickle': 'This deserialiser can run code or build arbitrary objects. No user-controlled source was traced to it; make sure the bytes always come from you.',
                                  'xxe': 'This XML parser is created without turning external entities off.',
                                  'eval': 'Code is generated from a non-constant value. No user-controlled source was traced to it.'}.get(rule, msg))
            return
        if rule == 'cmd' and dynamic:
            self.emit(rule, line, confidence='medium', detail='A command is built from non-constant parts. No user-controlled source was traced to it.')

    @staticmethod
    def known_clean(a0, env, rule):
        """Every variable in the expression is known and already neutralised for this rule (parseInt, numeric parameter type, ...)."""
        names = [m.group(0) for m in IDENT.finditer(re.sub(r'"[^"]*"', '""', a0)) if not re.match(r'\s*\(', a0[m.end():m.end() + 2]) and m.group(0) not in KEYWORDS | {'SQL', 'HTML', 'String', 'format', 'new'}]
        names = [n for n in names if not n.startswith('@')]
        return bool(names) and all(env.get(n) is not None and rule in env[n]['clean'] for n in names)

    def hit(self, rule, line, t, detail, text, confidence='high', severity=None):
        trace = []
        for ln, note in t['steps']:
            trace.append((line, f'`{str(note).strip()[:40]}` (user-controlled input)') if ln == 'source' else (ln, note))
        trace.append((line, 'reaches the dangerous call: ' + ' '.join(text.split())[:80]))
        self.emit(rule, line, detail=detail, trace=trace, confidence=confidence, **({'severity': severity} if severity else {}))
        self.stmt_hits[rule] = bool(PASS_THROUGH.search(getattr(self, 'cur_match', '')))

    # ---- facts and logic ---------------------------------------------------------------------
    def collect_facts(self, region, line, text):
        sp = self.sp
        m = sp['load_rx'].search(text)
        if m:
            args = call_args(text, m.end()) if text[m.end() - 1:m.end()] == '(' else text[m.end():]
            t = self.tainted(args, region.env, '*')
            if t is not None:
                am = ASSIGN.match(self.norm(text))
                region.loads.append(dict(line=line, text=text, var=am.group(1) if am else None, taint=t, args=args))
        mm = sp['money_rx'].search(text) if text != region.header else None
        if mm and text[mm.end() - 1:mm.end()] == '(':
            args = call_args(text, mm.end())
            t = self.tainted(args, region.env, 'amount')
            if t is not None:
                region.money.append(dict(line=line, text=text, args=args, taint=t, call=mm.group(0)))
        if text != region.header and sp['effect_rx'].search(text) and not RESPONSE_STMT.search(text):
            region.effects.append((line, text))

    def logic(self, r):
        sp = self.sp
        body = ' '.join(t for _, t in r.stmts)
        raw_body = ' '.join(self.raw(l) for l, _ in r.stmts)
        if not r.handler:
            if not (sp['source_rx'].search(body) and sp['route_hint_rx'].search(body)):
                return
            if self.lang == 'ruby' and not self.file_handler:
                return
        ctx = self.header_context(r.line, r.header)
        has_principal = (self.file_principal or bool(sp['principal_rx'].search(raw_body)) or bool(sp['principal_rx'].search(ctx))
                         or bool(self.header_principal and self.header_principal.search(ctx)))
        body_principal = bool(sp['principal_rx'].search(raw_body))
        admin = self.file_admin or bool(sp['admin_rx'].search(raw_body)) or bool(sp['admin_rx'].search(ctx))
        write = (r.method in ('POST', 'PUT', 'PATCH', 'DELETE') or bool(sp['write_rx'].search(body)) or bool(sp['write_name_rx'].search(r.name))
                 or bool(re.search(r'\b(?:post|put|patch|delete)\b', r.header, re.I)) or bool(re.search(r'(?:Post|Put|Patch|Delete)(?:Mapping)?\b|HttpPost|HttpPut|HttpDelete|HttpPatch', ctx)))
        # 1. IDOR / BOLA
        for ld in r.loads:
            scoped = bool(sp['principal_rx'].search(ld['text']))
            owner_cmp = any(sp['owner_rx'].search(t) and sp['principal_rx'].search(self.raw(l)) and COMPARE.search(t) and not sp['effect_rx'].search(t)
                            for l, t in r.stmts if l != ld['line'])
            catalog = bool(re.search(r'\b(?:Product|Category|Catalog|Article|Blog|Movie|Book|Course|Menu|Brand|Tag|Country|City|Genre)s?\b|productId|product_id', ld['text']))
            if has_principal and not scoped and not owner_cmp and not admin and not catalog:
                self.emit('bola', ld['line'], confidence='high' if (write and body_principal) else 'medium',
                          detail=f'`{" ".join(ld["text"].split())[:80]}` loads a record by an id taken from the request, and the handler runs for a logged-in user, '
                                 'but nothing compares the record\'s owner with that user. Any authenticated user can pass another user\'s id.',
                          trace=list(self._trace(ld['taint'], ld['line'])) + [(ld['line'], 'record loaded by that id with no ownership check afterwards')])
                break
            public = bool(sp['public_rx'].search(r.name + ' ' + re.sub(r'\b(?:public|private|protected)\b', '', self.raw(r.line))))
            owned = bool(semantic.OWNED_NOUN.search(ld['text'] + ' ' + r.name + ' ' + self.raw(r.line) + ' ' + r.header))
            if not has_principal and write and not public:
                self.emit('noauth', ld['line'], confidence='high' if owned else 'medium', **({'severity': 'High'} if owned else {}),
                          detail=f'`{r.name}` changes or deletes a record chosen by an id from the request, but no authenticated user is referenced anywhere in the handler or its file. '
                                 'Anyone who can reach the URL can do it, and nothing checks that the record belongs to the caller.',
                          trace=list(self._trace(ld['taint'], ld['line'])))
                break
            id_like = bool(re.search(r'\bid\b|_id\b|Id\b|ID\b|\[:id\]|\bfind\s*\(|\.findById|\bget\w*ById', ld['text'] + ' ' + ld['args']))
            if not has_principal and not write and owned and id_like and not public and not admin:
                self.emit('bola', ld['line'], confidence='medium',
                          detail=f'`{r.name}` returns a record chosen by an id from the request, and neither authentication nor an ownership check exists in the handler or its file. '
                                 'Anyone can read every record by counting ids (1, 2, 3 ...).',
                          trace=list(self._trace(ld['taint'], ld['line'])) + [(ld['line'], 'record loaded and returned with no check of who is asking')])
                break
        # 2. client-controlled money amount
        for mn in r.money:
            idents = [i.group(0) for i in IDENT.finditer(mn['args']) if len(i.group(0)) > 1]
            names = [i for i in idents if i in r.env] or [i for i in idents if re.search(r'amount|total|price|sum|value|qty|fee|credit|balance|cents|money', i, re.I)] or idents[-1:]
            checked = False
            for l, t in r.stmts:
                if l == mn['line'] or t == r.header:
                    continue
                if re.search(r'(?<![<>=!-])(?:<=?|>=?)(?![<>])|\bmin\b|\bmax\b|Math\.(?:min|max)|clamp|\babs\s*\(|compareTo|CompareTo|signum|\bpositive\?|\bgt\b|\blt\b|\bgte\b|\blte\b', t) and \
                        any(re.search(r'(?<![\w$])' + re.escape(n) + r'\b', t) for n in names):
                    checked = True
                    break
            if checked:
                continue
            if not re.search(r'amount|total|price|sum|value|qty|fee|credit|balance|refund|req|params|body|input|cents|money', mn['args'], re.I):
                continue
            self.emit('amount', mn['line'], detail=f'The amount `{" ".join(mn["args"].split())[:50]}` comes from the request and goes to `{mn["call"].strip("( ")}` with no upper-bound or sign check '
                                                    'against the server-side value. The client can ask for more than the original total, or a negative number.',
                      trace=list(self._trace(mn['taint'], mn['line'])) + [(mn['line'], 'used as a money amount here')])
            break
        # 3. check-then-act race
        if write and not sp['atomic_rx'].search(raw_body):
            for l, t in r.stmts:
                m = sp['state_check_rx'].search(t)
                if not m:
                    continue
                obj, attr = m.group('obj'), m.group('attr')
                eff = [(el, et) for el, et in r.effects if el > l]
                wr_rx = re.compile(r'(?<![\w$])' + re.escape(obj) + r'(?:\.|->|\[[\'":]?)' + re.escape(attr) + r'[\'"\]]?\s*=(?![=~>])|(?<![\w$])' + re.escape(obj) +
                                   r'(?:\.|->)(?:set_?' + re.escape(attr) + r'|update\w*|update_attribute|assign\w*)\s*\(', re.I)
                wr = [(wl, wt) for wl, wt in r.stmts if wl > l and wr_rx.search(wt)]
                if eff and wr and wr[0][0] > eff[0][0]:
                    self.emit('race', eff[0][0], confidence='medium',
                              detail=f'`{obj}.{attr}` is checked (line {l}), then a side effect runs (line {eff[0][0]}), and the state is only updated afterwards (line {wr[0][0]}). '
                                     'Two simultaneous requests both pass the check and both perform the action.',
                              trace=[(l, 'state is checked here'), (eff[0][0], 'side effect happens here, before the state changes'), (wr[0][0], 'state is updated only now')])
                    break

    @staticmethod
    def _trace(t, line):
        for ln, note in t['steps']:
            yield (line, f'`{str(note).strip()[:40]}` (user-controlled input)') if ln == 'source' else (ln, note)


def analyze_generic(code, language):
    if language not in SPECS:
        return []
    g = Generic(code, language)
    try:
        out = g.run()
    except RecursionError:
        out = g.findings
    for i, ln in enumerate(g.nc_lines, 1):
        for name, rx in SECRET_FORMATS:
            if rx.search(ln):
                g.emit('secret', i, detail=f'A {name} is written into the source.')
    return sorted(g.findings, key=lambda f: (f['line'], f['rule']))
