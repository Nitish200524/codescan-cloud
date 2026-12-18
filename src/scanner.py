import ast, re
R = {
 'sql': ('SQL Injection','CWE-89','High','Use parameterised queries: cur.execute("... WHERE id=%s", (uid,))'),
 'cmd': ('Command Injection','CWE-78','High','Pass a list of arguments to subprocess.run and drop shell=True.'),
 'eval': ('Code Injection','CWE-95','High','Avoid eval/exec. Use ast.literal_eval for data.'),
 'pickle': ('Unsafe Deserialization','CWE-502','High','Use JSON for untrusted data.'),
 'yaml': ('Unsafe YAML Load','CWE-502','Medium','Use yaml.safe_load.'),
 'path': ('Possible Path Traversal','CWE-22','Medium','Resolve the path and check it stays inside an allowed folder.'),
 'hash': ('Weak Hash','CWE-327','Medium','Use SHA-256, or bcrypt/argon2 for passwords.'),
 'tls': ('TLS Verification Disabled','CWE-295','High','Remove verify=False.'),
 'debug': ('Debug Mode Enabled','CWE-489','Medium','Turn debug off outside local development.'),
 'secret': ('Hardcoded Secret','CWE-798','High','Load it from environment variables or AWS Secrets Manager.'),
}
def name(n):
    if isinstance(n, ast.Attribute): return name(n.value)+'.'+n.attr
    return n.id if isinstance(n, ast.Name) else ''
def dynamic(n):
    return isinstance(n,(ast.BinOp,ast.JoinedStr)) or (isinstance(n,ast.Call) and name(n.func).endswith('.format'))
def scan(code):
    tree, out, lines = ast.parse(code), [], code.splitlines()
    def add(k,n):
        t,c,s,f = R[k]
        out.append(dict(title=t,cwe=c,severity=s,fix=f,line=n.lineno,code='[secret hidden]' if k=='secret' else lines[n.lineno-1].strip()[:160]))
    built = {t.id for n in ast.walk(tree) if isinstance(n,ast.Assign) and dynamic(n.value) for t in n.targets if isinstance(t,ast.Name)}
    for n in ast.walk(tree):
        if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str) and n.value.value:
            if any(re.search(r'passw|secret|token|api_?key',name(t),re.I) for t in n.targets): add('secret',n)
        if not isinstance(n,ast.Call): continue
        f, a = name(n.func), n.args[0] if n.args else None
        kw = {k.arg: getattr(k.value,'value',None) for k in n.keywords}
        var = a is not None and not isinstance(a,ast.Constant)
        if f.endswith(('.execute','.executemany')) and (dynamic(a) or getattr(a,'id',None) in built): add('sql',n)
        if (f in ('os.system','os.popen') and var) or (f.startswith('subprocess.') and kw.get('shell') is True and var): add('cmd',n)
        if f in ('eval','exec') and var: add('eval',n)
        if f in ('pickle.load','pickle.loads'): add('pickle',n)
        if f=='yaml.load' and 'SafeLoader' not in ast.dump(n): add('yaml',n)
        if f=='open' and dynamic(a): add('path',n)
        if f in ('hashlib.md5','hashlib.sha1'): add('hash',n)
        if kw.get('verify') is False: add('tls',n)
        if f.endswith('.run') and kw.get('debug') is True: add('debug',n)
    return sorted(out,key=lambda x:x['line'])
