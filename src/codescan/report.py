"""Score, summary and export formats (Markdown, SARIF) for a list of findings."""
from .rules import SEVERITY_WEIGHT

ORDER = ['Critical', 'High', 'Medium', 'Low']


def score(findings):
    """100 minus a weight per finding (Critical 30, High 20, Medium 10, Low 3), floored at 0.
    Low-confidence findings count half, because they are hints more than defects."""
    lost = 0.0
    for f in findings:
        w = SEVERITY_WEIGHT.get(f['severity'], 0)
        lost += w * (0.5 if f.get('confidence') == 'low' else 1)
    return max(0, int(round(100 - lost)))


def summary(findings):
    counts = {s: 0 for s in ORDER}
    for f in findings:
        counts[f['severity']] = counts.get(f['severity'], 0) + 1
    return counts


def to_markdown(result, title='CodeScan report'):
    out = [f'# {title}', '', f'Score: **{result["score"]}/100**  ', 'Findings: ' + ', '.join(f'{k} {v}' for k, v in result['summary'].items()), '']
    for f in result['findings']:
        loc = f'{f.get("file", "")}:{f["line"]}'.lstrip(':')
        out += [f'## [{f["severity"]}] {f["title"]} ({loc})', '',
                f'{f["cwe"]} · {f["owasp"]} · confidence: {f["confidence"]}', '', '```', f['code'], '```', '', f['why'], '']
        if f.get('detail'):
            out += [f['detail'], '']
        if f.get('trace'):
            out += ['Data flow:'] + [f'- line {t["line"]}: {t["note"]}' for t in f['trace']] + ['']
        out += [f'**Fix:** {f["fix"]}', '']
        if f.get('fixed_code'):
            out += ['```', f['fixed_code'], '```', '']
        ai = f.get('ai')
        if ai:
            out += [f'AI ({ai.get("provider", "?")}): {ai.get("verdict", "")} - {ai.get("explanation", "")}', '']
    return '\n'.join(out)


def to_sarif(result):
    rules, seen, results = [], set(), []
    lvl = {'Critical': 'error', 'High': 'error', 'Medium': 'warning', 'Low': 'note'}
    for f in result['findings']:
        if f['rule'] not in seen:
            seen.add(f['rule'])
            rules.append({'id': f['rule'], 'name': f['title'], 'shortDescription': {'text': f['title']},
                          'fullDescription': {'text': f['why']}, 'help': {'text': f['fix']},
                          'properties': {'tags': [f['cwe'], f['owasp']]}})
        results.append({'ruleId': f['rule'], 'level': lvl.get(f['severity'], 'warning'),
                        'message': {'text': f['title'] + (': ' + f['detail'] if f.get('detail') else '')},
                        'locations': [{'physicalLocation': {'artifactLocation': {'uri': f.get('file') or 'input'},
                                                            'region': {'startLine': f['line'], 'endLine': f['end_line']}}}]})
    return {'version': '2.1.0', '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
            'runs': [{'tool': {'driver': {'name': 'CodeScan Cloud', 'rules': rules}}, 'results': results}]}
