"""Language detection (by file extension first, then by a few tell-tale tokens)."""
import os
import re

EXT = {
    '.py': 'python', '.pyw': 'python',
    '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
    '.ts': 'typescript', '.tsx': 'typescript',
    '.java': 'java',
    '.go': 'go', '.php': 'php', '.rb': 'ruby', '.cs': 'csharp',
    '.c': 'c', '.h': 'c', '.cpp': 'cpp', '.cc': 'cpp', '.hpp': 'cpp', '.cxx': 'cpp',
}
LABEL = {'python': 'Python', 'javascript': 'JavaScript', 'typescript': 'TypeScript', 'java': 'Java', 'go': 'Go', 'php': 'PHP',
         'ruby': 'Ruby', 'csharp': 'C#', 'c': 'C', 'cpp': 'C++'}
SUPPORTED = list(LABEL)

SNIFF = [
    ('php', re.compile(r'<\?php')),
    ('go', re.compile(r'^\s*package\s+\w+\s*$[\s\S]*\bfunc\s', re.M)),
    ('java', re.compile(r'\bpublic\s+(class|interface)\s+\w+|\bimport\s+java\.')),
    ('csharp', re.compile(r'\busing\s+System\b|\bnamespace\s+\w+[\s\S]*\bpublic\s+class')),
    ('python', re.compile(r'^\s*(def|class)\s+\w+.*:\s*$|^\s*(import|from)\s+\w+', re.M)),
    ('ruby', re.compile(r'^\s*(def\s+\w+|class\s+\w+\s*<|require\s+[\'"])[\s\S]*?\bend\b', re.M)),
    ('typescript', re.compile(r':\s*(string|number|boolean)\b|\binterface\s+\w+\s*\{')),
    ('javascript', re.compile(r'\b(const|let|var)\s+\w+\s*=|=>|require\(|\bfunction\s*\w*\(')),
    ('c', re.compile(r'#include\s*<\w+\.h>')),
]


def detect_language(filename='', code='', hint=None):
    if hint and hint.lower() in LABEL:
        return hint.lower()
    if hint and hint.lower() in ('js', 'ts', 'py', 'c#', 'cs', 'c++', 'golang', 'rb'):
        return {'js': 'javascript', 'ts': 'typescript', 'py': 'python', 'c#': 'csharp', 'cs': 'csharp', 'c++': 'cpp', 'golang': 'go', 'rb': 'ruby'}[hint.lower()]
    ext = os.path.splitext(filename or '')[1].lower()
    if ext in EXT:
        return EXT[ext]
    for lang, rx in SNIFF:
        if rx.search(code[:4000]):
            return lang
    return 'python'
