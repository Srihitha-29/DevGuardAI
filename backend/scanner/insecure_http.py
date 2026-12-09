import re

try:
    from .scan_utils import get_lang, read_lines, iter_code_lines, make_issue
except ImportError:
    from scan_utils import get_lang, read_lines, iter_code_lines, make_issue

HTTP_RE = re.compile(r"http://", re.I)
SAFE_HOST_RE = re.compile(
    r"http://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|www\.w3\.org|"
    r"schemas\.|java\.sun\.com|www\.apache\.org|maven\.apache\.org|"
    r"json-schema\.org|www\.springframework\.org|ns\.adobe\.com|purl\.org)", re.I)
SCHEME_ONLY_RE = re.compile(r"http://[\"']")  # e.g. startswith("http://")
SENSITIVE_RE = re.compile(
    r"pay|charge|checkout|billing|bank|card|login|signin|password|passwd|"
    r"credential|oauth|secret|token|session|auth", re.I)
NETWORK_CALL_RE = re.compile(
    r"requests\.|urlopen|urllib|fetch\(|axios|httpclient|http\.get|http\.post|"
    r"openconnection|curl|new\s+url\(|got\(|\.get\(|\.post\(", re.I)


def detect_insecure_http(file_path):
    issues = []
    lang = get_lang(file_path)
    for no, line in iter_code_lines(read_lines(file_path), lang):
        if not HTTP_RE.search(line):
            continue
        if SCHEME_ONLY_RE.search(line):
            continue
        urls = re.findall(r"http://\S*", line, re.I)
        if urls and all(SAFE_HOST_RE.match(u) for u in urls):
            continue
        if SENSITIVE_RE.search(line):
            severity = "High" if NETWORK_CALL_RE.search(line) else "Medium"
        else:
            severity = "Low"
        issues.append(make_issue("Insecure HTTP URL", severity, file_path, no, line))
    return issues
