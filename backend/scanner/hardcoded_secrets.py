import re

try:
    from .scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                             iter_assignments, is_secret_name, is_password_name,
                             is_placeholder, is_template, is_weak_password,
                             SQL_CONTEXT_RE)
except ImportError:
    from scan_utils import (get_lang, read_lines, iter_code_lines, make_issue,
                            iter_assignments, is_secret_name, is_password_name,
                            is_placeholder, is_template, is_weak_password,
                            SQL_CONTEXT_RE)

# Well-known credential formats (matched anywhere in a line)
KNOWN_FORMATS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk_live_[0-9a-zA-Z]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{30,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."),
    re.compile(r"://[^/\s:@\"']+:[^/\s:@\"']{3,}@"),
]


def detect_hardcoded_secrets(file_path):
    issues = []
    try:
        lang = get_lang(file_path)
        for no, line in iter_code_lines(read_lines(file_path), lang):
            if SQL_CONTEXT_RE.search(line):
                continue
            hit = any(p.search(line) for p in KNOWN_FORMATS)
            if not hit:
                for name, value in iter_assignments(line):
                    if not value or is_placeholder(value) or is_template(value):
                        continue
                    if re.search(r"\s", value):
                        continue
                    if is_secret_name(name) and len(value) >= 6:
                        hit = True
                    elif is_password_name(name) and len(value) >= 6:
                        # weak values belong to the weak-password detector
                        if not is_weak_password(value)[0]:
                            hit = True
                    if hit:
                        break
            if hit:
                issues.append(make_issue("Hardcoded Secret", "High", file_path, no, line))
    except Exception as e:
        print(f"Error scanning {file_path}: {e}")
    return issues
