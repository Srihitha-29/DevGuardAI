"""Run all DevGuard detectors on tests/ and print recall and precision."""
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from sql_injection import detect_sql_injection
from hardcoded_secrets import detect_hardcoded_secrets
from weak_passwords import detect_weak_passwords
from insecure_http import detect_insecure_http
from command_injection import detect_command_injection
from eval_exec import detect_eval_exec

DETECTORS = [detect_sql_injection, detect_hardcoded_secrets, detect_weak_passwords,
             detect_insecure_http, detect_command_injection, detect_eval_exec]
CATEGORY = {"SQL Injection": "sqli", "Hardcoded Secret": "secret", "Weak Password": "weak",
            "Insecure HTTP URL": "http", "Command Injection": "cmd",
            "Dangerous eval()/exec()": "eval"}

# (file, category, unique text that identifies the planted line)
EXPECTED = [
    ("python_app.py", "sqli", "\"SELECT * FROM users WHERE username = '\" + name"),
    ("python_app.py", "sqli", "f\"SELECT * FROM users WHERE username = '{username}'"),
    ("python_app.py", "secret", "API_KEY ="),
    ("python_app.py", "secret", "SECRET_KEY ="),
    ("python_app.py", "secret", "AWS_SECRET_ACCESS_KEY ="),
    ("python_app.py", "weak", "DEFAULT_PASSWORD ="),
    ("python_app.py", "weak", "return len(password) >= 4"),
    ("python_app.py", "http", "http://api.weather-example.com"),
    ("python_app.py", "http", "http://payments.example.com"),
    ("python_app.py", "cmd", "os.system(\"ping"),
    ("python_app.py", "cmd", "shell=True"),
    ("python_app.py", "eval", "eval(expression)"),
    ("python_app.py", "eval", "exec(snippet)"),
    ("UserService.java", "weak", "DB_PASSWORD ="),
    ("UserService.java", "secret", "STRIPE_SECRET ="),
    ("UserService.java", "http", "http://backup.internal-example.com"),
    ("UserService.java", "sqli", "\"SELECT * FROM users WHERE name = '\" + name"),
    ("UserService.java", "cmd", "Runtime.getRuntime().exec(\"ping"),
    ("UserService.java", "cmd", "new ProcessBuilder("),
    ("UserService.java", "weak", "password.length() >= 6"),
    ("report.c", "secret", "#define API_TOKEN"),
    ("report.c", "weak", "admin_password ="),
    ("report.c", "sqli", "sprintf(query,"),
    ("report.c", "cmd", "system(cmd)"),
    ("report.c", "http", "http://updates.example-vendor.com"),
    ("server.js", "secret", "const jwtSecret"),
    ("server.js", "secret", "apiKey:"),
    ("server.js", "weak", "const defaultPassword"),
    ("server.js", "sqli", "SELECT * FROM products WHERE name LIKE"),
    ("server.js", "cmd", "exec(\"nslookup"),
    ("server.js", "eval", "eval(req.body.expr)"),
    ("server.js", "http", "http://api.analytics-example.com"),
    ("flask_config.py", "secret", "app.config['SECRET_KEY']"),
    ("flask_config.py", "secret", "postgresql://admin:"),
]


def line_of(path, text):
    for i, l in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
        if text in l:
            return i
    raise ValueError(f"{path}: {text!r} not found")


def main():
    tests = os.path.join(HERE, "tests")
    expected = {(f, line_of(os.path.join(tests, f), t), c) for f, c, t in EXPECTED}
    found = set()
    for fn in sorted(os.listdir(tests)):
        for det in DETECTORS:
            for it in det(os.path.join(tests, fn)):
                found.add((it["file"], it["line"], CATEGORY[it["type"]]))
    tp, fn_, fp = expected & found, expected - found, found - expected
    recall = len(tp) / len(expected)
    precision = len(tp) / len(found) if found else 0
    print(f"Planted: {len(expected)}  Detected: {len(found)}  TP: {len(tp)}  FN: {len(fn_)}  FP: {len(fp)}")
    print(f"Recall: {recall:.0%}   Precision: {precision:.0%}\n")
    per = defaultdict(lambda: [0, 0])
    for f, l, c in expected:
        per[c][1] += 1
        if (f, l, c) in found:
            per[c][0] += 1
    for c, (a, b) in sorted(per.items()):
        print(f"  {c:7s} {a}/{b}")
    for title, items in (("MISSED", fn_), ("FALSE POSITIVES", fp)):
        if items:
            print(f"\n{title}:")
            for f, l, c in sorted(items):
                src = open(os.path.join(tests, f), encoding="utf-8").read().split("\n")[l - 1].strip()
                print(f"  {f}:{l} [{c}] {src[:90]}")


if __name__ == "__main__":
    main()
