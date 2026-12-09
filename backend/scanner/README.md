# DevGuard AI scanner v2

Drop-in replacement for the 7 detector files. Same function names and the same
issue format (type, severity, file, line, code), plus one new helper file.

1. Copy `scan_utils.py` and the 7 detector files into your scanner folder (replace the old ones).
2. Nothing else changes in your imports: detect_sql_injection, detect_hardcoded_secrets,
   detect_weak_passwords, detect_insecure_http, detect_command_injection, detect_eval_exec,
   calculate_security_score.
3. Run `python evaluate.py` to print recall and precision on tests/.

New in security_score.py: score_breakdown(issues) and get_risk_label(score).

Languages: Python, Java, C/C++, JavaScript/TypeScript, PHP (by file extension).

Known limits (static, line-based rules):
- Cannot follow data flow across lines or functions (it flags the dangerous call, not proof of user input).
- Seed credentials without a variable name, e.g. ('admin', 'SuperSecret'), are not detected.
- Password policies are found only when written as len(password) / password.length checks or MIN_PASSWORD_LENGTH style constants.
- Loopback URLs (localhost, 127.x) are not reported as insecure HTTP.
