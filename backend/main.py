from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import os
import re
import shutil
import stat
import time
import uuid
import zipfile

# -------- Scanner imports --------
from scanner.sql_injection import detect_sql_injection
from scanner.hardcoded_secrets import detect_hardcoded_secrets
from scanner.weak_passwords import detect_weak_passwords
from scanner.insecure_http import detect_insecure_http
from scanner.command_injection import detect_command_injection
from scanner.eval_exec import detect_eval_exec
from scanner.security_score import calculate_security_score

# -------- AI import --------
from ai.gemini_service import review_file, fallback_explanation, AIUnavailableError

# -------- Report generation --------
from report_generator import build_pdf_report

app = FastAPI(title="DevGuard AI")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,  # "*" origins and credentials must not be combined
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
EXTRACT_FOLDER = os.path.join(BASE_DIR, "extracted_projects")
REPORTS_FOLDER = os.path.join(BASE_DIR, "reports")
for _folder in (UPLOAD_FOLDER, EXTRACT_FOLDER, REPORTS_FOLDER):
    os.makedirs(_folder, exist_ok=True)

# -------- Limits --------
CODE_EXTENSIONS = (".java", ".py", ".js", ".jsx", ".ts", ".tsx",
                   ".c", ".h", ".cpp", ".cc", ".hpp", ".php")
ALLOWED_EXTENSIONS = (".zip",) + CODE_EXTENSIONS

MAX_UPLOAD_BYTES = 20 * 1024 * 1024          # size of the uploaded file
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024   # total size inside a ZIP
MAX_ZIP_MEMBERS = 3000
MAX_FILE_BYTES = 500 * 1024                  # larger source files are skipped
MAX_FILES_PER_SCAN = 300
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__",
             "site-packages", "dist", "build", "target", "vendor",
             ".idea", ".vscode"}

# -------- AI budget (keeps Gemini quota usage predictable) --------
AI_AUDIT_MAX_FILES = 8        # files sent for AI review per scan (one call each)
AI_TIME_BUDGET_SECONDS = 90   # stop starting new AI calls after this long; the scan still completes

# Findings the AI judged to be false positives stay in the report (clearly
# marked) but do not lower the score. Set False to count every finding.
EXCLUDE_AI_FALSE_POSITIVES_FROM_SCORE = True

MAX_STORED_RESULTS = 200
SCAN_RESULTS = {}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def normalize_severity(value) -> str:
    """One vocabulary for every finding (scanner or AI): High, Medium or Low."""
    t = str(value or "").strip().lower()
    return {"critical": "High", "high": "High", "medium": "Medium", "moderate": "Medium",
            "low": "Low", "info": "Low"}.get(t, "Medium")


# Domain words an explanation should only use if the code around the flagged line
# actually involves them (guards against "payment data" for a weather request).
_DOMAIN_TERMS = ("payment", "credit card", "card number", "billing", "bank",
                 "patient", "medical", "ssn", "social security", "passport")


def grounded(text: str, lines: list, line_no, radius: int = 3) -> bool:
    low = (text or "").lower()
    terms = [t for t in _DOMAIN_TERMS if t in low]
    if not terms or not isinstance(line_no, int):
        return True
    ctx = " ".join(lines[max(0, line_no - 1 - radius): line_no + radius]).lower()
    return all(t in ctx for t in terms)


def size_text(n: int) -> str:
    return f"{n // (1024 * 1024)} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


def check_scannable(path: str):
    """(ok, reason). Rejects empty, whitespace-only, binary and oversized files."""
    size = os.path.getsize(path)
    if size == 0:
        return False, "The uploaded file is empty."
    if size > MAX_FILE_BYTES:
        return False, f"The source file is too large (limit {size_text(MAX_FILE_BYTES)})."
    with open(path, "rb") as f:
        head = f.read(4096)
    if b"\x00" in head:
        return False, "The file looks binary, not source code."
    if not head.strip():
        return False, "The uploaded file contains no code (only blank lines)."
    return True, ""


def category_of(type_name: str):
    """Map a finding's type name (scanner or AI wording) to one of the six
    scanner categories, or None.

    Used only to decide whether an AI finding repeats something the scanner
    already reported on the same line. The match is deliberately strict: when
    in doubt the AI finding is KEPT, because a duplicate costs less than a
    hidden vulnerability."""
    t = (type_name or "").lower().replace("-", " ")
    if "sql injection" in t or "sqli" in t:
        return "sqli"
    if "command injection" in t or "os command" in t or "shell injection" in t:
        return "cmd"
    if "eval(" in t or "exec(" in t or "eval/exec" in t or "code injection" in t:
        return "eval"
    if "weak password" in t or "default password" in t or "password policy" in t:
        return "weak"
    if ("insecure http" in t or "plaintext http" in t or "http url" in t
            or "unencrypted http" in t):
        return "http"
    if "hardcoded" in t or "hard coded" in t:
        return "secret"
    return None


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
def safe_filename(name: str) -> str:
    base = re.split(r"[\\/]", name)[-1]
    base = re.sub(r"[^\w.\-]", "_", base)
    return base or "upload"


def is_safe_member(member_name: str, extract_root: str) -> bool:
    """Reject zip entries that would escape the extraction folder."""
    target = os.path.abspath(os.path.join(extract_root, member_name))
    return target.startswith(os.path.abspath(extract_root) + os.sep)


def save_upload(upload: UploadFile, dest: str) -> None:
    """Stream the upload to disk, refusing anything over the size limit."""
    size = 0
    with open(dest, "wb") as out:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"File too large (limit {size_text(MAX_UPLOAD_BYTES)}).")
            out.write(chunk)


def extract_zip_safely(zip_path: str, dest: str) -> None:
    """Extract only source files, skipping dependency folders, symlinks and
    anything that would land outside `dest`."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_MEMBERS:
                raise HTTPException(status_code=400, detail="ZIP contains too many files.")
            if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
                raise HTTPException(status_code=400, detail="ZIP is too large when extracted.")
            for info in infos:
                name = info.filename
                if info.is_dir() or not name.lower().endswith(CODE_EXTENSIONS):
                    continue
                if any(part in SKIP_DIRS for part in re.split(r"[\\/]", name)):
                    continue
                if (info.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                    continue  # symlink
                if not is_safe_member(name, dest):
                    continue
                zf.extract(info, dest)
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Could not read ZIP file.")


def collect_code_files(root: str):
    found, skipped = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            low = fn.lower()
            if not low.endswith(CODE_EXTENSIONS) or low.endswith(".min.js"):
                continue
            path = os.path.join(dirpath, fn)
            ok, _reason = check_scannable(path)
            if not ok or len(found) >= MAX_FILES_PER_SCAN:
                skipped += 1
                continue
            found.append(path)
    return found, skipped


def scan_file(file_path: str, display_name: str):
    issues = []
    issues.extend(detect_sql_injection(file_path))
    issues.extend(detect_hardcoded_secrets(file_path))
    issues.extend(detect_weak_passwords(file_path))
    issues.extend(detect_insecure_http(file_path))
    issues.extend(detect_command_injection(file_path))
    issues.extend(detect_eval_exec(file_path))
    for issue in issues:
        issue["source"] = "scanner"
        issue["file"] = display_name   # real name, not the stored/temp name
    return issues


def read_source(file_path: str) -> str:
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


# ---- Privacy: never send real credential values to the AI service ----
_STRING_LITERAL_RE = re.compile(r"""(["'])(?:\\.|(?!\1).)+\1""")
_SENSITIVE_TYPES = ("Hardcoded Secret", "Weak Password")


def _redact_line(line: str) -> str:
    return _STRING_LITERAL_RE.sub(lambda m: m.group(1) + "<REDACTED>" + m.group(1), line)


def _mask_literal(match) -> str:
    quote, value = match.group(1), match.group(2)
    shown = value[:2] + "****" if len(value) > 6 else "****"
    return f"{quote}{shown}{quote}"


_LITERAL_CONTENT_RE = re.compile(r"""(["'])((?:\\.|(?!\1).)+)\1""")


def mask_credentials(issues: list) -> None:
    """Hide credential values in finding snippets so they never appear in the
    API response, the stored result or the PDF report (only the first 2 characters)."""
    for issue in issues:
        if issue.get("type") in _SENSITIVE_TYPES:
            issue["code"] = _LITERAL_CONTENT_RE.sub(_mask_literal, issue.get("code", ""))


def redact_for_ai(issue: dict) -> str:
    code = issue.get("code", "")
    return _redact_line(code) if issue.get("type") in _SENSITIVE_TYPES else code


def redact_source(text: str, scanner_issues: list) -> str:
    sensitive_lines = {i["line"] for i in scanner_issues if i.get("type") in _SENSITIVE_TYPES}
    if not sensitive_lines:
        return text
    lines = text.split("\n")
    for n in sensitive_lines:
        if 1 <= n <= len(lines):
            lines[n - 1] = _redact_line(lines[n - 1])
    return "\n".join(lines)


# ---------------------------------------------------------------
# Upload + scan
# ---------------------------------------------------------------
@app.post("/upload")
def upload_file(file: UploadFile = File(...)):
    # Plain `def` (not async): FastAPI runs it in a worker thread, so slow
    # Gemini calls do not block other requests.
    if not file.filename or not file.filename.lower().endswith(ALLOWED_EXTENSIONS):
        raise HTTPException(status_code=400, detail="Unsupported file type.")

    upload_id = uuid.uuid4().hex[:12]
    original_name = safe_filename(file.filename)
    upload_dir = os.path.join(UPLOAD_FOLDER, upload_id)
    project_folder = os.path.join(EXTRACT_FOLDER, upload_id)
    os.makedirs(upload_dir, exist_ok=True)

    try:
        stored_path = os.path.join(upload_dir, original_name)
        save_upload(file, stored_path)

        # ---- 1. Collect files to scan: (path, display name) ----
        skipped = 0
        if original_name.lower().endswith(".zip"):
            os.makedirs(project_folder, exist_ok=True)
            extract_zip_safely(stored_path, project_folder)
            paths, skipped = collect_code_files(project_folder)
            targets = [(p, os.path.relpath(p, project_folder).replace("\\", "/")) for p in paths]
            if not targets:
                raise HTTPException(
                    status_code=400,
                    detail="No scannable source files found in the ZIP (supported: "
                           + ", ".join(CODE_EXTENSIONS) + "). Dependency folders such as "
                           "node_modules and venv are skipped.")
        else:
            ok, reason = check_scannable(stored_path)
            if not ok:
                raise HTTPException(status_code=400, detail=reason)
            targets = [(stored_path, original_name)]

        # ---- 2. Rule-based scan of every file ----
        records = []  # {path, display, scanner_issues}
        for path, display in targets:
            found = scan_file(path, display)
            mask_credentials(found)
            records.append({"path": path, "display": display, "scanner_issues": found})

        # ---- 3. AI review: one call per file that (a) checks the scanner's
        #         findings in context and (b) looks for gaps rules can't see.
        #         Budgeted, and stops after the first "service unavailable". ----
        ai_error = None            # None | "quota" | "not_configured"
        ai_files_audited = 0
        ai_findings_all = []
        to_audit = sorted(
            records,
            key=lambda r: (-len(r["scanner_issues"]), -os.path.getsize(r["path"])),
        )[:AI_AUDIT_MAX_FILES]

        ai_deadline = time.monotonic() + AI_TIME_BUDGET_SECONDS
        for rec in to_audit:
            if time.monotonic() > ai_deadline:
                break  # out of time: remaining files are covered by the scanner only
            sf = rec["scanner_issues"]
            text = redact_source(read_source(rec["path"]), sf)
            ai_input = [{"type": i["type"], "line": i["line"], "code": redact_for_ai(i)} for i in sf]
            try:
                review = review_file(rec["display"], text, ai_input)
            except AIUnavailableError as e:
                ai_error = "not_configured" if "GEMINI_API_KEY" in str(e) else "quota"
                break  # do not hammer the API
            except Exception:
                ai_error = "quota"
                break
            if not review.get("parsed", True):
                continue  # unusable reply: this file counts as NOT audited
            ai_files_audited += 1

            src_lines = text.split("\n")
            for idx, v in review.get("verdicts", {}).items():
                if 0 <= idx < len(sf):
                    sf[idx]["ai_verdict"] = v["verdict"]
                    if grounded(v["reason"] + " " + v.get("fix", ""), src_lines, sf[idx]["line"]):
                        sf[idx]["ai_reason"] = v["reason"]
                        if v.get("fix"):  # fix written for this exact line
                            sf[idx]["secure_fix"] = v["fix"]
                            sf[idx]["fix_source"] = "ai"
                    else:  # text describes something not near this line: do not show it
                        sf[idx]["ai_text_dropped"] = True

            by_line = {}
            for i in sf:
                by_line.setdefault(i["line"], []).append(i)
            for f in review.get("findings", []):
                cat = category_of(f["type"])
                repeats = [i for i in by_line.get(f["line"], [])
                           if cat is not None and category_of(i["type"]) == cat]
                if repeats:
                    # Same kind of issue on the same line: merge, but keep a record
                    repeats[0].setdefault("ai_also_reported", []).append(f["type"])
                    continue
                f["source"] = "ai"
                f["file"] = rec["display"]
                if not grounded(f.get("ai_explanation", "") + " " + f.get("secure_fix", ""),
                                src_lines, f["line"]):
                    f["ai_explanation"], f["secure_fix"], f["ai_text_dropped"] = "", "", True
                ai_findings_all.append(f)

        if ai_error:
            ai_status = ai_error
        elif ai_files_audited >= len(records):
            ai_status = "ok"
        else:
            ai_status = "partial"
        ai_audit_fully_ok = ai_status == "ok"

        # ---- 4. Merge, de-duplicate, sort ----
        all_issues = []
        for rec in records:
            all_issues.extend(rec["scanner_issues"])
        all_issues.extend(ai_findings_all)

        seen, unique = set(), []
        for issue in all_issues:
            key = (issue.get("file"), issue.get("line"), issue.get("type"))
            if key in seen:
                continue
            seen.add(key)
            unique.append(issue)
        all_issues = sorted(
            unique,
            key=lambda i: (SEVERITY_ORDER.get(i.get("severity"), 3),
                           str(i.get("file")), i.get("line") or 0),
        )

        for issue in all_issues:
            issue["severity"] = normalize_severity(issue.get("severity"))
            if issue.get("source") == "ai":
                issue["detected_by"] = ["ai"]
            else:
                issue["detected_by"] = ["scanner", "ai"] if issue.get("ai_also_reported") else ["scanner"]
            # Labels for the UI. "Detected by" means who FOUND it; the AI review of a
            # scanner finding is shown separately as "ai_check", never as detection.
            issue["detection_label"] = {("ai",): "AI", ("scanner", "ai"): "Scanner + AI"}.get(
                tuple(issue["detected_by"]), "Scanner")
            issue["ai_confirmed"] = issue.get("ai_verdict") == "real"
            issue["ai_check"] = {"real": "Confirmed by AI", "false_positive": "Likely false positive",
                                 "uncertain": "Needs manual review"}.get(
                issue.get("ai_verdict"), "AI finding" if issue.get("source") == "ai" else "Not AI-checked")

        # ---- 5. Explanations and recommendations ----
        # "Why it's risky" is generic per vulnerability type (built-in text, no AI
        # call, so it can never describe a different line). The fix is specific to
        # each line when the AI review wrote one; otherwise the generic fix is used.
        seen_tips, seen_tip_keys = [], set()

        def add_tip(tip: str):
            key = " ".join(tip.lower().split())
            if key and key not in seen_tip_keys:
                seen_tip_keys.add(key)
                seen_tips.append(tip)

        for issue in all_issues:
            if issue.get("source") == "ai":
                fix = (issue.get("secure_fix") or "").strip()
                add_tip(f"{issue['type']}: {fix}" if fix else f"Review and remediate: {issue['type']}.")
                continue
            base = fallback_explanation(issue["type"])
            issue["ai_explanation"] = base["explanation"]
            if not issue.get("secure_fix"):
                issue["secure_fix"] = base["secure_fix"]
                issue["fix_source"] = "static"
            for tip in base.get("prevention_tips", []):
                add_tip(tip)

        # ---- 6. Score and store ----
        scored = [i for i in all_issues
                  if not (EXCLUDE_AI_FALSE_POSITIVES_FROM_SCORE and i.get("ai_verdict") == "false_positive")]
        score = calculate_security_score(scored)
        likely_fp = sum(1 for i in all_issues if i.get("ai_verdict") == "false_positive")
        scanner_only = [i for i in all_issues if i.get("source") != "ai"]
        ai_only = [i for i in all_issues if i.get("source") == "ai"]

        display_name = file.filename
        SCAN_RESULTS[upload_id] = {
            "filename": display_name,
            "files_scanned": len(records),
            "files_skipped": skipped,
            "issues_found": scanner_only,
            "ai_findings": ai_only,
            "security_recommendations": seen_tips,
            "security_score": score,
            "ai_audit_available": ai_audit_fully_ok,
            "ai_status": ai_status,
            "ai_files_audited": ai_files_audited,
            "likely_false_positives": likely_fp,
        }
        while len(SCAN_RESULTS) > MAX_STORED_RESULTS:
            SCAN_RESULTS.pop(next(iter(SCAN_RESULTS)))

        return {
            "filename": display_name,
            "files_scanned": len(records),
            "files_skipped": skipped,
            "issues_found": all_issues,
            "security_recommendations": seen_tips,
            "security_score": score,
            "report_id": upload_id,
            "ai_audit_available": ai_audit_fully_ok,
            "ai_status": ai_status,
            "ai_files_audited": ai_files_audited,
            "likely_false_positives": likely_fp,
            # Ready-made sections for the UI (no filtering needed on the frontend):
            #   scanner_findings -> "Scanner findings" section (each item carries its AI fix)
            #   ai_findings      -> "AI findings" section (only what the AI found on its own)
            #   security_recommendations -> "Good coding practices"
            "scanner_findings": scanner_only,
            "ai_findings": ai_only,
            "findings_summary": {
                "total": len(all_issues),
                "scanner": len(scanner_only),
                "ai": len(ai_only),
                "note": "issues_found is ONE list; each item has source = scanner or ai. "
                        "Do not add scanner and ai counts to the list length twice.",
            },
        }
    finally:
        # Uploaded code is not kept after the scan.
        shutil.rmtree(upload_dir, ignore_errors=True)
        shutil.rmtree(project_folder, ignore_errors=True)


@app.get("/report/download/{report_id}")
def download_report(report_id: str):
    result = SCAN_RESULTS.get(report_id)
    if result is None:
        raise HTTPException(status_code=404, detail="No scan found for this report_id.")

    pdf_path = os.path.join(REPORTS_FOLDER, f"{report_id}.pdf")
    build_pdf_report(pdf_path, result)

    return FileResponse(pdf_path, media_type="application/pdf",
                        filename="devguard-report.pdf")