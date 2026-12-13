"""Flask application for the DocuShield document review workspace."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    request,
    send_file,
    send_from_directory,
    session,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from docushield_ml import analyze_document, capabilities, compare_extracted_fields, validate_document


BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR / "frontend"
INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_DIR = INSTANCE_DIR / "uploads"
DATABASE_PATH = Path(os.environ.get("DOCUSHIELD_DATABASE", INSTANCE_DIR / "docushield.sqlite3"))
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_FILES_PER_REQUEST = 5
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("DOCUSHIELD_SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=MAX_FILE_BYTES * MAX_FILES_PER_REQUEST + 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("DOCUSHIELD_COOKIE_SECURE", "0") == "1",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email_updates INTEGER NOT NULL DEFAULT 1,
    cross_compare INTEGER NOT NULL DEFAULT 1,
    retain_filenames INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    category TEXT NOT NULL,
    extension TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    status TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 0,
    ocr_available INTEGER NOT NULL DEFAULT 0,
    extraction_available INTEGER NOT NULL DEFAULT 0,
    extraction_method TEXT NOT NULL DEFAULT 'Unavailable',
    ocr_text TEXT NOT NULL DEFAULT '',
    extracted_fields TEXT NOT NULL DEFAULT '{}',
    findings TEXT NOT NULL DEFAULT '[]',
    visual_signal TEXT,
    tampering_signal TEXT
);
CREATE INDEX IF NOT EXISTS documents_user_date ON documents(user_id, uploaded_at DESC);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(DATABASE_PATH)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


@app.teardown_appcontext
def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def get_current_user() -> sqlite3.Row | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_db().execute("SELECT id, name, email FROM users WHERE id = ?", (user_id,)).fetchone()


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not get_current_user():
            return jsonify(error="Sign in to continue.", code="authentication_required"), 401
        return view(*args, **kwargs)

    return wrapped


def user_json(user: sqlite3.Row) -> dict[str, Any]:
    return {"id": user["id"], "name": user["name"], "email": user["email"]}


def json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def clean_display_name(filename: str, extension: str) -> str:
    basename = Path(filename.replace("\\", "/")).name
    cleaned = secure_filename(basename)
    return cleaned or f"document{extension}"


def file_signature_matches(extension: str, content: bytes) -> bool:
    if extension == ".pdf":
        return content.startswith(b"%PDF-")
    if extension == ".png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if extension in {".jpg", ".jpeg"}:
        return content.startswith(b"\xff\xd8\xff")
    return False


def report_json(row: sqlite3.Row, include_text: bool = False) -> dict[str, Any]:
    report = {
        "id": row["report_id"],
        "name": row["original_name"],
        "type": row["category"],
        "date": row["uploaded_at"],
        "status": row["status"],
        "pages": row["page_count"],
        "file_size": row["file_size"],
        "ocr_available": bool(row["ocr_available"]),
        "extraction_available": bool(row["extraction_available"]),
        "extraction_method": row["extraction_method"],
        "fields": json.loads(row["extracted_fields"]),
        "findings": json.loads(row["findings"]),
        "visual_signal": json.loads(row["visual_signal"]) if row["visual_signal"] else None,
        "tampering_signal": json.loads(row["tampering_signal"]) if row["tampering_signal"] else None,
    }
    if include_text:
        report["ocr_text"] = row["ocr_text"]
    return report


def owned_report(report_id: str) -> sqlite3.Row | None:
    user = get_current_user()
    if not user:
        return None
    return get_db().execute(
        "SELECT * FROM documents WHERE report_id = ? AND user_id = ?",
        (report_id, user["id"]),
    ).fetchone()


@app.before_request
def protect_api_mutations() -> Any:
    if request.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            return jsonify(error="Request verification failed. Refresh and try again.", code="csrf_failed"), 400
    return None


@app.after_request
def set_security_headers(response: Any) -> Any:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    )
    return response


@app.errorhandler(413)
def too_large(_error: Any) -> Any:
    return jsonify(error="Upload is too large. Keep each file under 10 MB and upload no more than five at once."), 413


@app.get("/")
def index() -> Any:
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.get("/assets/<path:filename>")
def frontend_asset(filename: str) -> Any:
    return send_from_directory(FRONTEND_DIR, filename)


@app.get("/api/session")
def api_session() -> Any:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    user = get_current_user()
    return jsonify(authenticated=bool(user), user=user_json(user) if user else None, csrf_token=session["csrf_token"])


@app.post("/api/register")
def api_register() -> Any:
    data = json_body()
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not 2 <= len(name) <= 100:
        return jsonify(error="Name must be between 2 and 100 characters."), 400
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return jsonify(error="Enter a valid email address."), 400
    if len(password) < 8 or len(password) > 256:
        return jsonify(error="Password must be between 8 and 256 characters."), 400

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users(name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name, email, generate_password_hash(password), utc_now()),
        )
        user_id = cursor.lastrowid
        db.execute("INSERT INTO settings(user_id) VALUES (?)", (user_id,))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return jsonify(error="An account with this email already exists."), 409

    session.clear()
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    user = get_current_user()
    return jsonify(user=user_json(user), csrf_token=session["csrf_token"]), 201


@app.post("/api/login")
def api_login() -> Any:
    data = json_body()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Email or password is incorrect."), 401
    session.clear()
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    user = get_current_user()
    return jsonify(user=user_json(user), csrf_token=session["csrf_token"])


@app.post("/api/logout")
def api_logout() -> Any:
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(ok=True, csrf_token=session["csrf_token"])


@app.get("/api/dashboard")
@login_required
def api_dashboard() -> Any:
    user = get_current_user()
    db = get_db()
    rows = db.execute(
        "SELECT * FROM documents WHERE user_id = ? ORDER BY uploaded_at DESC LIMIT 5",
        (user["id"],),
    ).fetchall()
    counts = db.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'No automated flags' THEN 1 ELSE 0 END) AS clear, "
        "SUM(CASE WHEN status != 'No automated flags' THEN 1 ELSE 0 END) AS review "
        "FROM documents WHERE user_id = ?",
        (user["id"],),
    ).fetchone()
    return jsonify(
        stats={"total": counts["total"] or 0, "clear": counts["clear"] or 0, "review": counts["review"] or 0},
        recent=[report_json(row) for row in rows],
        capabilities=capabilities(),
    )


@app.get("/api/reports")
@login_required
def api_reports() -> Any:
    user = get_current_user()
    query = request.args.get("q", "").strip()[:100]
    status = request.args.get("status", "").strip()[:60]
    sql = "SELECT * FROM documents WHERE user_id = ?"
    params: list[Any] = [user["id"]]
    if query:
        sql += " AND (original_name LIKE ? OR report_id LIKE ? OR category LIKE ?)"
        pattern = f"%{query}%"
        params.extend((pattern, pattern, pattern))
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY uploaded_at DESC"
    rows = get_db().execute(sql, params).fetchall()
    return jsonify(reports=[report_json(row) for row in rows])


@app.get("/api/reports/<report_id>")
@login_required
def api_report_detail(report_id: str) -> Any:
    row = owned_report(report_id)
    if not row:
        return jsonify(error="Report not found."), 404
    return jsonify(report=report_json(row, include_text=True))


@app.get("/api/reports/<report_id>/download")
@login_required
def api_report_download(report_id: str) -> Any:
    row = owned_report(report_id)
    if not row:
        return jsonify(error="Report not found."), 404
    payload = report_json(row, include_text=True)
    payload["notice"] = (
        "Automated screening is not proof of authenticity. Review the original document and findings manually."
    )
    response = jsonify(payload)
    response.headers["Content-Disposition"] = f'attachment; filename="{report_id}-report.json"'
    return response


@app.get("/api/reports/<report_id>/file")
@login_required
def api_report_file(report_id: str) -> Any:
    row = owned_report(report_id)
    if not row:
        return jsonify(error="Document not found."), 404
    file_path = UPLOAD_DIR / str(row["user_id"]) / row["stored_name"]
    if not file_path.is_file():
        return jsonify(error="The original file is no longer available."), 404
    return send_file(
        file_path,
        as_attachment=True,
        download_name=row["original_name"],
    )


@app.delete("/api/reports/<report_id>")
@login_required
def api_report_delete(report_id: str) -> Any:
    row = owned_report(report_id)
    if not row:
        return jsonify(error="Report not found."), 404
    file_path = UPLOAD_DIR / str(row["user_id"]) / row["stored_name"]
    get_db().execute("DELETE FROM documents WHERE id = ?", (row["id"],))
    get_db().commit()
    file_path.unlink(missing_ok=True)
    return jsonify(ok=True)


@app.post("/api/upload")
@login_required
def api_upload() -> Any:
    files = request.files.getlist("documents")
    if not files or all(not file.filename for file in files):
        return jsonify(error="Choose at least one PDF, JPG or PNG document."), 400
    if len(files) > MAX_FILES_PER_REQUEST:
        return jsonify(error=f"Upload no more than {MAX_FILES_PER_REQUEST} files at once."), 400

    category = str(request.form.get("category", "Other document")).strip()[:80] or "Other document"
    compare_enabled = request.form.get("compare", "true").lower() == "true"
    visual_enabled = request.form.get("visual_checks", "true").lower() == "true"
    user = get_current_user()
    user_upload_dir = UPLOAD_DIR / str(user["id"])
    user_upload_dir.mkdir(parents=True, exist_ok=True)
    prepared: list[dict[str, Any]] = []

    for uploaded in files:
        if not uploaded.filename:
            continue
        extension = Path(uploaded.filename.replace("\\", "/")).suffix.lower()
        if extension not in ALLOWED_EXTENSIONS:
            return jsonify(error=f"Unsupported file type: {extension or 'no extension'}."), 400
        content = uploaded.stream.read(MAX_FILE_BYTES + 1)
        uploaded.stream.seek(0)
        if len(content) > MAX_FILE_BYTES:
            return jsonify(error=f"{secure_filename(uploaded.filename)} exceeds the 10 MB file limit."), 413
        if not file_signature_matches(extension, content):
            return jsonify(error=f"{secure_filename(uploaded.filename)} does not match its file extension."), 400
        original_name = clean_display_name(uploaded.filename, extension)
        stored_name = f"{uuid.uuid4().hex}{extension}"
        prepared.append(
            {
                "original_name": original_name,
                "stored_name": stored_name,
                "file_path": user_upload_dir / stored_name,
                "upload": uploaded,
                "extension": extension,
                "file_size": len(content),
            }
        )

    if not prepared:
        return jsonify(error="Choose at least one document."), 400

    try:
        for item in prepared:
            item["upload"].save(item["file_path"])
    except Exception:
        for item in prepared:
            item["file_path"].unlink(missing_ok=True)
        app.logger.exception("Document upload could not be stored")
        return jsonify(error="The documents could not be stored. Please try again."), 500

    for item in prepared:
        validation_error = validate_document(item["file_path"], item["extension"])
        if validation_error:
            for saved_item in prepared:
                saved_item["file_path"].unlink(missing_ok=True)
            return jsonify(error=f"{item['original_name']}: {validation_error}"), 400

    analyses = [
        analyze_document(item["file_path"], item["extension"], include_visual_checks=visual_enabled)
        for item in prepared
    ]
    comparison_findings = compare_extracted_fields(analyses) if compare_enabled and len(analyses) > 1 else []
    created: list[dict[str, Any]] = []
    try:
        db = get_db()
        for item, analysis in zip(prepared, analyses):
            findings = list(comparison_findings)
            if analysis["ocr_error"]:
                findings.append(analysis["ocr_error"])
            elif not findings:
                findings.append(
                    "No cross-document inconsistency was found in the extracted fields. "
                    "This does not confirm the document is authentic."
                )
            if analysis["visual_signal"]:
                findings.append(analysis["visual_signal"]["note"])
            tampering_signal = analysis["tampering_signal"]
            if tampering_signal.get("available"):
                if tampering_signal["review_recommended"]:
                    findings.append(
                        "The experimental synthetic-data model raised a visual review signal. "
                        "Inspect the original; this is not evidence of tampering."
                    )
                else:
                    findings.append(
                        "The experimental model did not raise a visual review signal. "
                        "This does not establish that the document is authentic."
                    )
            if comparison_findings or tampering_signal.get("review_recommended"):
                status = "Review recommended"
            elif not analysis["extraction_available"]:
                status = "OCR unavailable"
            else:
                status = "No automated flags"
            report_id = f"DS-{uuid.uuid4().hex[:8].upper()}"
            uploaded_at = utc_now()
            db.execute(
                "INSERT INTO documents(report_id, user_id, original_name, stored_name, category, extension, "
                "file_size, status, uploaded_at, page_count, ocr_available, extraction_available, extraction_method, "
                "ocr_text, extracted_fields, findings, visual_signal, tampering_signal) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report_id,
                    user["id"],
                    item["original_name"],
                    item["stored_name"],
                    category,
                    item["extension"],
                    item["file_size"],
                    status,
                    uploaded_at,
                    analysis["page_count"],
                    int(analysis["ocr_available"]),
                    int(analysis["extraction_available"]),
                    analysis["extraction_method"],
                    analysis["text"],
                    json.dumps(analysis["fields"]),
                    json.dumps(findings),
                    json.dumps(analysis["visual_signal"]) if analysis["visual_signal"] else None,
                    json.dumps(tampering_signal) if tampering_signal.get("available") else None,
                ),
            )
            row = db.execute("SELECT * FROM documents WHERE report_id = ?", (report_id,)).fetchone()
            created.append(report_json(row, include_text=True))
        db.commit()
    except Exception:
        get_db().rollback()
        for item in prepared:
            item["file_path"].unlink(missing_ok=True)
        app.logger.exception("Document processing failed")
        return jsonify(error="The documents could not be saved. Please try again."), 500

    return jsonify(reports=created, capabilities=capabilities()), 201


@app.get("/api/settings")
@login_required
def api_settings_get() -> Any:
    user = get_current_user()
    row = get_db().execute("SELECT * FROM settings WHERE user_id = ?", (user["id"],)).fetchone()
    return jsonify(
        settings={
            "emailUpdates": bool(row["email_updates"]),
            "crossCompare": bool(row["cross_compare"]),
            "retainFiles": bool(row["retain_filenames"]),
        }
    )


@app.patch("/api/settings")
@login_required
def api_settings_update() -> Any:
    user = get_current_user()
    data = json_body()
    fields = {"emailUpdates": "email_updates", "crossCompare": "cross_compare", "retainFiles": "retain_filenames"}
    assignments = []
    values: list[Any] = []
    for key, column in fields.items():
        if key in data:
            assignments.append(f"{column} = ?")
            values.append(int(bool(data[key])))
    if assignments:
        values.append(user["id"])
        get_db().execute(f"UPDATE settings SET {', '.join(assignments)} WHERE user_id = ?", values)
        get_db().commit()
    return api_settings_get()


@app.patch("/api/profile")
@login_required
def api_profile_update() -> Any:
    user = get_current_user()
    data = json_body()
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    if not 2 <= len(name) <= 100 or len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return jsonify(error="Enter a valid name and email address."), 400
    try:
        get_db().execute("UPDATE users SET name = ?, email = ? WHERE id = ?", (name, email, user["id"]))
        get_db().commit()
    except sqlite3.IntegrityError:
        get_db().rollback()
        return jsonify(error="That email address is already associated with another account."), 409
    updated = get_current_user()
    return jsonify(user=user_json(updated))


@app.get("/api/health")
def api_health() -> Any:
    return jsonify(status="ok", capabilities=capabilities())


def initialize_database() -> None:
    connection = get_db()
    connection.executescript(SCHEMA)
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(documents)")}
    if "extraction_available" not in columns:
        connection.execute(
            "ALTER TABLE documents ADD COLUMN extraction_available INTEGER NOT NULL DEFAULT 0"
        )
    if "extraction_method" not in columns:
        connection.execute(
            "ALTER TABLE documents ADD COLUMN extraction_method TEXT NOT NULL DEFAULT 'Unavailable'"
        )
    if "tampering_signal" not in columns:
        connection.execute("ALTER TABLE documents ADD COLUMN tampering_signal TEXT")
    connection.commit()


with app.app_context():
    initialize_database()


if __name__ == "__main__":
    debug = os.environ.get("DOCUSHIELD_DEBUG", "0") == "1"
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5055")), debug=debug)