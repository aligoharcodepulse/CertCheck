"""
app.py - Flask REST API for CertCheck.

This file only handles HTTP: reading input safely, rate limiting, calling the
analysis modules, saving a history summary, caching the report for PDF
download and returning JSON. It contains no certificate logic.
"""
import re
import sqlite3

from flask import Flask, Response, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

import config
from config import (ALLOWED_ORIGINS, MAX_DOMAIN_INPUT_LENGTH, MAX_REQUEST_BYTES,
                    MAX_UPLOAD_BYTES)
from modules import history_store, live_scanner
from modules.analyzer import analyze_certificate
from modules.certificate_parser import CertificateParseError
from modules.rate_limiter import RateLimiter
from modules.report_cache import ReportCache
from modules.report_generator import build_pdf
from modules.ssrf_guard import ScanError

REPORT_ID_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")


def create_app(overrides: dict = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES   # Flask returns 413 above this
    app.config["TRUSTED_ROOTS"] = None                     # None = certifi bundle
    app.config["DATABASE_PATH"] = config.DATABASE_PATH     # read now, so tests can redirect it
    if overrides:
        app.config.update(overrides)
    # setdefault AFTER the overrides, so a test can supply its own values.
    app.config.setdefault("REPORT_CACHE", ReportCache())
    app.config.setdefault("RATE_LIMIT_ENABLED", True)

    history_store.init_db(app.config["DATABASE_PATH"])

    # One limiter per protected path (read from config now, so tests can change it).
    limiters = {path: RateLimiter(limit, window)
                for path, (limit, window) in config.RATE_LIMITS.items()}

    # Only the React dev server may call the API from a browser.
    CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}})

    # ---------------------------------------------------------- helpers
    def record_scan(report, scan_type):
        """Save a history summary and cache the report for PDF download.
        A database problem must not hide the report."""
        try:
            report["scan_id"] = history_store.save_scan(
                app.config["DATABASE_PATH"], report, scan_type)
            report["history_saved"] = True
        except sqlite3.Error:
            app.logger.exception("Could not save scan history")
            report["scan_id"] = None
            report["history_saved"] = False
        # Outside the try block, so the PDF still works if the database failed.
        report["report_id"] = app.config["REPORT_CACHE"].put(report)
        return report

    # ---------------------------------------------------------- rate limiting
    @app.before_request
    def enforce_rate_limit():
        if request.method != "POST" or not app.config["RATE_LIMIT_ENABLED"]:
            return None
        limiter = limiters.get(request.path)
        if limiter is None:
            return None
        # remote_addr is the real TCP peer. We deliberately do NOT trust an
        # X-Forwarded-For header, because any client can forge it.
        allowed, retry_after = limiter.allow(request.remote_addr or "unknown")
        if allowed:
            return None
        response = jsonify({"error": "Too many requests. Please wait a moment "
                                     "and try again.", "code": "RATE_LIMITED"})
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

    # ---------------------------------------------------------- headers
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        # This API only returns JSON or a PDF download: nothing should ever
        # be loaded, framed or executed from its responses.
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # ---------------------------------------------------------- analysis routes
    @app.get("/api/health")
    def health():
        return jsonify({"service": "CertCheck", "status": "ok"})

    @app.post("/api/analyze/upload")
    def analyze_upload():
        # 1. A file must be present.
        file = request.files.get("file")
        if file is None or not file.filename:
            return jsonify({"error": "No certificate file was uploaded. "
                                     "Send it in a form field named 'file'."}), 400

        # 2. Optional domain, with a length cap before any processing.
        domain = (request.form.get("domain") or "").strip()
        if len(domain) > MAX_DOMAIN_INPUT_LENGTH:
            return jsonify({"error": "The domain value is too long."}), 400

        # 3. Read at most one byte past the limit; the parser rejects oversize.
        #    The file is analyzed in memory and never saved to disk.
        raw = file.stream.read(MAX_UPLOAD_BYTES + 1)

        # 4. The file name is for display only, and sanitized first.
        display_name = secure_filename(file.filename)[:100] or "uploaded_certificate"

        try:
            report = analyze_certificate(
                raw, domain=domain or None, source=display_name,
                trusted_roots=app.config["TRUSTED_ROOTS"])
        except CertificateParseError as err:
            return jsonify({"error": str(err)}), 400
        return jsonify(record_scan(report, "upload"))

    @app.post("/api/analyze/domain")
    def analyze_domain():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "Send a JSON body such as "
                                     '{"domain": "example.com", '
                                     '"confirm_authorized": true}.'}), 400
        # The user must state they may assess this target.
        if body.get("confirm_authorized") is not True:
            return jsonify({"error": "You must confirm that you own the target "
                                     "or have permission to assess it."}), 400
        try:
            report = live_scanner.scan_domain(
                body.get("domain"), trusted_roots=app.config["TRUSTED_ROOTS"])
        except ScanError as err:
            return jsonify({"error": err.message, "code": err.code}), err.http_status
        return jsonify(record_scan(report, "domain"))

    # ---------------------------------------------------------- history routes
    @app.get("/api/history")
    def history_list():
        # Invalid numbers fall back to the default; the rest are clamped.
        limit = min(max(request.args.get("limit", 50, type=int), 1), 100)
        offset = max(request.args.get("offset", 0, type=int), 0)
        scans, total = history_store.list_scans(
            app.config["DATABASE_PATH"], limit, offset)
        return jsonify({"scans": scans, "total": total,
                        "limit": limit, "offset": offset})

    @app.get("/api/history/<int:scan_id>")
    def history_get(scan_id):
        scan = history_store.get_scan(app.config["DATABASE_PATH"], scan_id)
        if scan is None:
            return jsonify({"error": "That scan was not found."}), 404
        return jsonify(scan)

    @app.delete("/api/history/<int:scan_id>")
    def history_delete(scan_id):
        if not history_store.delete_scan(app.config["DATABASE_PATH"], scan_id):
            return jsonify({"error": "That scan was not found."}), 404
        return jsonify({"deleted": 1})

    @app.delete("/api/history")
    def history_clear():
        return jsonify({"deleted": history_store.clear_all(app.config["DATABASE_PATH"])})

    # ---------------------------------------------------------- report route
    @app.get("/api/report/<report_id>/pdf")
    def report_pdf(report_id):
        report = None
        if REPORT_ID_RE.fullmatch(report_id):             # cheap check before the lookup
            report = app.config["REPORT_CACHE"].get(report_id)
        if report is None:
            return jsonify({"error": "That report was not found or has expired. "
                                     "Run the analysis again."}), 404
        response = Response(build_pdf(report), mimetype="application/pdf")
        # A fixed file name: never built from user data (prevents header injection).
        response.headers["Content-Disposition"] = 'attachment; filename="certcheck-report.pdf"'
        return response

    # ---------------------------------------------------------- errors
    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        messages = {413: "The upload is too large.",
                    404: "That address does not exist.",
                    405: "That method is not allowed here."}
        return jsonify({"error": messages.get(err.code, err.name)}), err.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(err):
        app.logger.exception("Unexpected error")      # details stay in the server log
        return jsonify({"error": "Internal server error."}), 500

    return app


if __name__ == "__main__":
    # debug=False: Flask's debug mode exposes an interactive debugger.
    # 127.0.0.1: reachable only from this computer.
    create_app().run(host="127.0.0.1", port=5000, debug=False)