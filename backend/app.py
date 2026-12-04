"""
app.py - Flask REST API for CertCheck.

This file only handles HTTP: reading input safely, calling the analysis
modules and returning JSON. It contains no certificate logic.
"""
from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from config import (ALLOWED_ORIGINS, MAX_DOMAIN_INPUT_LENGTH, MAX_REQUEST_BYTES,
                    MAX_UPLOAD_BYTES)
from modules.analyzer import analyze_certificate
from modules.certificate_parser import CertificateParseError


def create_app(overrides: dict = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES   # Flask returns 413 above this
    app.config["TRUSTED_ROOTS"] = None                     # None = certifi bundle
    if overrides:
        app.config.update(overrides)

    # Only the React dev server may call the API from a browser.
    CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}})

    # ---------------------------------------------------------- headers
    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ---------------------------------------------------------- routes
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
        return jsonify(report)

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