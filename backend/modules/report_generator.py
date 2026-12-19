"""
report_generator.py - Module 9: PDF security report (ReportLab).

Builds the PDF from a result dictionary produced by analyze_certificate().
SECURITY RULE: every piece of text that came from a certificate goes through
safe(), because ReportLab paragraphs interpret XML-like tags.
"""
import io
import re
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

MAX_FIELD = 600
CONTENT_WIDTH = 170 * mm
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

GREEN, RED, ORANGE, GREY, BLUE = "#1a7f37", "#c62828", "#b45f06", "#555555", "#0b6bcb"
STATUS_COLORS = {"PASSED": GREEN, "FAILED": RED, "WARNING": ORANGE,
                 "NOT_CHECKED": GREY, "ERROR": BLUE}
SEVERITY_COLORS = {"CRITICAL": RED, "HIGH": ORANGE, "WARNING": ORANGE,
                   "ERROR": BLUE, "INFO": GREY}
RISK_COLORS = {"Low Risk": GREEN, "Medium Risk": ORANGE, "High Risk": RED}


# ---------------------------------------------------------------- safety

def safe(value, limit=MAX_FIELD) -> str:
    """Turn any value into text that is safe to put inside a Paragraph:
    control characters removed, characters the PDF font cannot draw replaced
    by '?', length capped, and < > & escaped so they print as plain text."""
    if value is None:
        return "-"
    text = _CONTROL.sub("", str(value))
    text = text.encode("cp1252", errors="replace").decode("cp1252")
    if len(text) > limit:
        text = text[:limit] + "..."
    return escape(text)


def _d(value):
    return value if isinstance(value, dict) else {}


def _l(value):
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------- styles

def _style(name, **overrides):
    settings = dict(fontName="Helvetica", fontSize=9, leading=12, splitLongWords=1)
    settings.update(overrides)
    return ParagraphStyle(name, **settings)


BODY = _style("body")
SMALL = _style("small", fontSize=8, leading=10, textColor=colors.HexColor(GREY))
CELL = _style("cell", fontSize=8.5, leading=11)
LABEL = _style("label", fontName="Helvetica-Bold", fontSize=8.5, leading=11,
               textColor=colors.HexColor(GREY))
TITLE = _style("title", fontName="Helvetica-Bold", fontSize=20, leading=24)
H2 = _style("h2", fontName="Helvetica-Bold", fontSize=12, leading=15,
            spaceBefore=12, spaceAfter=4)
BIG = _style("big", fontName="Helvetica-Bold", fontSize=26, leading=30)
CLASS = _style("class", fontName="Helvetica-Bold", fontSize=14, leading=18)
BANNER_RED = _style("banner_red", textColor=colors.HexColor(RED))
BANNER_AMBER = _style("banner_amber", textColor=colors.HexColor(ORANGE))


# ---------------------------------------------------------------- builders

def _status(status) -> str:
    key = str(status)
    label = safe(key.replace("_", " ")) if status else "UNKNOWN"
    return f'<font color="{STATUS_COLORS.get(key, GREY)}"><b>{label}</b></font>'


def _heading(text):
    return Paragraph(text, H2)


def _grid(rows, widths, header=False):
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8cdd6")),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf3")))
    table.setStyle(TableStyle(style))
    return table


def _kv(pairs):
    """Label / value table. Values are ALREADY-safe markup."""
    rows = [[Paragraph(safe(label), LABEL), Paragraph(value, CELL)] for label, value in pairs]
    return _grid(rows, [45 * mm, CONTENT_WIDTH - 45 * mm])


def _banner(markup, style, background, border):
    table = Table([[Paragraph(markup, style)]], colWidths=[CONTENT_WIDTH])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(background)),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(border)),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return table


def _check_block(result, extra=()):
    """The common top part of a check section: status, result, explanation."""
    pairs = [("Status", _status(result.get("status"))),
             ("Result", safe(result.get("message"))),
             ("Explanation", safe(result.get("explanation")))]
    return _kv(pairs + list(extra))


def build_story(report, generated_at=None) -> list:
    """Build the list of PDF elements (kept separate so tests can read the text)."""
    report = _d(report)
    when = generated_at or datetime.now(timezone.utc)
    cert, validity = _d(report.get("certificate")), _d(report.get("validity"))
    domain, trust = _d(report.get("domain")), _d(report.get("trust"))
    crypto, risk = _d(report.get("crypto")), _d(report.get("risk"))
    scan = _d(report.get("scan"))
    sig_check = _d(report.get("signature_check"))
    expl = _d(report.get("explanation"))
    findings = [_d(f) for f in _l(risk.get("findings"))]
    story = []
    add = story.append

    # ---- title and metadata
    add(Paragraph("CertCheck Security Report", TITLE))
    add(Paragraph("Digital Certificate Verification and Trust Analyzer", SMALL))
    add(Spacer(1, 8))
    meta = [("Target / file", safe(report.get("source"))),
            ("Scan type", "Live website scan" if scan else "Uploaded certificate"),
            ("Generated (UTC)", safe(when.strftime("%Y-%m-%d %H:%M:%S")))]
    if report.get("scan_id") is not None:
        meta.append(("Scan ID", safe(report.get("scan_id"))))
    if scan:
        meta.append(("Connection", safe(f"{scan.get('connected_ip')}:{scan.get('port')}, "
                                        f"{scan.get('tls_version')}, {scan.get('cipher')}")))
        meta.append(("Certificates sent", safe(scan.get("certificates_sent"))))
    add(_kv(meta))

    # ---- summary
    add(_heading("1. Summary"))
    score = risk.get("score")
    risk_class = risk.get("risk_class") or "Unknown"
    color = RISK_COLORS.get(str(risk_class), GREY)
    score_text = ("Not assessed" if score is None
                  else f"{safe(score)} / {safe(risk.get('max_score', 100))}")
    headline = Table([[Paragraph(f'<font color="{color}">{score_text}</font>', BIG),
                       Paragraph(f'<font color="{color}">{safe(risk_class)}</font>', CLASS)]],
                     colWidths=[70 * mm, CONTENT_WIDTH - 70 * mm])
    headline.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                  ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor(color))]))
    add(headline)
    add(Spacer(1, 5))

    critical = [f for f in findings if f.get("severity") == "CRITICAL"]
    if critical:
        titles = "; ".join(safe(f.get("title")) for f in critical)
        add(_banner(f"<b>CRITICAL FAILURE(S):</b> {titles}. These are shown "
                    "regardless of the numeric score.", BANNER_RED, "#fdecea", RED))
        add(Spacer(1, 4))
    if risk.get("critical_override_applied"):
        add(Paragraph("The score alone would be Low Risk, but a critical failure "
                      "prevents that label.", BODY))
    if risk.get("assessment_complete") is False:
        add(_banner("<b>INCOMPLETE ASSESSMENT:</b> some checks were not performed or "
                    "could not finish, so this result gives incomplete assurance. "
                    "See the limitations section.", BANNER_AMBER, "#fff4e5", ORANGE))
        add(Spacer(1, 4))
    add(Paragraph(safe(risk.get("scoring_note") or
                       "Project-defined scoring rules, not an industry standard. "
                       "A high score does not mean a website is safe."), SMALL))

    rows = [[Paragraph(h, LABEL) for h in ("Check", "Status", "Result")]]
    for label, result in [("Validity (dates)", validity), ("Domain match", domain),
                          ("Trust chain", trust), ("Cryptography", crypto),
                          ("Revocation", _d(trust.get("revocation")))]:
        rows.append([Paragraph(label, CELL), Paragraph(_status(result.get("status")), CELL),
                     Paragraph(safe(result.get("message")), CELL)])
    add(Spacer(1, 6))
    add(_grid(rows, [35 * mm, 25 * mm, CONTENT_WIDTH - 60 * mm], header=True))

    # ---- certificate details
    add(_heading("2. Certificate details"))
    key, sig, san = _d(cert.get("public_key")), _d(cert.get("signature")), _d(cert.get("san"))
    key_text = ", ".join(str(x) for x in (key.get("algorithm"),
                         f"{key['size_bits']} bits" if key.get("size_bits") else None,
                         key.get("curve")) if x) or "-"
    names = _l(san.get("dns_names")) + _l(san.get("ip_addresses"))
    add(_kv([("Subject", safe(cert.get("subject"))), ("Issuer", safe(cert.get("issuer"))),
             ("Self-issued (hint only)", "Yes" if cert.get("is_self_issued") else "No"),
             ("Serial number", safe(cert.get("serial_number"))),
             ("Valid from", safe(cert.get("not_before"))),
             ("Valid until", safe(cert.get("not_after"))),
             ("Public key", safe(key_text)),
             ("Signature algorithm", safe(sig.get("algorithm"))),
             ("SAN entries", safe(", ".join(map(str, names)) if names else "None")),
             ("SHA-256 fingerprint", safe(cert.get("fingerprint_sha256")))]))

    # ---- validity
    add(_heading("3. Validity results"))
    extra = [("Valid from", safe(validity.get("not_before"))),
             ("Valid until", safe(validity.get("not_after")))]
    for label, field in [("Days remaining", "days_remaining"),
                         ("Days since expiry", "days_since_expiry"),
                         ("Days until valid", "days_until_valid")]:
        if validity.get(field) is not None:
            extra.append((label, safe(validity.get(field))))
    add(_check_block(validity, extra))

    # ---- domain
    add(_heading("4. Domain verification"))
    add(_check_block(domain, [
        ("Requested name", safe(domain.get("requested"))),
        ("Matched SAN", safe(domain.get("matched_san"))),
        ("Certificate names", safe(", ".join(map(str, _l(domain.get("san_entries")))) or "None"))]))

    # ---- trust
    add(_heading("5. Trust verification"))
    revocation = _d(trust.get("revocation"))
    extra = [("Trust store", safe(f"{trust.get('trust_store')} "
                                  f"({trust.get('trust_store_size')} roots)")),
             ("Certificates provided", safe(trust.get("certificates_provided")))]
    if trust.get("verified_at_adjusted"):
        extra.append(("Verification date", safe("Adjusted to a date inside the leaf's "
                                                "validity period (see the validity check).")))
    extra.append(("Revocation", f"{_status(revocation.get('status'))} "
                                f"{safe(revocation.get('message'))}"))
    if trust.get("technical_detail"):
        extra.append(("Technical detail", safe(trust.get("technical_detail"), 300)))
    add(_check_block(trust, extra))
    chain = [_d(c) for c in _l(trust.get("chain"))]
    if chain:
        add(Spacer(1, 4))
        rows = [[Paragraph("Role", LABEL), Paragraph("Subject", LABEL)]]
        rows += [[Paragraph(safe(c.get("role")), CELL), Paragraph(safe(c.get("subject")), CELL)]
                 for c in chain]
        add(_grid(rows, [40 * mm, CONTENT_WIDTH - 40 * mm], header=True))

    # ---- revocation details (Phase 16)
    rev = _d(report.get("revocation"))
    if rev:
        add(Spacer(1, 4))
        add(Paragraph(f"<b>Revocation check:</b> {_status(rev.get('status'))} "
                      f"{safe(rev.get('message'))}", BODY))
        attempts = [_d(a) for a in _l(rev.get("attempts"))]
        if attempts:
            rows = [[Paragraph(h, LABEL) for h in ("Method", "Source", "Outcome")]]
            for a in attempts:
                rows.append([Paragraph(safe(a.get("method")), CELL),
                             Paragraph(safe(a.get("url"), 200), CELL),
                             Paragraph(f"{safe(a.get('outcome'))}: {safe(a.get('detail'))}", CELL)])
            add(_grid(rows, [20 * mm, 70 * mm, CONTENT_WIDTH - 90 * mm], header=True))

    # ---- signature links and explanation (Phase 15)
    if sig_check:
        add(Spacer(1, 4))
        add(Paragraph(f"<b>Signature check:</b> {_status(sig_check.get('status'))} "
                      f"{safe(sig_check.get('message'))}", BODY))
        links = [_d(x) for x in _l(sig_check.get("links"))]
        if links:
            rows = [[Paragraph(h, LABEL) for h in ("Certificate", "Status", "Detail")]]
            for link in links:
                rows.append([Paragraph(safe(link.get("subject")), CELL),
                             Paragraph(_status(link.get("status")), CELL),
                             Paragraph(safe(link.get("detail")), CELL)])
            add(_grid(rows, [55 * mm, 25 * mm, CONTENT_WIDTH - 80 * mm], header=True))
    if expl:
        add(Spacer(1, 6))
        add(Paragraph(f"<b>{safe(expl.get('headline'))}</b>", BODY))
        for point in _l(expl.get("points")):
            add(Paragraph(f"- {safe(point)}", SMALL))


    # ---- crypto
    add(_heading("6. Cryptographic analysis"))
    add(_check_block(crypto))
    add(Spacer(1, 4))
    rows = [[Paragraph(h, LABEL) for h in ("Part", "Status", "Result and reason")]]
    for label, part in [("Public key", _d(crypto.get("key"))),
                        ("Signature", _d(crypto.get("signature")))]:
        rows.append([Paragraph(label, CELL), Paragraph(_status(part.get("status")), CELL),
                     Paragraph(f"{safe(part.get('message'))}<br/>"
                               f"{safe(part.get('explanation'))}", CELL)])
    add(_grid(rows, [30 * mm, 25 * mm, CONTENT_WIDTH - 55 * mm], header=True))

    # ---- findings
    add(_heading("7. Security findings"))
    if not findings:
        add(Paragraph("No findings were recorded.", BODY))
    for f in findings:
        sev = str(f.get("severity"))
        deduction = f" (-{safe(f.get('deduction'))} points)" if f.get("deduction") else ""
        add(Paragraph(f'<font color="{SEVERITY_COLORS.get(sev, GREY)}"><b>[{safe(sev)}]</b></font> '
                      f"<b>{safe(f.get('title'))}</b>{deduction}", BODY))
        add(Paragraph(safe(f.get("explanation")), SMALL))
        add(Spacer(1, 4))

    # ---- recommendations
    add(_heading("8. Recommendations"))
    seen, number = set(), 0
    for f in findings:
        advice = f.get("recommendation")
        if advice and advice not in seen:
            seen.add(advice)
            number += 1
            add(Paragraph(f"{number}. <b>{safe(f.get('title'))}:</b> {safe(advice)}", BODY))
            add(Spacer(1, 2))
    if number == 0:
        add(Paragraph("No recommendations were generated.", BODY))

    # ---- limitations
    add(_heading("9. Limitations"))
    notes = [safe(x) for x in _l(risk.get("limitations"))]
    notes += ["Revocation is checked only through the plain-http OCSP/CRL addresses "
              "listed in the certificate; if none can be used the result is Not "
              "checked or Error, never Passed.",
              "Trust is judged against the Mozilla root list shipped with certifi, "
              "which can differ from your browser or operating system.",
              "The score uses project-defined rules, not an industry standard.",
              "A high score does not mean a website is safe; it means this certificate "
              "passed these specific checks."]
    for note in dict.fromkeys(notes):             # remove duplicates, keep order
        add(Paragraph(f"- {note}", BODY))
    return story


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor(GREY))
    canvas.drawString(20 * mm, 10 * mm, "CertCheck - project-defined scoring, not an industry standard.")
    canvas.drawRightString(190 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(report, generated_at=None) -> bytes:
    """Return the finished PDF as bytes. Nothing is written to disk."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title="CertCheck Security Report", author="CertCheck")
    doc.build(build_story(report, generated_at), onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()