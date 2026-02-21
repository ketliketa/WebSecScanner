"""
Aplikacion për analizën e sigurisë së faqeve web.
Analizon HTTPS/SSL, headers sigurie dhe praninë e politikës së privatësisë/termave.
"""

import json
import re
import sqlite3
from datetime import datetime
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-change-in-production"
app.config["REQUEST_TIMEOUT"] = 15
app.config["DATABASE"] = "reports.db"

# Headers sigurie që kontrollohen dhe rekomandimet
SECURITY_HEADERS = {
    "Content-Security-Policy": "Parandalon XSS dhe injektimin e përmbajtjes. Rekomandohet të vendoset një CSP e rreptë.",
    "X-Frame-Options": "Mban faqen nga clickjacking (DENY ose SAMEORIGIN).",
    "X-Content-Type-Options": "Vendosni 'nosniff' për të parandaluar MIME sniffing.",
    "Strict-Transport-Security": "Forcon përdorimin e HTTPS (HSTS). Rekomandohet max-age të jetë të paktën 31536000.",
    "Referrer-Policy": "Kontrollon sa informacion referrer dërgohet. Rekomandohet 'strict-origin-when-cross-origin' ose më rreptë.",
    "Permissions-Policy": "Kufizon API-t e shfletuesit (kamera, mikrofon, etj.).",
}

# Fjalë kyçe për të gjetur lidhje privatësi/termave
PRIVACY_TERMS_KEYWORDS = [
    "privacy", "privatësi", "privatësia", "terms", "kushte", "terms of use",
    "terms of service", "legal", "ligjor", "gdpr", "cookie policy", "politika e cookies",
    "politika e privatësisë", "disclaimer", "shpallje"
]


def get_db():
    """Lidhje me bazën e të dhënave SQLite."""
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Inicializon tabelën e raporteve."""
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            created_at TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def normalize_url(url: str) -> str:
    """Shton https:// nëse mungon."""
    url = url.strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def check_ssl(url: str) -> dict:
    """Kontrollon nëse faqja përdor HTTPS dhe nëse certifikati është i vlefshëm."""
    result = {"passed": False, "message": "", "details": ""}
    parsed = urlparse(url)
    if parsed.scheme != "https":
        result["message"] = "Faqja nuk përdor HTTPS"
        result["details"] = "Rekomandohet përdorimi i HTTPS për të mbrojtur të dhënat në tranzit."
        return result
    try:
        r = requests.get(url, timeout=app.config["REQUEST_TIMEOUT"], verify=True)
        result["passed"] = True
        result["message"] = "HTTPS aktiv me certifikat të vlefshëm"
        result["details"] = "Lidhja është e enkriptuar dhe certifikati verifikohet."
    except requests.exceptions.SSLError as e:
        result["message"] = "Problem me certifikatin SSL"
        result["details"] = str(e)[:200]
    except requests.exceptions.RequestException as e:
        result["message"] = "Gabim gjatë lidhjes"
        result["details"] = str(e)[:200]
    return result


def check_headers(url: str) -> list:
    """Merr headers dhe krahason me listën e headers të sigurisë."""
    findings = []
    try:
        r = requests.get(
            url,
            timeout=app.config["REQUEST_TIMEOUT"],
            verify=True,
            allow_redirects=True,
        )
        headers_lower = {k.lower(): v for k, v in r.headers.items()}
        for header_name, recommendation in SECURITY_HEADERS.items():
            key = header_name.lower()
            if key in headers_lower:
                findings.append({
                    "header": header_name,
                    "present": True,
                    "value": headers_lower[key][:100],
                    "recommendation": recommendation,
                })
            else:
                findings.append({
                    "header": header_name,
                    "present": False,
                    "value": None,
                    "recommendation": recommendation,
                })
        return findings
    except requests.exceptions.RequestException:
        return []


def find_privacy_terms_links(url: str, html: str) -> list:
    """Gjen lidhje që duken si politika e privatësisë ose kushtet e përdorimit."""
    found = []
    if not html:
        return found
    soup = BeautifulSoup(html, "html.parser")
    pattern = re.compile("|".join(PRIVACY_TERMS_KEYWORDS), re.I)
    for a in soup.find_all("a", href=True):
        text = (a.get_text() or "").strip()
        href = a.get("href", "")
        if not href or href.startswith("#") or href.startswith("javascript:"):
            continue
        full_url = urljoin(url, href)
        if pattern.search(text) or pattern.search(href):
            found.append({"text": text[:80] or "(pa tekst)", "url": full_url})
    # Heqim dublikatë sipas URL
    seen = set()
    unique = []
    for item in found:
        if item["url"] not in seen:
            seen.add(item["url"])
            unique.append(item)
    return unique[:15]


def analyze_url(url: str) -> dict:
    """Kryen analizën e plotë të sigurisë për një URL."""
    url = normalize_url(url)
    if not url:
        return {"error": "URL e pavlefshme"}

    report = {
        "url": url,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "ssl": None,
        "headers": [],
        "privacy_terms_links": [],
        "summary": {"passed": 0, "warnings": 0, "recommendations": []},
    }

    # 1. SSL/HTTPS
    report["ssl"] = check_ssl(url)
    if report["ssl"]["passed"]:
        report["summary"]["passed"] += 1
    else:
        report["summary"]["warnings"] += 1
        report["summary"]["recommendations"].append(report["ssl"]["message"])

    # 2. Headers
    report["headers"] = check_headers(url)
    headers_present = sum(1 for h in report["headers"] if h["present"])
    report["summary"]["passed"] += headers_present
    missing = [h["header"] for h in report["headers"] if not h["present"]]
    if missing:
        report["summary"]["warnings"] += len(missing)
        report["summary"]["recommendations"].extend(
            [f"Mungon header-i: {h}" for h in missing]
        )

    # 3. Privacy / Terms (duhet të marrim HTML)
    try:
        r = requests.get(
            url,
            timeout=app.config["REQUEST_TIMEOUT"],
            verify=True,
            headers={"User-Agent": "SecurityScanner/1.0"},
        )
        report["privacy_terms_links"] = find_privacy_terms_links(url, r.text)
        if report["privacy_terms_links"]:
            report["summary"]["passed"] += 1
        else:
            report["summary"]["warnings"] += 1
            report["summary"]["recommendations"].append(
                "Nuk u gjetën lidhje të qarta për politika privatësie ose kushte përdorimi."
            )
    except requests.exceptions.RequestException:
        report["privacy_terms_links"] = []
        report["summary"]["warnings"] += 1
        report["summary"]["recommendations"].append(
            "Nuk u lexua faqja për të kërkuar lidhje privatësie/termash."
        )

    return report


@app.route("/")
def index():
    """Faqja kryesore me formularin e analizës."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """API: merr URL, kthen raportin e analizës."""
    data = request.get_json(force=True, silent=True) or {}
    url = (data.get("url") or request.form.get("url") or "").strip()
    if not url:
        return jsonify({"error": "URL kërkohet"}), 400
    report = analyze_url(url)
    if "error" in report:
        return jsonify(report), 400
    # Ruaj në DB (opsionale)
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO reports (url, created_at, result_json) VALUES (?, ?, ?)",
            (report["url"], report["timestamp"], json.dumps(report)),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass
    return jsonify(report)


@app.route("/api/reports", methods=["GET"])
def api_reports():
    """Liston raportet e ruajtura (opsionale)."""
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT id, url, created_at FROM reports ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    except Exception:
        return jsonify([])


if __name__ == "__main__":
    init_db()
    # Porti 5000 ne Windows shpesh rezervohet nga sistemi - perdorim 5050
    app.run(debug=True, host="127.0.0.1", port=5050)
