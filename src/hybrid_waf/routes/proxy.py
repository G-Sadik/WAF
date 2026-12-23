import io
import json
import time
from collections import defaultdict, deque
from datetime import datetime
from functools import wraps
from hmac import compare_digest

from flask import Blueprint, request, jsonify, send_file, session
from src.hybrid_waf.utils.signature_checker import check_signature
from src.hybrid_waf.utils.url_auditor import audit_url
import logging
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

# Create a dedicated logger for WAF detections
waf_logger = logging.getLogger('waf_detections')
waf_logger.setLevel(logging.INFO)

# Create file handler
fh = logging.FileHandler('logs/detections.log')
fh.setLevel(logging.INFO)

# Create formatter
formatter = logging.Formatter('%(asctime)s - %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
fh.setFormatter(formatter)

# Add the handler to the logger
if not waf_logger.handlers:
    waf_logger.addHandler(fh)

proxy_bp = Blueprint('proxy', __name__)
_WINDOW_SECONDS = 60
_MAX_REQUESTS_PER_WINDOW = 30
_request_buckets: dict[str, deque[float]] = defaultdict(deque)


def login_required_json(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            return jsonify({
                "status": "error",
                "message": "Authentication required. Please login."
            }), 401
        return func(*args, **kwargs)
    return wrapper


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _is_rate_limited(ip_address: str) -> bool:
    now = time.time()
    bucket = _request_buckets[ip_address]
    while bucket and now - bucket[0] > _WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= _MAX_REQUESTS_PER_WINDOW:
        return True
    bucket.append(now)
    return False


def _csrf_valid() -> bool:
    session_token = session.get("csrf_token")
    header_token = request.headers.get("X-CSRF-Token")
    if not session_token or not header_token:
        return False
    return compare_digest(session_token, header_token)


def protected_json_route(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if _is_rate_limited(_client_ip()):
            return jsonify({
                "status": "error",
                "message": "Too many requests. Please wait and retry."
            }), 429
        if not _csrf_valid():
            return jsonify({
                "status": "error",
                "message": "Session validation failed. Refresh page and retry."
            }), 403
        return func(*args, **kwargs)
    return wrapper


def _build_pdf_report(report: dict) -> io.BytesIO:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 50

    lines = [
        "WAFinity URL Security Report",
        f"Generated: {datetime.utcnow().isoformat()}Z",
        "",
        f"Target URL: {report.get('target_url', 'N/A')}",
        f"Final URL: {report.get('final_url', 'N/A')}",
        f"HTTP Status: {report.get('http_status', 'N/A')}",
        f"Risk Score: {report.get('risk_score', 'N/A')}",
        f"Risk Level: {report.get('risk_level', 'N/A')}",
        "",
        "Findings:",
    ]
    for item in report.get("findings", []):
        lines.append(f"- {item}")
    lines.append("")
    lines.append("Recommended Improvements:")
    for item in report.get("improvements", []):
        lines.append(f"- {item}")
    lines.append("")
    lines.append("TLS:")
    tls = report.get("tls", {})
    lines.append(f"- Enabled: {tls.get('enabled')}")
    lines.append(f"- Issuer: {tls.get('issuer')}")
    lines.append(f"- Expires On: {tls.get('expires_on')}")
    lines.append(f"- Days Remaining: {tls.get('days_remaining')}")
    lines.append("")
    lines.append("DNS:")
    dns = report.get("dns", {})
    lines.append(f"- SPF: {dns.get('spf')}")
    lines.append(f"- DMARC: {dns.get('dmarc')}")
    lines.append("")
    lines.append("Cookie Security:")
    cookies = report.get("cookies", {})
    lines.append(f"- Total Set-Cookie Headers: {cookies.get('total', 0)}")
    lines.append(f"- Missing Secure: {', '.join(cookies.get('missing_secure', [])) or 'None'}")
    lines.append(f"- Missing HttpOnly: {', '.join(cookies.get('missing_httponly', [])) or 'None'}")
    lines.append(f"- Missing SameSite: {', '.join(cookies.get('missing_samesite', [])) or 'None'}")

    pdf.setFont("Helvetica", 10)
    for line in lines:
        if y < 50:
            pdf.showPage()
            pdf.setFont("Helvetica", 10)
            y = height - 50
        pdf.drawString(40, y, str(line)[:130])
        y -= 14

    pdf.save()
    buffer.seek(0)
    return buffer

@proxy_bp.route('/check_request', methods=['POST'])
@login_required_json
@protected_json_route
def check_request():
    data = request.get_json()
    
    user_input = data.get("user_request", "")
    uri = data.get("uri", user_input)
    get_data = data.get("get_data", "")
    post_data = data.get("post_data", "")
    
    # --- Step 1: Signature-Based Detection ---
    signature_result = check_signature(user_input)
    
    if signature_result == "valid":
        waf_logger.info(f"{user_input} - valid")
        return jsonify({
            "status": "valid",
            "message": "All Clear! Your request passed our security checks with flying colors.✨"
        })

    if signature_result == "malicious":
        waf_logger.info(f"{user_input} - malicious(signature)")
        return jsonify({
            "status": "malicious",
            "message": "Critical Alert! Malicious pattern detected in your request.<br>Access Denied!🔒"
        })
    
    # --- Step 2: ML-Based Anomaly Detection (Only for obfuscated requests) ---
    if signature_result == "obfuscated":
        from src.hybrid_waf.utils.preprocessor import extract_features
        from src.hybrid_waf.utils.ml_checker import check_ml_prediction
        
        features = extract_features(uri, get_data, post_data)
        prediction = check_ml_prediction(features)
        
        final_status = "malicious" if prediction == 1 else "valid"
        
        waf_logger.info(f"{user_input} - malicious(ML)" if prediction == 1 else f"{user_input} - valid")
            
        return jsonify({
            "status": "obfuscated",
            "ml_verdict": (
                "🚨 Threat Confirmed! AI Defense System Blocked Suspicious Activity.🔒" 
                if final_status == "malicious" 
                else "✅ Advanced AI Scan Complete: Request Verified Safe ✨"
            ),
            "message": "Suspicious Pattern Detected - Engaging Advanced AI Analysis...",
            "features": features
        })


@proxy_bp.route('/scan_url', methods=['POST'])
@login_required_json
@protected_json_route
def scan_url():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("url") or "").strip()

    if not target_url:
        return jsonify({
            "status": "error",
            "message": "Please provide a URL to scan."
        }), 400

    result = audit_url(target_url)
    return jsonify(result), (400 if result.get("status") == "error" else 200)


@proxy_bp.route('/scan_url/report.json', methods=['GET'])
@login_required_json
def scan_url_report_json():
    target_url = (request.args.get("url") or "").strip()
    if not target_url:
        return jsonify({
            "status": "error",
            "message": "Please provide ?url= for report download."
        }), 400

    result = audit_url(target_url)
    if result.get("status") == "error":
        return jsonify(result), 400

    response = json.dumps(result, indent=2)
    filename = f"wafinity-url-report-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"
    return send_file(
        io.BytesIO(response.encode("utf-8")),
        as_attachment=True,
        download_name=filename,
        mimetype="application/json",
    )


@proxy_bp.route('/scan_url/report.pdf', methods=['GET'])
@login_required_json
def scan_url_report_pdf():
    target_url = (request.args.get("url") or "").strip()
    if not target_url:
        return jsonify({
            "status": "error",
            "message": "Please provide ?url= for report download."
        }), 400

    result = audit_url(target_url)
    if result.get("status") == "error":
        return jsonify(result), 400

    pdf_buffer = _build_pdf_report(result)
    filename = f"wafinity-url-report-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.pdf"
    return send_file(
        pdf_buffer,
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf",
    )