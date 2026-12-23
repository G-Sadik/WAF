from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPCookieProcessor

import dns.resolver


def _normalize_url(target_url: str) -> str:
    value = (target_url or "").strip()
    if not value:
        return ""
    if not urlparse(value).scheme:
        return f"https://{value}"
    return value


def _is_public_ip(ip_value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_value)
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_safe_destination(parsed_url) -> str | None:
    if parsed_url.scheme.lower() not in {"http", "https"}:
        return "Only http:// or https:// URLs are allowed."
    hostname = parsed_url.hostname
    if not hostname:
        return "Invalid URL host."
    if hostname.lower() in {"localhost"}:
        return "Localhost addresses are not allowed."
    try:
        resolved = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return "Could not resolve target host."
    for entry in resolved:
        ip_value = entry[4][0]
        if not _is_public_ip(ip_value):
            return "Target resolves to a private or restricted network address."
    return None


def _extract_cookie_name(cookie_header: str) -> str:
    first_part = cookie_header.split(";", 1)[0].strip()
    if "=" in first_part:
        return first_part.split("=", 1)[0].strip() or "unnamed-cookie"
    return "unnamed-cookie"


def _get_dns_security(domain: str) -> dict:
    def _resolve_txt() -> list[str]:
        txt_values: list[str] = []
        answers = dns.resolver.resolve(domain, "TXT")
        for answer in answers:
            fragments = [fragment.decode("utf-8", errors="ignore") for fragment in answer.strings]
            txt_values.append("".join(fragments))
        return txt_values

    spf_status = "missing"
    dmarc_status = "missing"

    try:
        txt_records = _resolve_txt()
        if any(record.lower().startswith("v=spf1") for record in txt_records):
            spf_status = "configured"
    except Exception:
        spf_status = "unknown"

    try:
        dmarc_answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc_values = []
        for answer in dmarc_answers:
            fragments = [fragment.decode("utf-8", errors="ignore") for fragment in answer.strings]
            dmarc_values.append("".join(fragments))
        if any(record.lower().startswith("v=dmarc1") for record in dmarc_values):
            dmarc_status = "configured"
    except Exception:
        dmarc_status = "unknown"

    return {"spf": spf_status, "dmarc": dmarc_status}


def _get_tls_security(hostname: str, scheme: str) -> dict:
    tls_info = {
        "enabled": False,
        "issuer": None,
        "expires_on": None,
        "days_remaining": None,
    }

    if scheme.lower() != "https":
        return tls_info

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as wrapped:
                cert = wrapped.getpeercert()

        issuer_parts = cert.get("issuer", ())
        issuer = ""
        for entry in issuer_parts:
            if entry and entry[0] and len(entry[0]) == 2 and entry[0][0] == "organizationName":
                issuer = entry[0][1]
                break
        if not issuer:
            issuer = "Unknown"

        expires_raw = cert.get("notAfter")
        expires_on = None
        days_remaining = None
        if expires_raw:
            expires_dt = parsedate_to_datetime(expires_raw)
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_remaining = max((expires_dt - now).days, 0)
            expires_on = expires_dt.date().isoformat()

        tls_info.update(
            {
                "enabled": True,
                "issuer": issuer,
                "expires_on": expires_on,
                "days_remaining": days_remaining,
            }
        )
    except Exception:
        return tls_info

    return tls_info


def audit_url(target_url: str) -> dict:
    normalized_url = _normalize_url(target_url)
    if not normalized_url:
        return {"status": "error", "message": "Please provide a valid URL."}

    parsed = urlparse(normalized_url)
    if not parsed.hostname:
        return {"status": "error", "message": "Invalid URL format."}
    safety_error = _validate_safe_destination(parsed)
    if safety_error:
        return {"status": "error", "message": safety_error}

    findings: list[str] = []
    improvements: list[str] = []
    risk_score = 0

    try:
        opener = build_opener(HTTPCookieProcessor())
        request = Request(
            normalized_url,
            method="GET",
            headers={"User-Agent": "WAFinity-URL-Auditor/1.0"},
        )
        response = opener.open(request, timeout=12)
        final_url = response.geturl()
        http_status = getattr(response, "status", None) or response.getcode()
        headers = response.headers
    except Exception as exc:
        return {
            "status": "error",
            "message": f"Unable to scan URL: {exc}",
            "target_url": normalized_url,
        }

    if isinstance(http_status, int):
        if http_status >= 500:
            risk_score += 20
            findings.append("Server returned 5xx response.")
            improvements.append("Investigate server-side errors and availability.")
        elif http_status >= 400:
            risk_score += 10
            findings.append("Target returned 4xx response.")

    final_parsed = urlparse(final_url)
    final_safety_error = _validate_safe_destination(final_parsed)
    if final_safety_error:
        return {"status": "error", "message": final_safety_error, "target_url": normalized_url}
    tls = _get_tls_security(final_parsed.hostname or parsed.hostname, final_parsed.scheme or parsed.scheme)
    if not tls.get("enabled"):
        risk_score += 30
        findings.append("HTTPS/TLS is not enabled for the final destination.")
        improvements.append("Enable HTTPS and enforce redirects from HTTP to HTTPS.")
    else:
        days = tls.get("days_remaining")
        if isinstance(days, int) and days < 15:
            risk_score += 20
            findings.append("TLS certificate expires soon.")
            improvements.append("Renew TLS certificate to avoid outage and trust issues.")

    dns_security = _get_dns_security(final_parsed.hostname or parsed.hostname)
    if dns_security["spf"] != "configured":
        risk_score += 10
        findings.append("SPF record is missing or could not be verified.")
        improvements.append("Add an SPF DNS TXT record to reduce email spoofing risk.")
    if dns_security["dmarc"] != "configured":
        risk_score += 10
        findings.append("DMARC record is missing or could not be verified.")
        improvements.append("Publish a DMARC policy and monitor reports.")

    cookie_headers = headers.get_all("Set-Cookie") or []
    missing_secure: list[str] = []
    missing_httponly: list[str] = []
    missing_samesite: list[str] = []
    for cookie in cookie_headers:
        lowered = cookie.lower()
        cookie_name = _extract_cookie_name(cookie)
        if "secure" not in lowered:
            missing_secure.append(cookie_name)
        if "httponly" not in lowered:
            missing_httponly.append(cookie_name)
        if "samesite=" not in lowered:
            missing_samesite.append(cookie_name)

    if missing_secure:
        risk_score += min(len(missing_secure) * 5, 20)
        findings.append("One or more cookies are missing the Secure flag.")
        improvements.append("Set Secure on cookies to restrict transmission to HTTPS.")
    if missing_httponly:
        risk_score += min(len(missing_httponly) * 5, 20)
        findings.append("One or more cookies are missing the HttpOnly flag.")
        improvements.append("Set HttpOnly on session cookies to reduce XSS impact.")
    if missing_samesite:
        risk_score += min(len(missing_samesite) * 3, 12)
        findings.append("One or more cookies are missing the SameSite attribute.")
        improvements.append("Use SameSite=Lax or SameSite=Strict for stateful cookies.")

    risk_score = min(risk_score, 100)
    if risk_score >= 70:
        risk_level = "high"
    elif risk_score >= 35:
        risk_level = "moderate"
    else:
        risk_level = "good"

    if not findings:
        findings.append("No major issues detected by baseline checks.")
    if not improvements:
        improvements.append("Maintain regular vulnerability scans and patch cadence.")

    return {
        "status": "ok",
        "target_url": normalized_url,
        "final_url": final_url,
        "http_status": http_status,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "improvements": improvements,
        "tls": tls,
        "dns": dns_security,
        "cookies": {
            "total": len(cookie_headers),
            "missing_secure": missing_secure,
            "missing_httponly": missing_httponly,
            "missing_samesite": missing_samesite,
        },
        "scanned_at": datetime.utcnow().isoformat() + "Z",
    }
