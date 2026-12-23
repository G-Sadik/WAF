import os
import secrets
import time
from collections import defaultdict, deque
from hmac import compare_digest

from flask import Blueprint, render_template, request, redirect, url_for, session

main_bp = Blueprint('main', __name__)
_LOGIN_WINDOW_SECONDS = 60
_LOGIN_MAX_ATTEMPTS = 8
_login_attempts: dict[str, deque[float]] = defaultdict(deque)


def _is_logged_in() -> bool:
    return bool(session.get("authenticated"))


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _is_rate_limited(ip_address: str) -> bool:
    now = time.time()
    bucket = _login_attempts[ip_address]
    while bucket and now - bucket[0] > _LOGIN_WINDOW_SECONDS:
        bucket.popleft()
    return len(bucket) >= _LOGIN_MAX_ATTEMPTS


def _record_attempt(ip_address: str) -> None:
    _login_attempts[ip_address].append(time.time())


def _ensure_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _csrf_valid(submitted_token: str | None) -> bool:
    session_token = session.get("csrf_token")
    if not submitted_token or not session_token:
        return False
    return compare_digest(submitted_token, session_token)


@main_bp.route('/')
def index():
    return render_template('index.html')


@main_bp.route('/login', methods=['GET', 'POST'])
def login():
    if _is_logged_in():
        return redirect(url_for('main.home'))

    csrf_token = _ensure_csrf_token()
    error = None
    configured_user = os.environ.get("WAFINITY_ADMIN_USERNAME", "admin")
    configured_pass = os.environ.get("WAFINITY_ADMIN_PASSWORD", "admin123")

    if request.method == 'POST':
        ip_address = _client_ip()
        if _is_rate_limited(ip_address):
            error = "Too many login attempts. Please wait a minute and try again."
            return render_template('login.html', error=error, csrf_token=csrf_token), 429

        submitted_csrf = request.form.get("csrf_token")
        if not _csrf_valid(submitted_csrf):
            error = "Session validation failed. Refresh the page and try again."
            _record_attempt(ip_address)
            return render_template('login.html', error=error, csrf_token=csrf_token), 400

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if compare_digest(username, configured_user) and compare_digest(password, configured_pass):
            session["authenticated"] = True
            session["username"] = username
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for('main.home'))

        _record_attempt(ip_address)
        error = "Invalid username or password."

    return render_template('login.html', error=error, csrf_token=csrf_token)


@main_bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('main.login'))


@main_bp.route('/home')
def home():
    if not _is_logged_in():
        return redirect(url_for('main.login'))
    return render_template(
        'home.html',
        csrf_token=_ensure_csrf_token(),
        username=session.get("username", "Admin"),
    )
