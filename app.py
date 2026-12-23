import os

from flask import Flask
from src.hybrid_waf.routes.main import main_bp
from src.hybrid_waf.routes.proxy import proxy_bp  # Import proxy Blueprint

app = Flask(__name__)
app.secret_key = os.environ.get("WAFINITY_SECRET_KEY", "change-this-in-production")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("WAFINITY_COOKIE_SECURE", "0") == "1",
)

# Register blueprints
app.register_blueprint(main_bp)
app.register_blueprint(proxy_bp)

if __name__ == '__main__':
    debug_mode = os.environ.get("WAFINITY_DEBUG", "0") == "1"
    app.run(debug=debug_mode)
