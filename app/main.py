"""
DevSecOps Pipeline Demo — Secure Flask API
Demonstrates secure coding practices aligned with OWASP Top 10.
"""

import logging
import os
import re
import secrets
from functools import wraps

from flask import Flask, abort, jsonify, request

# ---------------------------------------------------------------------------
# Logging — structured, no sensitive data leakage (OWASP A09:2021)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z",
)
logger = logging.getLogger("devsecops-api")

# ---------------------------------------------------------------------------
# App Initialization
# ---------------------------------------------------------------------------
app = Flask(__name__)

# Security: Generate a random secret key — never hardcode (OWASP A02:2021)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

# Security: Disable debug mode in production
app.config["DEBUG"] = False


# ---------------------------------------------------------------------------
# Security Middleware
# ---------------------------------------------------------------------------
@app.after_request
def set_security_headers(response):
    """
    Set security headers on every response (OWASP A05:2021 Security Misconfiguration).
    """
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"  # Modern browsers; rely on CSP
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains; preload"
    )
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    # Remove server identification header
    response.headers.pop("Server", None)
    return response


# ---------------------------------------------------------------------------
# Input Validation Helpers (OWASP A03:2021 Injection)
# ---------------------------------------------------------------------------
SAFE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9\s\-_.]{1,100}$")


def validate_input(value: str, pattern: re.Pattern = SAFE_NAME_PATTERN) -> str:
    """Validate and sanitize user input against a whitelist pattern."""
    if not value or not isinstance(value, str):
        abort(400, description="Input must be a non-empty string.")
    cleaned = value.strip()
    if not pattern.match(cleaned):
        logger.warning("Input validation failed for value: [REDACTED]")
        abort(400, description="Input contains invalid characters.")
    return cleaned


# ---------------------------------------------------------------------------
# Rate Limiting — simple in-memory token bucket (OWASP API4:2023)
# ---------------------------------------------------------------------------
_rate_limit_store: dict[str, list[float]] = {}
RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("RATE_LIMIT_MAX", "60"))
RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_WINDOW", "60"))


def rate_limit(f):
    """Simple per-IP rate limiter to prevent abuse."""

    @wraps(f)
    def decorated(*args, **kwargs):
        import time

        client_ip = request.remote_addr or "unknown"
        now = time.time()
        window_start = now - RATE_LIMIT_WINDOW_SECONDS

        # Clean old entries
        if client_ip in _rate_limit_store:
            _rate_limit_store[client_ip] = [
                t for t in _rate_limit_store[client_ip] if t > window_start
            ]
        else:
            _rate_limit_store[client_ip] = []

        if len(_rate_limit_store[client_ip]) >= RATE_LIMIT_MAX_REQUESTS:
            logger.warning("Rate limit exceeded for IP: %s", client_ip)
            return (
                jsonify({"error": "Rate limit exceeded. Try again later."}),
                429,
            )

        _rate_limit_store[client_ip].append(now)
        return f(*args, **kwargs)

    return decorated


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint for container orchestrators (K8s liveness probe)."""
    return jsonify({"status": "healthy", "service": "devsecops-demo"}), 200


@app.route("/api/v1/greet", methods=["POST"])
@rate_limit
def greet():
    """
    Greet endpoint with input validation.
    Expects JSON: {"name": "string"}
    """
    data = request.get_json(silent=True)
    if not data:
        abort(400, description="Request body must be valid JSON.")

    name = validate_input(data.get("name", ""))
    logger.info("Greeting requested for validated name.")
    return jsonify({"message": f"Hello, {name}! Welcome to the secure API."}), 200


@app.route("/api/v1/items", methods=["GET"])
@rate_limit
def list_items():
    """Returns a sample list of items — demonstrates safe JSON serialization."""
    items = [
        {"id": 1, "name": "Terraform Module", "category": "IaC"},
        {"id": 2, "name": "Trivy Scanner", "category": "Security"},
        {"id": 3, "name": "GitHub Actions", "category": "CI/CD"},
    ]
    return jsonify({"items": items, "count": len(items)}), 200


# ---------------------------------------------------------------------------
# Error Handlers — never leak stack traces (OWASP A09:2021)
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(error):
    return jsonify({"error": "Bad Request", "message": str(error.description)}), 400


@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not Found"}), 404


@app.errorhandler(429)
def too_many_requests(error):
    return jsonify({"error": "Too Many Requests"}), 429


@app.errorhandler(500)
def internal_error(error):
    logger.error("Internal server error occurred.")
    return jsonify({"error": "Internal Server Error"}), 500


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    # Security: Bind to 0.0.0.0 inside container, never enable debug in prod
    app.run(host="0.0.0.0", port=port, debug=False)
