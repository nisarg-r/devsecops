import logging
import os
import uuid
from datetime import datetime

from flask import Flask, g, jsonify, request

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config["ENV"] = os.getenv("FLASK_ENV", "production")
app.config["DEBUG"] = False


# ---------------------------------------------------------------------------
# Request lifecycle hooks
# ---------------------------------------------------------------------------
@app.before_request
def assign_request_id():
    """Attach a unique correlation ID to every inbound request."""
    g.request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    g.start_time = datetime.utcnow()
    logger.info(
        "Incoming request",
        extra={
            "request_id": g.request_id,
            "method": request.method,
            "path": request.path,
            "remote_addr": request.remote_addr,
        },
    )


@app.after_request
def log_response(response):
    """Log response status and latency for every request."""
    duration_ms = (
        (datetime.utcnow() - g.start_time).total_seconds() * 1000
        if hasattr(g, "start_time")
        else -1
    )
    logger.info(
        "Request completed",
        extra={
            "request_id": getattr(g, "request_id", "N/A"),
            "status_code": response.status_code,
            "duration_ms": round(duration_ms, 2),
        },
    )
    # Harden response headers (SEBI CSCRF requirement: secure HTTP headers)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Request-ID"] = getattr(g, "request_id", "N/A")
    return response


# ---------------------------------------------------------------------------
# Health / readiness probes  (used by Kubernetes / ECS health checks)
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health():
    """Liveness probe — confirms the process is alive."""
    return jsonify({"status": "ok", "timestamp": datetime.utcnow().isoformat()}), 200


@app.route("/ready", methods=["GET"])
def ready():
    """Readiness probe — confirms the service is ready to accept traffic."""
    return (
        jsonify(
            {
                "status": "ready",
                "version": os.getenv("APP_VERSION", "local"),
                "timestamp": datetime.utcnow().isoformat(),
            }
        ),
        200,
    )


# ---------------------------------------------------------------------------
# API v1 — Transactions
# ---------------------------------------------------------------------------
@app.route("/api/v1/transactions", methods=["GET"])
def get_transactions():
    """
    Return a paginated list of transactions.

    Query params:
        page  (int, default 1)
        limit (int, default 20, max 100)
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
        limit = min(100, max(1, int(request.args.get("limit", 20))))
    except (TypeError, ValueError):
        return (
            jsonify({"status": "error", "message": "Invalid pagination parameters"}),
            400,
        )

    # Mock data — replace with DB query in production
    sample_transactions = [
        {
            "id": f"TXN-{i:05d}",
            "amount": round(100.0 * i, 2),
            "currency": "INR",
            "status": "SETTLED",
            "timestamp": datetime.utcnow().isoformat(),
            "description": f"Sample transaction {i}",
        }
        for i in range((page - 1) * limit + 1, page * limit + 1)
    ]

    return (
        jsonify(
            {
                "status": "success",
                "request_id": g.request_id,
                "page": page,
                "limit": limit,
                "data": sample_transactions,
            }
        ),
        200,
    )


@app.route("/api/v1/transactions/<string:transaction_id>", methods=["GET"])
def get_transaction(transaction_id):
    """Return a single transaction by ID."""
    if not transaction_id.startswith("TXN-"):
        return (
            jsonify(
                {"status": "error", "message": f"Transaction '{transaction_id}' not found"}
            ),
            404,
        )

    return (
        jsonify(
            {
                "status": "success",
                "request_id": g.request_id,
                "data": {
                    "id": transaction_id,
                    "amount": 1500.00,
                    "currency": "INR",
                    "status": "SETTLED",
                    "timestamp": datetime.utcnow().isoformat(),
                },
            }
        ),
        200,
    )


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def not_found(error):
    return jsonify({"status": "error", "message": "Resource not found"}), 404


@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({"status": "error", "message": "Method not allowed"}), 405


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Unhandled internal server error")
    return jsonify({"status": "error", "message": "Internal server error"}), 500


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    logger.info("Starting application on port %d", port)
    # Never use Flask dev server in production — use Gunicorn via Dockerfile CMD
    app.run(host="0.0.0.0", port=port, debug=False)
