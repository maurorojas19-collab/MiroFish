"""Single-port Render entry point with fail-closed private access."""
import hmac
import os
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, abort, jsonify, request, send_from_directory
from werkzeug.security import safe_join

DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
USERNAME = os.environ.get("MIROFISH_USERNAME", "mauro")
PASSWORD = os.environ.get("MIROFISH_PASSWORD", "")
READY = all(os.environ.get(key) for key in ("LLM_API_KEY", "ZEP_API_KEY", "SECRET_KEY"))

if READY and PASSWORD:
    from app import create_app
    app = create_app()
else:
    app = Flask(__name__, static_folder=None)
    @app.get("/health")
    def health():
        return {"status": "ok", "service": "MiroFish", "configured": False}

def equal(a, b):
    return hmac.compare_digest((a or "").encode("utf-8"), b.encode("utf-8"))

def private_access():
    if request.path == "/health":
        return None
    if not PASSWORD:
        return Response("Private installation. Set MIROFISH_PASSWORD in Render.", status=503)
    auth = request.authorization
    if not auth or auth.type.lower() != "basic" or not equal(auth.username, USERNAME) or not equal(auth.password, PASSWORD):
        return Response("Authentication required.", 401, {"WWW-Authenticate": 'Basic realm="MiroFish", charset="UTF-8"'})
    origin = request.headers.get("Origin")
    if request.headers.get("Sec-Fetch-Site") == "cross-site" or (origin and urlsplit(origin).netloc != request.host):
        abort(403)
    if request.path.startswith("/api/") and not READY:
        return jsonify(success=False, error="Configure LLM_API_KEY, ZEP_API_KEY and SECRET_KEY in Render."), 503
    return None

app.before_request_funcs.setdefault(None, []).insert(0, private_access)

@app.after_request
def protect_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

@app.get("/")
@app.get("/<path:path>")
def frontend(path=""):
    if path == "api" or path.startswith("api/"):
        abort(404)
    candidate = safe_join(str(DIST), path)
    if path and candidate and Path(candidate).is_file():
        return send_from_directory(DIST, path)
    if path.startswith("assets/"):
        abort(404)
    return send_from_directory(DIST, "index.html")
