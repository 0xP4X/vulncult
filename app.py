from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import markdown
from flask import Flask, abort, jsonify, request, send_from_directory

from lab import LabManager
from verifier import (
    MODULE_CATALOG,
    PROFILES,
    ScopeError,
    allowed_networks,
    run_verification,
)

BASE_DIR = Path(__file__).resolve().parent
DOCS_DIR = BASE_DIR / "docs"
SPA_DIR = BASE_DIR / "static" / "spa"
SPA_INDEX = SPA_DIR / "index.html"
RUNS_DIR = BASE_DIR / "runs"
RUNS_FILE = RUNS_DIR / "runs.json"
MAX_RUNS = 100
RATE_LIMIT = 12
RATE_WINDOW = 60
LEGACY_APP_ENABLED = os.environ.get("VV_LEGACY_APP_ENABLED", "").strip().lower() in {
    "1",
    "true",
    "yes",
}
LEGACY_ADMIN_TOKEN = os.environ.get("VV_LEGACY_ADMIN_TOKEN", "").strip()


class RunStore:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        if not RUNS_FILE.exists():
            RUNS_FILE.write_text("[]", encoding="utf-8")

    def list(self) -> list[dict[str, Any]]:
        with self.lock:
            try:
                data = json.loads(RUNS_FILE.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return []
        return data if isinstance(data, list) else []

    def save(self, run: dict[str, Any]) -> None:
        with self.lock:
            runs = self.list()
            runs.insert(0, run)
            RUNS_FILE.write_text(json.dumps(runs[:MAX_RUNS], indent=2), encoding="utf-8")

    def get(self, run_id: str) -> dict[str, Any] | None:
        for run in self.list():
            if run.get("id") == run_id:
                return run
        return None


class RateLimiter:
    def __init__(self) -> None:
        self.hits: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            bucket = self.hits[key]
            while bucket and now - bucket[0] > RATE_WINDOW:
                bucket.popleft()
            if len(bucket) >= RATE_LIMIT:
                return False
            bucket.append(now)
            return True


def render_doc(name: str) -> tuple[str, str]:
    safe_name = Path(name).name
    if safe_name != name or not safe_name.endswith(".md"):
        abort(404)
    path = DOCS_DIR / safe_name
    if not path.exists():
        abort(404)
    text = path.read_text(encoding="utf-8")
    html = markdown.markdown(text, extensions=["fenced_code", "tables", "toc"])
    title = safe_name
    for line in text.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
            break
    return title, html


def doc_excerpt(text: str) -> str:
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "|", "-", "*", "```", ">")):
            continue
        value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
        value = re.sub(r"[*_`]", "", value)
        value = re.sub(r"\s+", " ", value).strip()
        if not value:
            continue
        if len(value) > 180:
            value = value[:177].rstrip() + "..."
        return value
    return ""


def doc_list() -> list[dict[str, str]]:
    docs = []
    for path in sorted(DOCS_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        title = path.stem
        for line in text.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                break
        docs.append({"slug": path.name, "title": title, "summary": doc_excerpt(text)})
    return docs


def create_app(autostart_lab: bool = True) -> Flask:
    if not LEGACY_APP_ENABLED:
        raise RuntimeError(
            "the legacy Flask app is disabled; use Django or set "
            "VV_LEGACY_APP_ENABLED=1 for a temporary rollback"
        )
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["JSON_SORT_KEYS"] = False

    lab = LabManager(autostart=autostart_lab)
    store = RunStore()
    limiter = RateLimiter()
    concurrency = threading.BoundedSemaphore(2)

    @app.before_request
    def protect_legacy_admin():
        if not request.path.startswith(("/api/lab", "/api/runs")):
            return None
        expected = f"Bearer {LEGACY_ADMIN_TOKEN}"
        provided = request.headers.get("Authorization", "")
        if not LEGACY_ADMIN_TOKEN or not hmac.compare_digest(provided, expected):
            return jsonify({"error": "legacy admin token required"}), 403
        return None

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self' data:; "
            "script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
        )
        if request.path.startswith("/static/spa/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response

    def spa_index():
        if not SPA_INDEX.exists():
            return (
                "Frontend build not found. Run `npm install && npm run build` in frontend/.",
                503,
                {"Content-Type": "text/plain; charset=utf-8"},
            )
        response = send_from_directory(SPA_DIR, "index.html")
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/")
    def index():
        return spa_index()

    @app.get("/docs")
    @app.get("/docs/<path:name>")
    def docs_spa(name: str | None = None):
        return spa_index()

    @app.get("/api/modules")
    def api_modules():
        return jsonify({"profiles": PROFILES, "modules": MODULE_CATALOG})

    @app.get("/api/docs")
    def api_docs():
        return jsonify(doc_list())

    @app.get("/api/docs/<path:name>")
    def api_doc(name: str):
        title, html = render_doc(name)
        return jsonify({"slug": name, "title": title, "html": html})

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "ok": True,
                "service": "vulncult.com",
                "version": "2.0.0",
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "allowed_cidrs": [str(network) for network in allowed_networks("configured")],
                "profiles": list(PROFILES),
                "modules": [module["id"] for module in MODULE_CATALOG],
                "lab": lab.status(),
            }
        )

    @app.get("/api/lab")
    def lab_status():
        return jsonify(lab.status())

    @app.post("/api/lab/start")
    def lab_start():
        return jsonify(lab.start())

    @app.post("/api/lab/stop")
    def lab_stop():
        return jsonify(lab.stop())

    @app.post("/api/verify")
    def verify():
        remote = request.remote_addr or "unknown"
        if not limiter.allow(remote):
            return jsonify({"error": "rate limit exceeded; wait a minute and retry"}), 429
        payload = request.get_json(silent=True) or {}
        target = str(payload.get("target", "")).strip()
        path = str(payload.get("path", "/")).strip() or "/"
        probe_path = str(payload.get("probe_path", "")).strip() or path
        authorized = bool(payload.get("authorized", False))
        authorization_reference = str(payload.get("authorization_reference", "")).strip()[:200]
        enable_lab_proof = bool(payload.get("lab_proof", False))
        scope = str(payload.get("scope", "configured")).strip() or "configured"
        profile = str(payload.get("profile", "full")).strip().lower() or "full"
        raw_modules = payload.get("modules")
        modules = [str(item) for item in raw_modules] if isinstance(raw_modules, list) else None
        legacy_module = str(payload.get("module", "")).strip().lower()
        if legacy_module and legacy_module != "all" and not modules:
            modules = [legacy_module]
        if scope not in ("configured", "loopback"):
            return jsonify({"error": "invalid scope"}), 400
        if not concurrency.acquire(blocking=False):
            return jsonify({"error": "another verification is running; retry shortly"}), 429
        try:
            result = run_verification(
                target,
                path=path,
                probe_path=probe_path,
                authorized=authorized,
                authorization_reference=authorization_reference,
                enable_lab_proof=enable_lab_proof,
                scope=scope,
                profile=profile,
                modules=modules,
            )
            result["authorization"] = {
                "attested": authorized,
                "reference": authorization_reference,
            }
            store.save(result)
            return jsonify(result)
        except ScopeError as exc:
            return jsonify({"error": str(exc)}), 400
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"verification failed: {exc}"}), 500
        finally:
            concurrency.release()

    @app.get("/api/runs")
    def runs():
        summarize = []
        for run in store.list():
            summarize.append(
                {
                    "id": run.get("id"),
                    "created_at": run.get("created_at"),
                    "target": run.get("target"),
                    "profile": run.get("profile"),
                    "modules": run.get("modules"),
                    "risk": (run.get("summary") or {}).get("risk"),
                    "headline": (run.get("summary") or {}).get("headline"),
                    "findings": ((run.get("summary") or {}).get("counts") or {}).get("findings"),
                }
            )
        return jsonify(summarize)

    @app.get("/api/runs/<run_id>")
    def run_detail(run_id: str):
        run = store.get(run_id)
        if not run:
            abort(404)
        return jsonify(run)

    @app.get("/runs/<run_id>")
    def run_spa(run_id: str):
        return spa_index()

    @app.get("/favicon.ico")
    def favicon():
        return send_from_directory(SPA_DIR, "favicon.svg", mimetype="image/svg+xml")

    @app.get("/<path:path>")
    def spa_fallback(path: str):
        if path.startswith(("api/", "static/")):
            abort(404)
        return spa_index()

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="VulnCult — vulnerability verification platform")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="bind port (default: 8080)")
    parser.add_argument("--no-lab", action="store_true", help="do not auto-start the bundled lab")
    parser.add_argument("--debug", action="store_true", help="enable Flask debug mode")
    args = parser.parse_args()
    app = create_app(autostart_lab=not args.no_lab)
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
