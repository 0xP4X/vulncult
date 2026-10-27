from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from verifier import request_once

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LAB_URL = "http://127.0.0.1:18080"
DEFAULT_LAB_WEBROOT = BASE_DIR.parent / "lab" / "webroot"
DEFAULT_SESSION_DIR = Path("/tmp/vv-sessions")


def _first_line(body: str, prefix: str) -> str | None:
    for line in body.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


class LabManager:
    def __init__(
        self,
        autostart: bool = True,
        *,
        url: str | None = None,
        webroot: Path | None = None,
        session_dir: Path | None = None,
        log_path: Path | None = None,
        php_binary: str | None = None,
    ) -> None:
        self.url = (url or os.environ.get("VV_LAB_URL", DEFAULT_LAB_URL)).rstrip("/")
        self.webroot = Path(webroot or os.environ.get("VV_LAB_WEBROOT", str(DEFAULT_LAB_WEBROOT)))
        self.session_dir = Path(
            session_dir or os.environ.get("VV_LAB_SESSION_DIR", str(DEFAULT_SESSION_DIR))
        )
        self.log_path = Path(log_path or os.environ.get("VV_LAB_LOG", str(BASE_DIR / "lab.log")))
        self.php_binary = php_binary or os.environ.get("VV_PHP_BINARY", "")
        self.proc: subprocess.Popen[bytes] | None = None
        self.lock = threading.Lock()
        if autostart:
            threading.Thread(target=self.start, daemon=True).start()

    def status(self) -> dict[str, Any]:
        response = request_once("GET", f"{self.url}/index.php", timeout=2.5, verify_tls=True)
        if not response["ok"]:
            return {
                "running": False,
                "url": self.url,
                "managed": self.proc is not None and self.proc.poll() is None,
                "error": response["error"],
            }
        body = response["body"] or ""
        return {
            "running": True,
            "url": self.url,
            "managed": self.proc is not None and self.proc.poll() is None,
            "status": response["status"],
            "body": body[:400],
            "php_version": _first_line(body, "PHP "),
            "sapi": _first_line(body, "SAPI "),
            "upload_progress": _first_line(body, "upload_progress "),
            "session_path": str(self.session_dir),
        }

    def start(self) -> dict[str, Any]:
        with self.lock:
            current = self.status()
            if current.get("running"):
                return current
            php = shutil.which(self.php_binary) if self.php_binary else shutil.which("php")
            if not php:
                return {"running": False, "url": self.url, "error": "php executable not found"}
            if not (self.webroot / "index.php").exists():
                return {
                    "running": False,
                    "url": self.url,
                    "error": f"lab webroot missing: {self.webroot}",
                }
            parsed = urlsplit(self.url)
            if not parsed.hostname:
                return {"running": False, "url": self.url, "error": "invalid lab URL"}
            bind = f"{parsed.hostname}:{parsed.port or 80}"
            self.session_dir.mkdir(parents=True, exist_ok=True)
            try:
                self.session_dir.chmod(0o1777)
            except OSError:
                pass
            cmd = [
                php,
                "-d",
                f"session.save_path={self.session_dir}",
                "-d",
                "session.upload_progress.enabled=1",
                "-d",
                "session.upload_progress.cleanup=Off",
                "-d",
                "session.use_only_cookies=0",
                "-d",
                "session.use_strict_mode=0",
                "-d",
                "session.upload_progress.freq=1%",
                "-d",
                "session.upload_progress.min_freq=0",
                "-d",
                "display_errors=1",
                "-d",
                "error_reporting=E_ALL",
                "-d",
                "memory_limit=32M",
                "-S",
                bind,
                "-t",
                str(self.webroot),
            ]
            env = os.environ.copy()
            env.setdefault("PHP_CLI_SERVER_WORKERS", "4")
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            log = open(self.log_path, "ab", buffering=0)
            self.proc = subprocess.Popen(
                cmd,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
            for _ in range(50):
                time.sleep(0.1)
                if self.proc.poll() is not None:
                    return {
                        "running": False,
                        "url": self.url,
                        "error": f"lab exited with code {self.proc.returncode}; see {self.log_path}",
                    }
                current = self.status()
                if current.get("running"):
                    return current
            return {"running": False, "url": self.url, "error": "lab did not become reachable"}

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                return {"running": False, "managed": False, "message": "no managed lab process"}
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
            return {"running": False, "managed": False, "message": "managed lab stopped"}
