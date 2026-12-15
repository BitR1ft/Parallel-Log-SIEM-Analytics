#!/usr/bin/env python3
"""Local web dashboard for the parallel log and SIEM analytics engine.

The dashboard is intentionally dependency-free: it uses only the Python
standard library and the analyzer binaries that `make` already builds.  The
server binds to loopback, keeps uploads in a temporary directory, and deletes
them as soon as the run finishes.

Usage:
    python3 scripts/gui.py                 # open http://127.0.0.1:8765
    python3 scripts/gui.py --no-browser    # print the URL instead
    python3 scripts/gui.py --port 9000
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
GUI_DIR = ROOT / "gui"
BUILD_DIR = ROOT / "build"
RESULTS_DIR = ROOT / "results"

RUN_TIMEOUT_SECONDS = 300
DEFAULT_MAX_UPLOAD_MB = 256
ALLOWED_SUFFIXES = {".csv", ".log", ".txt"}
REJECT_DRAIN_BYTES = 8 * 1024 * 1024

SAMPLES = {
    "sample.csv": {
        "path": ROOT / "data" / "sample.csv",
        "label": "Sample CSV",
        "detail": "29 records · 2.2 KB",
    },
    "sample_syslog.log": {
        "path": ROOT / "data" / "sample_syslog.log",
        "label": "Syslog sample",
        "detail": "6 records · 496 B",
    },
}

ENGINES = {
    "sequential": {
        "label": "Sequential",
        "binary": "log_analyzer",
        "blurb": "Single process baseline",
        "parallel": False,
        "threads": False,
        "ranks": False,
    },
    "openmp": {
        "label": "OpenMP",
        "binary": "log_analyzer_omp",
        "blurb": "Shared-memory threads",
        "parallel": True,
        "threads": True,
        "ranks": False,
    },
    "mpi": {
        "label": "MPI",
        "binary": "log_analyzer_mpi",
        "blurb": "Multi-process ranks",
        "parallel": True,
        "threads": False,
        "ranks": True,
    },
    "hybrid": {
        "label": "Hybrid",
        "binary": "log_analyzer_hybrid",
        "blurb": "MPI ranks + OpenMP threads",
        "parallel": True,
        "threads": True,
        "ranks": True,
    },
}

RULE_IDS = (
    "failed_login",
    "high_rate",
    "error_spike",
    "restricted",
    "nonworking",
)

RUN_LOCK = threading.Lock()
STARTED_AT = datetime.now(timezone.utc)


class GuiError(Exception):
    """An error that should be shown to the dashboard user."""

    def __init__(
        self,
        status: int,
        message: str,
        hint: str = "",
        detail: str = "",
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.hint = hint
        self.detail = detail


def git_output(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "Unknown CPU"


RELEASE_NAME = git_output("describe", "--tags", "--always", "--dirty") or "local"
RELEASE_COMMIT = git_output("rev-parse", "--short", "HEAD")
CPU_MODEL = cpu_model()
LOGICAL_CPUS = os.cpu_count() or 1


def binary_available(engine: str) -> tuple[bool, str]:
    config = ENGINES[engine]
    path = BUILD_DIR / config["binary"]
    if not path.is_file():
        return False, "Not built yet"
    if not os.access(path, os.X_OK):
        return False, "Binary is not executable"
    if engine in ("mpi", "hybrid") and shutil.which("mpirun") is None:
        return False, "mpirun is not installed"
    return True, ""


def sample_payload() -> list[dict[str, Any]]:
    items = []
    for sample_id, info in SAMPLES.items():
        path: Path = info["path"]
        items.append(
            {
                "id": sample_id,
                "label": info["label"],
                "detail": info["detail"],
                "bytes": path.stat().st_size if path.exists() else 0,
                "format": "syslog" if path.suffix.lower() == ".log" else "csv",
            }
        )
    return items


def engine_payload() -> list[dict[str, Any]]:
    items = []
    for engine_id, config in ENGINES.items():
        available, reason = binary_available(engine_id)
        items.append(
            {
                "id": engine_id,
                "label": config["label"],
                "blurb": config["blurb"],
                "available": available,
                "reason": reason,
                "parallel": config["parallel"],
            }
        )
    return items


def health_payload(max_upload_mb: int) -> dict[str, Any]:
    return {
        "ok": True,
        "release": {
            "name": RELEASE_NAME,
            "commit": RELEASE_COMMIT,
            "started_at": STARTED_AT.isoformat(),
        },
        "host": {
            "cpu": CPU_MODEL,
            "logical_cpus": LOGICAL_CPUS,
            "python": platform.python_version(),
        },
        "engines": engine_payload(),
        "samples": sample_payload(),
        "limits": {
            "max_upload_mb": max_upload_mb,
            "timeout_seconds": RUN_TIMEOUT_SECONDS,
        },
        "demo_available": (RESULTS_DIR / "phase4_demo.json").is_file(),
    }


def demo_payload() -> dict[str, Any]:
    path = RESULTS_DIR / "phase4_demo.json"
    if not path.is_file():
        raise GuiError(
            404,
            "The measured Phase 4 demo data is not available.",
            "Run `make demo` first, or open results/phase4_demo.md in the repository.",
        )
    try:
        payload = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise GuiError(500, "Could not read results/phase4_demo.json.", detail=str(exc))
    summary = []
    for row in payload.get("summary", []):
        summary.append(
            {
                "configuration": row.get("configuration", ""),
                "total_workers": row.get("total_workers", 1),
                "median_internal_seconds": row.get("median_internal_seconds"),
                "min_internal_seconds": row.get("min_internal_seconds"),
                "max_internal_seconds": row.get("max_internal_seconds"),
                "speedup_vs_sequential": row.get("speedup_vs_sequential"),
                "median_records_per_second": row.get("median_records_per_second"),
                "valid_records": row.get("valid_records"),
                "malformed_records": row.get("malformed_records"),
                "findings": row.get("findings"),
            }
        )
    return {
        "ok": True,
        "generated_utc": payload.get("generated_utc"),
        "method": payload.get("method", {}),
        "environment": payload.get("environment", {}),
        "dataset": payload.get("dataset", {}),
        "summary": summary,
    }


def parse_int(
    values: dict[str, list[str]],
    key: str,
    default: int,
    low: int,
    high: int,
) -> int:
    raw = values.get(key, [str(default)])[0]
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise GuiError(400, f"Invalid {key} value '{raw}'.", "Use a whole number.")
    if value < low or value > high:
        raise GuiError(
            400,
            f"{key} must be between {low} and {high}.",
            f"Received {value}.",
        )
    return value


def parse_disabled(values: dict[str, list[str]]) -> list[str]:
    raw = values.get("disabled", [""])[0]
    if not raw:
        return []
    rules = []
    for part in raw.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in RULE_IDS:
            raise GuiError(400, f"Unknown rule '{name}'.")
        if name not in rules:
            rules.append(name)
    return rules


def sanitize_filename(raw: str) -> str:
    name = Path(raw.replace("\\", "/")).name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if not name:
        name = "upload.csv"
    if len(name) > 120:
        stem = Path(name).stem[:80]
        suffix = Path(name).suffix[:12]
        name = f"{stem}{suffix}"
    return name


def build_command(
    input_path: Path,
    engine: str,
    threads: int,
    ranks: int,
    disabled: list[str],
) -> tuple[list[str], dict[str, str]]:
    config = ENGINES[engine]
    binary = BUILD_DIR / config["binary"]
    available, reason = binary_available(engine)
    if not available:
        raise GuiError(
            409,
            f"The {config['label']} analyzer is not available.",
            reason + ". Run `make -j4` in the project folder, then reload this page.",
        )

    command: list[str]
    if engine in ("mpi", "hybrid"):
        mpirun = shutil.which("mpirun")
        if not mpirun:
            raise GuiError(
                409,
                "mpirun was not found.",
                "Install MPICH or OpenMPI, then rebuild with `make -j4`.",
            )
        command = [mpirun, "-n", str(ranks), "-bind-to", "none", str(binary)]
    else:
        command = [str(binary)]

    command.append(str(input_path))
    command += ["--format", "json"]
    if engine in ("openmp", "hybrid"):
        command += ["--threads", str(threads)]
    for rule in disabled:
        command += ["--disable-rule", rule]

    environment = os.environ.copy()
    if engine in ("openmp", "hybrid"):
        environment["OMP_NUM_THREADS"] = str(threads)
    return command, environment


def display_command(command: list[str], input_path: Path, display_name: str) -> str:
    parts = []
    for part in command:
        if part == str(input_path):
            parts.append(display_name)
        elif part.startswith(str(ROOT) + os.sep):
            try:
                parts.append(str(Path(part).relative_to(ROOT)))
            except ValueError:
                parts.append(part)
        else:
            parts.append(part)
    return " ".join(shlex.quote(part) for part in parts)


def extract_json(stdout: str) -> dict[str, Any]:
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start < 0 or end < start:
        raise GuiError(
            500,
            "The analyzer did not return a JSON report.",
            "The build may be stale. Run `make -j4` and try again.",
            stdout[-1200:],
        )
    try:
        payload = json.loads(stdout[start : end + 1])
    except json.JSONDecodeError as exc:
        raise GuiError(
            500,
            "The analyzer returned invalid JSON.",
            "Run `make -j4` and try again.",
            f"{exc}\n{stdout[-1200:]}",
        )
    if not isinstance(payload, dict) or "input" not in payload:
        raise GuiError(500, "The analyzer report is missing expected fields.")
    return payload


def run_analysis(
    input_path: Path,
    display_name: str,
    engine: str,
    threads: int,
    ranks: int,
    disabled: list[str],
) -> dict[str, Any]:
    command, environment = build_command(input_path, engine, threads, ranks, disabled)
    label = ENGINES[engine]["label"]
    started_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with RUN_LOCK:
        started = time.perf_counter()
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            start_new_session=True,
        )
        try:
            stdout_bytes, stderr_bytes = process.communicate(timeout=RUN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise GuiError(
                504,
                f"The {label} analysis timed out after {RUN_TIMEOUT_SECONDS} seconds.",
                "Try a smaller file or a lower worker count.",
            )
        wall_seconds = time.perf_counter() - started

    stdout = stdout_bytes.decode("utf-8", errors="replace").strip()
    stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
    if process.returncode != 0:
        raise GuiError(
            500,
            f"The {label} analyzer exited with code {process.returncode}.",
            "Check the processing details below, or run the analyzer in a terminal.",
            stderr[-2000:],
        )

    report = extract_json(stdout)
    if engine == "sequential":
        workers = 1
        actual_threads = 1
        actual_ranks = 1
    elif engine == "openmp":
        workers = threads
        actual_threads = threads
        actual_ranks = 1
    elif engine == "mpi":
        workers = ranks
        actual_threads = 1
        actual_ranks = ranks
    else:
        workers = threads * ranks
        actual_threads = threads
        actual_ranks = ranks

    return {
        "engine": engine,
        "engine_label": label,
        "threads": actual_threads,
        "ranks": actual_ranks,
        "workers": workers,
        "wall_seconds": round(wall_seconds, 6),
        "started_at": started_iso,
        "input": {
            "name": display_name,
            "bytes": input_path.stat().st_size,
            "format": report.get("input", {}).get("format", ""),
        },
        "command": display_command(command, input_path, display_name),
        "report": report,
    }


class GuiServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler, verbose: bool = False):
        super().__init__(address, handler)
        self.verbose = verbose
        self.max_upload_mb = DEFAULT_MAX_UPLOAD_MB


class Handler(BaseHTTPRequestHandler):
    server_version = "LogIntelligence/1.0"
    protocol_version = "HTTP/1.0"

    # Keep the terminal quiet unless --verbose was passed.  Analysis runs
    # print their own one-line summaries in handle_analyze.
    def log_message(self, fmt: str, *args) -> None:
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    def send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(404, {"ok": False, "error": "File not found."})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def drain_body(self, length: int) -> None:
        """Consume a modest rejected upload so the client can read our reply.

        If the server closes a socket while the client is still writing a body,
        some clients report a broken pipe instead of the 4xx JSON response.
        Very large bodies are capped rather than drained in full.
        """
        remaining = min(max(length, 0), REJECT_DRAIN_BYTES)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/health":
            self.send_json(200, health_payload(self.server.max_upload_mb))
            return
        if path == "/api/demo":
            try:
                self.send_json(200, demo_payload())
            except GuiError as exc:
                self.send_json(exc.status, self.error_body(exc))
            return

        static = {
            "/": (GUI_DIR / "index.html", "text/html; charset=utf-8"),
            "/index.html": (GUI_DIR / "index.html", "text/html; charset=utf-8"),
            "/styles.css": (GUI_DIR / "styles.css", "text/css; charset=utf-8"),
            "/app.js": (GUI_DIR / "app.js", "text/javascript; charset=utf-8"),
            "/favicon.svg": (GUI_DIR / "favicon.svg", "image/svg+xml"),
            "/docs/final_report.pdf": (
                ROOT / "docs" / "final_report.pdf",
                "application/pdf",
            ),
            "/docs/RUNBOOK.md": (ROOT / "docs" / "RUNBOOK.md", "text/plain; charset=utf-8"),
        }
        if path in static:
            target, content_type = static[path]
            self.send_file(target, content_type)
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_json(404, {"ok": False, "error": "Page not found."})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        if parsed.path != "/api/analyze":
            self.send_json(404, {"ok": False, "error": "Page not found."})
            return
        self.handle_analyze(parsed)

    def error_body(self, exc: GuiError) -> dict[str, Any]:
        body: dict[str, Any] = {"ok": False, "error": exc.message}
        if exc.hint:
            body["hint"] = exc.hint
        if exc.detail:
            body["detail"] = exc.detail
        return body

    def handle_analyze(self, parsed) -> None:
        query = parse_qs(parsed.query)
        upload_dir: Optional[Path] = None
        try:
            engine = query.get("engine", ["sequential"])[0]
            if engine not in ENGINES:
                raise GuiError(400, f"Unknown engine '{engine}'.")
            threads = parse_int(query, "threads", 4, 1, 64)
            ranks = parse_int(query, "ranks", 2, 1, 16)
            disabled = parse_disabled(query)

            if "sample" in query:
                sample_id = query["sample"][0]
                if sample_id not in SAMPLES:
                    raise GuiError(400, f"Unknown sample '{sample_id}'.")
                input_path: Path = SAMPLES[sample_id]["path"]
                if not input_path.is_file():
                    raise GuiError(
                        404,
                        f"The sample file {sample_id} is missing.",
                        "Restore the data/ folder from the repository.",
                    )
                display_name = sample_id
            else:
                raw_length = self.headers.get("Content-Length")
                if not raw_length:
                    raise GuiError(411, "The upload did not include a length.")
                try:
                    length = int(raw_length)
                except ValueError:
                    raise GuiError(400, "The upload length is invalid.")
                max_bytes = self.server.max_upload_mb * 1024 * 1024
                if length <= 0:
                    raise GuiError(400, "The uploaded file is empty.")
                if length > max_bytes:
                    self.drain_body(length)
                    raise GuiError(
                        413,
                        f"The file is larger than the {self.server.max_upload_mb} MB limit.",
                        "Use the command-line analyzer for larger files.",
                    )

                display_name = sanitize_filename(query.get("name", ["upload.csv"])[0])
                suffix = Path(display_name).suffix.lower()
                if suffix not in ALLOWED_SUFFIXES:
                    self.drain_body(length)
                    raise GuiError(
                        400,
                        "Only .csv, .log and .txt files are supported.",
                        f"Received '{display_name}'.",
                    )

                upload_dir = Path(tempfile.mkdtemp(prefix="log-gui-"))
                input_path = upload_dir / display_name
                remaining = length
                with input_path.open("wb") as handle:
                    while remaining > 0:
                        chunk = self.rfile.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise GuiError(
                                400,
                                "The upload ended before all bytes arrived.",
                            )
                        handle.write(chunk)
                        remaining -= len(chunk)

            if engine in ("sequential", "openmp"):
                ranks = 1
            if engine in ("sequential", "mpi"):
                threads = 1

            result = run_analysis(
                input_path,
                display_name,
                engine,
                threads,
                ranks,
                disabled,
            )
            report = result["report"]
            input_info = report.get("input", {})
            findings = report.get("anomalies", {}).get("total_findings", 0)
            print(
                f"[analysis] {display_name} · {result['engine_label']} ×"
                f"{result['workers']} · {input_info.get('valid_records', 0):,} valid"
                f" · {findings} findings · {result['wall_seconds']:.2f}s",
                flush=True,
            )
            self.send_json(200, {"ok": True, "run": result})
        except GuiError as exc:
            self.send_json(exc.status, self.error_body(exc))
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # keep the server alive, report a clean error
            print(f"[gui] internal error: {exc}", file=sys.stderr, flush=True)
            self.send_json(
                500,
                {
                    "ok": False,
                    "error": "The dashboard hit an unexpected error.",
                    "hint": "Check the terminal running scripts/gui.py.",
                },
            )
        finally:
            if upload_dir is not None:
                shutil.rmtree(upload_dir, ignore_errors=True)


def open_browser(url: str) -> None:
    """Open the dashboard on desktops, in Windows browsers under WSL, or
    with the default browser on a normal Linux desktop."""
    windows_cmd = Path("/mnt/c/Windows/system32/cmd.exe")
    try:
        if os.name == "nt":
            os.startfile(url)  # type: ignore[attr-defined]
            return
        if windows_cmd.exists():
            subprocess.Popen(
                [str(windows_cmd), "/c", "start", "", url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            return
        webbrowser.open(url)
    except OSError:
        pass


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Local dashboard for the parallel log and SIEM analytics engine.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="port (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument(
        "--max-upload-mb",
        type=int,
        default=DEFAULT_MAX_UPLOAD_MB,
        help=f"upload limit in MB (default: {DEFAULT_MAX_UPLOAD_MB})",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="log every HTTP request to the terminal",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    if not (GUI_DIR / "index.html").is_file():
        print(f"missing dashboard files in {GUI_DIR}", file=sys.stderr)
        return 2
    if args.max_upload_mb < 1:
        print("--max-upload-mb must be at least 1", file=sys.stderr)
        return 2

    server: Optional[GuiServer] = None
    port = args.port
    attempts = 1 if port == 0 else 21
    for attempt in range(attempts):
        try:
            server = GuiServer((args.host, port), Handler, verbose=args.verbose)
            break
        except OSError:
            if port == 0 or attempt == attempts - 1:
                print(f"could not bind {args.host}:{port}", file=sys.stderr)
                return 2
            port += 1

    assert server is not None
    server.max_upload_mb = args.max_upload_mb
    actual_port = server.server_address[1]
    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{display_host}:{actual_port}/"
    if port != args.port:
        print(f"[gui] port {args.port} was busy; using {actual_port}", flush=True)

    print()
    print("  Log Intelligence · Parallel SIEM Analytics")
    print(f"  Dashboard   {url}")
    print(f"  Engine      {RELEASE_NAME}")
    print("  Stop        Ctrl+C")
    print(flush=True)

    if not args.no_browser:
        threading.Timer(0.6, open_browser, args=(url,)).start()

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n  Dashboard stopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
