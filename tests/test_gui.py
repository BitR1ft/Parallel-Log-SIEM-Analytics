#!/usr/bin/env python3
"""HTTP integration tests for the local dashboard.

The tests start the real stdlib server on an ephemeral loopback port and drive
the same API the browser uses.  Each analysis therefore executes a real
compiled analyzer binary and inspects its JSON report.  No browser and no
third-party packages are required.

Run with: python3 tests/test_gui.py
"""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import gui  # noqa: E402 - path is prepared above

DATA = ROOT / "data"


def post(path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
    request = urllib.request.Request(
        path,
        data=body,
        headers=headers or {},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=gui.RUN_TIMEOUT_SECONDS) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def get(path: str):
    with urllib.request.urlopen(path, timeout=10) as response:
        return response.status, response.read()


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = gui.GuiServer(("127.0.0.1", 0), gui.Handler)
        cls.server.max_upload_mb = gui.DEFAULT_MAX_UPLOAD_MB
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    # Health and static assets ------------------------------------------------

    def test_health_reports_engines_samples_and_limits(self):
        status, body = get(f"{self.base}/api/health")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertIn("release", payload)
        self.assertEqual(
            [engine["id"] for engine in payload["engines"]],
            ["sequential", "openmp", "mpi", "hybrid"],
        )
        self.assertTrue(all(engine["available"] for engine in payload["engines"]))
        self.assertEqual(
            [sample["id"] for sample in payload["samples"]],
            ["sample.csv", "sample_syslog.log"],
        )
        self.assertEqual(payload["limits"]["max_upload_mb"], 256)
        self.assertEqual(payload["host"]["logical_cpus"], os.cpu_count())

    def test_static_assets_are_served(self):
        status, index = get(f"{self.base}/")
        self.assertEqual(status, 200)
        self.assertIn(b"Log Intelligence", index)
        self.assertIn(b"/app.js", index)

        for path, marker in (
            ("/app.js", b"/api/analyze"),
            ("/styles.css", b"--paper"),
            ("/favicon.svg", b"<svg"),
        ):
            status, body = get(f"{self.base}{path}")
            self.assertEqual(status, 200)
            self.assertIn(marker, body)

        status, pdf = get(f"{self.base}/docs/final_report.pdf")
        self.assertEqual(status, 200)
        self.assertTrue(pdf.startswith(b"%PDF"))

        with self.assertRaises(urllib.error.HTTPError) as raised:
            get(f"{self.base}/missing-page")
        self.assertEqual(raised.exception.code, 404)

    # Measured demo data ------------------------------------------------------

    def test_demo_summary_matches_committed_results(self):
        status, body = get(f"{self.base}/api/demo")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["summary"]), 8)
        configurations = {row["configuration"] for row in payload["summary"]}
        self.assertIn("sequential", configurations)
        self.assertIn("hybrid-2x4", configurations)
        self.assertEqual(payload["dataset"]["records"], 5_000_000)
        best = max(row["speedup_vs_sequential"] for row in payload["summary"])
        self.assertGreaterEqual(best, 3.0)

    # Sample analyses ---------------------------------------------------------

    def test_sequential_sample_matches_expected_counts(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=sequential"
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        run = payload["run"]
        self.assertEqual(run["engine"], "sequential")
        self.assertEqual(run["workers"], 1)
        report = run["report"]
        self.assertEqual(report["input"]["records_read"], 29)
        self.assertEqual(report["input"]["valid_records"], 26)
        self.assertEqual(report["input"]["malformed_records"], 3)
        self.assertEqual(report["anomalies"]["total_findings"], 3)
        self.assertEqual(report["statistics"]["unique_source_ips"], 10)
        self.assertTrue(run["input"]["name"].endswith("sample.csv"))
        self.assertIn("build/log_analyzer", run["command"])

    def test_openmp_sample_matches_sequential_findings(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=openmp&threads=2"
        )
        self.assertEqual(status, 200)
        run = payload["run"]
        self.assertEqual(run["engine"], "openmp")
        self.assertEqual(run["threads"], 2)
        self.assertEqual(run["workers"], 2)
        self.assertEqual(run["report"]["anomalies"]["total_findings"], 3)
        self.assertIn("--threads 2", run["command"])
        self.assertIn("log_analyzer_omp", run["command"])

    def test_syslog_sample_reports_clean(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample_syslog.log&engine=sequential"
        )
        self.assertEqual(status, 200)
        report = payload["run"]["report"]
        self.assertEqual(report["input"]["format"], "syslog")
        self.assertEqual(report["input"]["valid_records"], 6)
        self.assertEqual(report["anomalies"]["total_findings"], 0)

    def test_disabled_rules_remove_findings(self):
        disabled = ",".join(gui.RULE_IDS)
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=sequential"
            f"&disabled={disabled}"
        )
        self.assertEqual(status, 200)
        report = payload["run"]["report"]
        self.assertEqual(report["anomalies"]["total_findings"], 0)
        self.assertTrue(all(not rule["enabled"] for rule in report["config"].values()))

    def test_mpi_sample_if_available(self):
        available, reason = gui.binary_available("mpi")
        if not available:
            self.skipTest(f"MPI build unavailable: {reason}")
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=mpi&ranks=2"
        )
        self.assertEqual(status, 200)
        run = payload["run"]
        self.assertEqual(run["engine"], "mpi")
        self.assertEqual(run["ranks"], 2)
        self.assertEqual(run["workers"], 2)
        self.assertEqual(run["report"]["anomalies"]["total_findings"], 3)
        self.assertIn("-n 2", run["command"])

    def test_hybrid_sample_if_available(self):
        available, reason = gui.binary_available("hybrid")
        if not available:
            self.skipTest(f"hybrid build unavailable: {reason}")
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv"
            "&engine=hybrid&ranks=2&threads=2"
        )
        self.assertEqual(status, 200)
        run = payload["run"]
        self.assertEqual(run["engine"], "hybrid")
        self.assertEqual(run["ranks"], 2)
        self.assertEqual(run["threads"], 2)
        self.assertEqual(run["workers"], 4)
        self.assertEqual(run["report"]["anomalies"]["total_findings"], 3)

    # Uploads -----------------------------------------------------------------

    def test_upload_runs_and_sanitizes_the_display_name(self):
        content = (DATA / "sample.csv").read_bytes()
        status, payload = post(
            f"{self.base}/api/analyze?engine=sequential&name=../../my%20sample.csv",
            body=content,
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 200)
        run = payload["run"]
        self.assertEqual(run["input"]["name"], "my_sample.csv")
        self.assertEqual(run["input"]["bytes"], len(content))
        self.assertEqual(run["report"]["input"]["valid_records"], 26)
        self.assertEqual(run["report"]["anomalies"]["total_findings"], 3)
        self.assertNotIn("/tmp/log-gui-", run["command"])

    def test_upload_rejects_an_unsupported_extension(self):
        status, payload = post(
            f"{self.base}/api/analyze?name=payload.sh",
            body=b"# not a log\n",
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn(".csv", payload["error"])

    def test_upload_rejects_an_empty_body(self):
        status, payload = post(
            f"{self.base}/api/analyze?name=empty.csv",
            body=b"",
            headers={"Content-Length": "0"},
        )
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_upload_limit_is_enforced(self):
        self.server.max_upload_mb = 1
        try:
            status, payload = post(
                f"{self.base}/api/analyze?name=large.csv",
                body=b"x" * (1024 * 1024 + 1),
                headers={"Content-Type": "application/octet-stream"},
            )
        finally:
            self.server.max_upload_mb = gui.DEFAULT_MAX_UPLOAD_MB
        self.assertEqual(status, 413)
        self.assertFalse(payload["ok"])
        self.assertIn("1 MB", payload["error"])

    # Validation errors -------------------------------------------------------

    def test_unknown_engine_is_rejected(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=bogus"
        )
        self.assertEqual(status, 400)
        self.assertIn("bogus", payload["error"])

    def test_thread_bounds_are_validated(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=openmp&threads=0"
        )
        self.assertEqual(status, 400)
        self.assertIn("threads", payload["error"])

    def test_unknown_rule_is_rejected(self):
        status, payload = post(
            f"{self.base}/api/analyze?sample=sample.csv&engine=sequential"
            "&disabled=not_a_rule"
        )
        self.assertEqual(status, 400)
        self.assertIn("not_a_rule", payload["error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
