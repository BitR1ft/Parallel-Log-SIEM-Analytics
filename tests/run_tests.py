#!/usr/bin/env python3
"""Integration tests for the Phase 1 sequential baseline.

The tests execute the real compiled binary and compare its JSON/CSV output
against hand-checked expected values.  Run with: python3 tests/run_tests.py
"""

import copy
import csv
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("LOG_ANALYZER_BIN", ROOT / "build" / "log_analyzer"))
GEN = Path(os.environ.get("LOG_GEN_DATASET_BIN", ROOT / "build" / "gen_dataset"))
FIX = ROOT / "tests" / "fixtures"
DATA = ROOT / "data"

passed = 0
failed = 0


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def check_eq(actual, expected, label):
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def run(args, expect=0):
    process = subprocess.run(
        [str(BIN)] + [str(a) for a in args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if process.returncode != expect:
        raise AssertionError(
            f"command returned {process.returncode}, expected {expect}\n"
            f"args: {args}\nstdout: {process.stdout}\nstderr: {process.stderr}"
        )
    return process


def analyze(path, *args):
    process = run([path, "--format", "json", *args])
    return json.loads(process.stdout)


def findings_for(data, rule):
    return [f for f in data["anomalies"]["findings"] if f["rule"] == rule]


def by_ip(data):
    return {row["ip"]: row for row in data["source_ips"]}


def test(name):
    def decorator(function):
        function._test_name = name
        return function
    return decorator


@test("sample CSV: statistics and all three default findings")
def test_sample_csv():
    data = analyze(DATA / "sample.csv")
    check_eq(data["input"]["records_read"], 29, "records_read")
    check_eq(data["input"]["valid_records"], 26, "valid_records")
    check_eq(data["input"]["malformed_records"], 3, "malformed_records")
    check_eq(data["input"]["blank_lines"], 1, "blank_lines")
    check_eq(data["statistics"]["unique_source_ips"], 10, "unique_source_ips")

    severity = data["statistics"]["severity_counts"]
    check_eq(severity["INFO"], 10, "INFO")
    check_eq(severity["LOW"], 1, "LOW")
    check_eq(severity["MEDIUM"], 6, "MEDIUM")
    check_eq(severity["HIGH"], 7, "HIGH")
    check_eq(severity["CRITICAL"], 2, "CRITICAL")

    event_types = data["statistics"]["event_type_counts"]
    check_eq(event_types["LOGIN_SUCCESS"], 7, "LOGIN_SUCCESS")
    check_eq(event_types["LOGIN_FAILURE"], 7, "LOGIN_FAILURE")
    check_eq(event_types["ACCESS_DENIED"], 4, "ACCESS_DENIED")
    check_eq(event_types["ERROR"], 3, "ERROR")
    check_eq(event_types["ACCESS_ALLOWED"], 1, "ACCESS_ALLOWED")
    check_eq(event_types["FIREWALL_DENY"], 1, "FIREWALL_DENY")
    check_eq(event_types["FILE_ACCESS"], 1, "FILE_ACCESS")
    check_eq(event_types["WARNING"], 1, "WARNING")
    check_eq(event_types["SYSTEM"], 1, "SYSTEM")

    by_rule = data["anomalies"]["by_rule"]
    check_eq(by_rule["REPEATED_FAILED_LOGINS"], 1, "failed login findings")
    check_eq(by_rule["HIGH_EVENT_RATE"], 0, "high rate findings")
    check_eq(by_rule["ERROR_SPIKE"], 0, "error spike findings")
    check_eq(by_rule["RESTRICTED_RESOURCE_ATTEMPTS"], 1, "restricted findings")
    check_eq(by_rule["NON_WORKING_HOURS_ACTIVITY"], 1, "off-hours findings")
    check_eq(data["anomalies"]["total_findings"], 3, "total findings")
    check_eq(data["statistics"]["rule_matched_events"], 16, "rule matched events")

    ips = by_ip(data)
    check_eq(ips["10.0.0.1"]["events"], 7, "10.0.0.1 events")
    check_eq(ips["10.0.0.1"]["failed_logins"], 6, "10.0.0.1 failed")
    check_eq(ips["10.0.0.2"]["restricted_attempts"], 4, "10.0.0.2 restricted")
    check_eq(ips["10.0.0.3"]["off_hours_events"], 6, "10.0.0.3 off-hours")

    failed = findings_for(data, "REPEATED_FAILED_LOGINS")[0]
    check_eq(failed["source_ip"], "10.0.0.1", "failed finding IP")
    check_eq(failed["event_count"], 6, "failed finding count")
    check_eq(failed["window_start"], "2026-01-15T09:01:00Z", "failed window start")
    check_eq(failed["window_end"], "2026-01-15T09:06:00Z", "failed window end")


@test("time window: only events inside 300 seconds are grouped")
def test_time_window():
    args = [
        "--failed-threshold", "2",
        "--failed-window", "300",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
        "--disable-rule", "nonworking",
    ]
    data = analyze(FIX / "window.csv", *args)
    found = findings_for(data, "REPEATED_FAILED_LOGINS")
    check_eq(len(found), 2, "window findings")
    check_eq({f["source_ip"] for f in found}, {"10.0.0.1", "10.0.0.4"},
             "window source IPs")
    for finding in found:
        check_eq(finding["event_count"], 3, "window count")
    # 10.0.0.2 is 301 seconds apart; 10.0.0.3 is ten minutes apart.
    check("10.0.0.2" not in {f["source_ip"] for f in found}, "301s must not match")
    check("10.0.0.3" not in {f["source_ip"] for f in found}, "10min must not match")


@test("time window: exact 300-second boundary is inclusive")
def test_window_boundary():
    args = [
        "--failed-threshold", "1",
        "--failed-window", "300",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
        "--disable-rule", "nonworking",
    ]
    data = analyze(FIX / "boundary.csv", *args)
    found = findings_for(data, "REPEATED_FAILED_LOGINS")
    check_eq(len(found), 1, "boundary findings")
    check_eq(found[0]["source_ip"], "10.0.0.1", "boundary IP")
    check_eq(found[0]["event_count"], 2, "boundary count")
    check_eq(found[0]["window_start"], "2026-01-15T10:00:00Z", "boundary start")
    check_eq(found[0]["window_end"], "2026-01-15T10:05:00Z", "boundary end")


@test("high event rate rule")
def test_high_rate():
    args = [
        "--rate-threshold", "3",
        "--rate-window", "60",
        "--disable-rule", "failed_login",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
        "--disable-rule", "nonworking",
    ]
    data = analyze(FIX / "high_rate.csv", *args)
    found = findings_for(data, "HIGH_EVENT_RATE")
    check_eq(len(found), 1, "high rate findings")
    check_eq(found[0]["source_ip"], "10.0.0.9", "high rate IP")
    check_eq(found[0]["event_count"], 4, "high rate count")


@test("restricted resource rule")
def test_restricted():
    args = [
        "--restricted-threshold", "3",
        "--restricted-window", "300",
        "--disable-rule", "failed_login",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "nonworking",
    ]
    data = analyze(FIX / "restricted.csv", *args)
    found = findings_for(data, "RESTRICTED_RESOURCE_ATTEMPTS")
    check_eq(len(found), 1, "restricted findings")
    check_eq(found[0]["source_ip"], "10.0.0.8", "restricted IP")
    check_eq(found[0]["resource"], "/admin", "restricted resource")
    check_eq(found[0]["event_count"], 4, "restricted count")


@test("non-working-hours rule")
def test_off_hours():
    args = [
        "--nonworking-threshold", "5",
        "--disable-rule", "failed_login",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
    ]
    data = analyze(FIX / "offhours.csv", *args)
    found = findings_for(data, "NON_WORKING_HOURS_ACTIVITY")
    check_eq(len(found), 1, "off-hours findings")
    check_eq(found[0]["source_ip"], "10.0.0.3", "off-hours IP")
    check_eq(found[0]["event_count"], 6, "off-hours count")
    check_eq(found[0]["window_start"], "2026-01-15T02:00:00Z", "off-hours start")
    check_eq(found[0]["window_end"], "2026-01-15T02:05:00Z", "off-hours end")


@test("off-hours window is chronological even for unsorted input")
def test_off_hours_unsorted():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "unsorted_offhours.csv"
        path.write_text(
            "timestamp,source_ip,event_type,severity,message\n"
            "2026-01-15T02:05:00Z,10.0.0.3,login,INFO,login success\n"
            "2026-01-15T02:00:00Z,10.0.0.3,login,INFO,login success\n"
            "2026-01-15T02:03:00Z,10.0.0.3,login,INFO,login success\n"
            "2026-01-15T02:01:00Z,10.0.0.3,login,INFO,login success\n"
            "2026-01-15T02:04:00Z,10.0.0.3,login,INFO,login success\n"
            "2026-01-15T02:02:00Z,10.0.0.3,login,INFO,login success\n"
        )
        args = [
            "--nonworking-threshold", "5",
            "--disable-rule", "failed_login",
            "--disable-rule", "high_rate",
            "--disable-rule", "error_spike",
            "--disable-rule", "restricted",
        ]
        data = analyze(path, *args)
        found = findings_for(data, "NON_WORKING_HOURS_ACTIVITY")
        check_eq(len(found), 1, "unsorted off-hours findings")
        check_eq(found[0]["window_start"], "2026-01-15T02:00:00Z",
                 "unsorted off-hours start")
        check_eq(found[0]["window_end"], "2026-01-15T02:05:00Z",
                 "unsorted off-hours end")


@test("error-spike rule uses a previous-minute baseline")
def test_error_spike():
    args = [
        "--error-min", "5",
        "--error-multiplier", "2",
        "--error-baseline", "5",
        "--disable-rule", "failed_login",
        "--disable-rule", "high_rate",
        "--disable-rule", "restricted",
        "--disable-rule", "nonworking",
    ]
    data = analyze(FIX / "errorspike.csv", *args)
    found = findings_for(data, "ERROR_SPIKE")
    check_eq(len(found), 1, "error spike findings")
    check_eq(found[0]["source_ip"], "", "error spike is global")
    check_eq(found[0]["event_count"], 6, "error spike count")
    check_eq(found[0]["window_start"], "2026-01-15T10:00:00Z", "spike start")
    check_eq(found[0]["window_end"], "2026-01-15T10:00:59Z", "spike end")
    check("baseline_avg=1.00" in found[0]["details"], "spike baseline detail")


@test("quoted CSV: commas, escaped quotes and embedded newlines")
def test_quoted_csv():
    data = analyze(FIX / "quoted.csv")
    check_eq(data["input"]["records_read"], 3, "quoted records")
    check_eq(data["input"]["valid_records"], 3, "quoted valid")
    check_eq(data["input"]["malformed_records"], 0, "quoted malformed")
    check_eq(data["statistics"]["unique_source_ips"], 3, "quoted IPs")
    check_eq(data["statistics"]["event_type_counts"]["LOGIN_FAILURE"], 1, "quoted login")
    check_eq(data["statistics"]["event_type_counts"]["ACCESS_DENIED"], 1, "quoted access")
    check_eq(data["statistics"]["event_type_counts"]["ERROR"], 1, "quoted error")


@test("reordered CSV header is mapped by name")
def test_reordered_header():
    data = analyze(FIX / "reordered_header.csv")
    check_eq(data["input"]["valid_records"], 2, "reordered valid")
    check_eq(data["statistics"]["unique_source_ips"], 2, "reordered IPs")
    check_eq(data["statistics"]["severity_counts"]["INFO"], 1, "reordered INFO")
    check_eq(data["statistics"]["severity_counts"]["HIGH"], 1, "reordered HIGH")
    check_eq(data["statistics"]["event_type_counts"]["LOGIN_SUCCESS"], 1, "reordered success")
    check_eq(data["statistics"]["event_type_counts"]["LOGIN_FAILURE"], 1, "reordered failure")


@test("headerless CSV uses the documented positional schema")
def test_no_header():
    data = analyze(FIX / "no_header.csv")
    check_eq(data["input"]["valid_records"], 2, "no-header valid")
    check_eq(data["statistics"]["unique_source_ips"], 2, "no-header IPs")
    check_eq(data["statistics"]["event_type_counts"]["LOGIN_SUCCESS"], 1, "no-header login")
    check_eq(data["statistics"]["event_type_counts"]["ERROR"], 1, "no-header error")


@test("malformed records are counted without crashing")
def test_malformed():
    data = analyze(FIX / "malformed.csv")
    check_eq(data["input"]["records_read"], 6, "malformed records")
    check_eq(data["input"]["valid_records"], 3, "malformed valid")
    check_eq(data["input"]["malformed_records"], 3, "malformed count")
    check_eq(data["input"]["blank_lines"], 1, "malformed blank")
    check_eq(data["statistics"]["unique_source_ips"], 2, "malformed IPs")
    check_eq(data["statistics"]["unknown_severity_records"], 1, "unknown severity")
    check_eq(data["statistics"]["unknown_event_type_records"], 1, "unknown event type")
    check_eq(len(data["malformed_samples"]), 3, "malformed samples")
    reasons = " ".join(s["reason"] for s in data["malformed_samples"])
    check("invalid timestamp" in reasons, "missing timestamp error")
    check("invalid source IP" in reasons, "missing IP error")


@test("empty input produces a valid zero report")
def test_empty():
    data = analyze(FIX / "empty.csv")
    check_eq(data["input"]["records_read"], 0, "empty records")
    check_eq(data["input"]["valid_records"], 0, "empty valid")
    check_eq(data["input"]["malformed_records"], 0, "empty malformed")
    check_eq(data["anomalies"]["total_findings"], 0, "empty findings")
    text = run([FIX / "empty.csv"]).stdout
    check("Records read" in text, "empty text report")
    check("No anomaly findings." in text, "empty text findings")


@test("syslog RFC5424 and RFC3164 parsing")
def test_syslog():
    data = analyze(DATA / "sample_syslog.log", "--reference-year", "2026")
    check_eq(data["input"]["records_read"], 6, "syslog records")
    check_eq(data["input"]["valid_records"], 6, "syslog valid")
    check_eq(data["statistics"]["unique_source_ips"], 5, "syslog IPs")
    severity = data["statistics"]["severity_counts"]
    check_eq(severity["INFO"], 1, "syslog INFO")
    check_eq(severity["MEDIUM"], 1, "syslog MEDIUM")
    check_eq(severity["HIGH"], 3, "syslog HIGH")
    check_eq(severity["CRITICAL"], 1, "syslog CRITICAL")
    event_types = data["statistics"]["event_type_counts"]
    check_eq(event_types["LOGIN_FAILURE"], 2, "syslog login failures")
    check_eq(event_types["LOGIN_SUCCESS"], 1, "syslog login success")
    check_eq(event_types["ACCESS_DENIED"], 1, "syslog access denied")
    check_eq(event_types["ERROR"], 1, "syslog error")
    check_eq(event_types["WARNING"], 1, "syslog warning")
    ips = by_ip(data)
    check_eq(ips["10.0.0.1"]["failed_logins"], 1, "syslog 10.0.0.1 failed")
    check_eq(ips["10.0.0.3"]["failed_logins"], 1, "syslog 10.0.0.3 failed")
    check_eq(ips["10.0.0.4"]["restricted_attempts"], 1, "syslog restricted")
    check_eq(data["anomalies"]["total_findings"], 0, "syslog findings")


@test("CSV report is valid and contains key rows")
def test_csv_report():
    process = run([DATA / "sample.csv", "--format", "csv"])
    rows = list(csv.reader(process.stdout.splitlines()))
    check_eq(rows[0], ["section", "key", "subkey", "metric", "value", "extra"],
             "CSV header")
    check(any(r[:4] == ["summary", "records", "", "valid_records"] and r[4] == "26"
              for r in rows), "CSV valid row")
    check(any(r[:2] == ["anomaly", "REPEATED_FAILED_LOGINS"] for r in rows),
          "CSV anomaly row")


@test("output file and extension-based format inference")
def test_output_file():
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) / "report.json"
        process = run([DATA / "sample.csv", "--output", output])
        check_eq(process.stdout, "", "output file stdout")
        check(output.exists(), "output file exists")
        data = json.loads(output.read_text())
        check_eq(data["input"]["valid_records"], 26, "output JSON valid")

        csv_output = Path(temp) / "report.csv"
        run([DATA / "sample.csv", "--output", csv_output])
        rows = list(csv.reader(csv_output.read_text().splitlines()))
        check_eq(rows[0][0], "section", "inferred CSV format")


@test("quiet mode emits a one-line summary")
def test_quiet():
    process = run([DATA / "sample.csv", "--quiet"])
    check(process.stdout.startswith("processed=29 "), "quiet summary")
    check("valid=26" in process.stdout, "quiet valid")
    check("malformed=3" in process.stdout, "quiet malformed")
    check("findings=3" in process.stdout, "quiet findings")


@test("all rules can be disabled")
def test_disable_rules():
    args = [
        "--disable-rule", "failed_login",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
        "--disable-rule", "nonworking",
    ]
    data = analyze(DATA / "sample.csv", *args)
    check_eq(data["anomalies"]["total_findings"], 0, "disabled findings")
    check_eq(data["statistics"]["rule_matched_events"], 0, "disabled matched events")


@test("work-hours off disables the off-hours rule")
def test_work_hours_off():
    args = [
        "--work-hours", "off",
        "--disable-rule", "failed_login",
        "--disable-rule", "high_rate",
        "--disable-rule", "error_spike",
        "--disable-rule", "restricted",
    ]
    data = analyze(FIX / "offhours.csv", *args)
    check_eq(data["anomalies"]["total_findings"], 0, "off-hours disabled")


@test("invalid command lines return exit code 2")
def test_invalid_cli():
    cases = [
        [],
        ["--format", "xml", "data/sample.csv"],
        ["--failed-threshold", "0", "data/sample.csv"],
        ["--work-days", "9", "data/sample.csv"],
        ["--unknown-option", "data/sample.csv"],
    ]
    for args in cases:
        process = run(args, expect=2)
        check("error:" in process.stderr, f"CLI error message for {args}")
    missing = run(["does-not-exist.csv"], expect=1)
    check("cannot open input file" in missing.stderr, "missing file error")


@test("unterminated quoted CSV is a malformed record, not a crash")
def test_unterminated_quote():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "bad.csv"
        path.write_text(
            "timestamp,source_ip,event_type,severity,message\n"
            '2026-01-15T09:00:00Z,10.0.0.1,login,INFO,"unterminated\n'
        )
        data = analyze(path)
        check_eq(data["input"]["records_read"], 1, "bad quote records")
        check_eq(data["input"]["malformed_records"], 1, "bad quote malformed")
        check("unterminated" in data["malformed_samples"][0]["reason"],
              "bad quote reason")


@test("leading blank lines are counted before the header")
def test_leading_blanks():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "blanks.csv"
        path.write_text(
            "\n\n"
            "timestamp,source_ip,event_type,severity,message\n"
            "2026-01-15T09:00:00Z,10.0.0.1,login,INFO,login success\n"
        )
        data = analyze(path)
        check_eq(data["input"]["blank_lines"], 2, "leading blank count")
        check_eq(data["input"]["valid_records"], 1, "leading blank valid")


@test("timestamp variants and IPv6 source addresses")
def test_timestamp_and_ipv6():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "variants.csv"
        path.write_text(
            "timestamp,source_ip,event_type,severity,message\n"
            "2026-01-15 09:00:00,2001:db8::1,login,INFO,login success\n"
            "2026-01-15T09:00:00+05:00,10.0.0.2,login,INFO,login success\n"
            "2026-01-15T09:00:00.123Z,10.0.0.3,login,INFO,login success\n"
            "@1768467600,10.0.0.4,login,INFO,login success\n"
        )
        data = analyze(path)
        check_eq(data["input"]["valid_records"], 4, "timestamp variants valid")
        check_eq(data["statistics"]["unique_source_ips"], 4, "IPv6 unique")
        ips = by_ip(data)
        check_eq(ips["2001:db8::1"]["events"], 1, "IPv6 count")
        check_eq(ips["10.0.0.2"]["first_seen"], "2026-01-15T04:00:00Z",
                 "timezone offset")


@test("generated dataset is deterministic and fully processed")
def test_generator():
    with tempfile.TemporaryDirectory() as temp:
        first = Path(temp) / "a.csv"
        second = Path(temp) / "b.csv"
        subprocess.run([str(GEN), "--records", "5000", "--seed", "426",
                        "--output", str(first)], check=True, cwd=ROOT,
                       capture_output=True, text=True)
        subprocess.run([str(GEN), "--records", "5000", "--seed", "426",
                        "--output", str(second)], check=True, cwd=ROOT,
                       capture_output=True, text=True)
        check_eq(first.read_bytes(), second.read_bytes(), "generator determinism")
        data = analyze(first)
        check_eq(data["input"]["records_read"], 5000, "generated records")
        check_eq(data["input"]["valid_records"], 5000, "generated valid")
        check_eq(data["input"]["malformed_records"], 0, "generated malformed")


@test("repeated runs produce identical analytical output")
def test_determinism():
    first = analyze(DATA / "sample.csv")
    second = analyze(DATA / "sample.csv")
    first = copy.deepcopy(first)
    second = copy.deepcopy(second)
    first.pop("timing", None)
    second.pop("timing", None)
    check_eq(first, second, "deterministic report")


TESTS = [
    test_sample_csv,
    test_time_window,
    test_window_boundary,
    test_high_rate,
    test_restricted,
    test_off_hours,
    test_off_hours_unsorted,
    test_error_spike,
    test_quoted_csv,
    test_reordered_header,
    test_no_header,
    test_malformed,
    test_empty,
    test_syslog,
    test_csv_report,
    test_output_file,
    test_quiet,
    test_disable_rules,
    test_work_hours_off,
    test_invalid_cli,
    test_unterminated_quote,
    test_leading_blanks,
    test_timestamp_and_ipv6,
    test_generator,
    test_determinism,
]


def main():
    global passed, failed
    if not BIN.exists():
        print(f"error: {BIN} not found; run make first", file=sys.stderr)
        return 2
    print(f"Running {len(TESTS)} integration tests against {BIN}\n")
    for function in TESTS:
        name = function._test_name
        try:
            function()
            passed += 1
            print(f"[PASS] {name}")
        except Exception as error:  # noqa: BLE001 - test harness reports failures
            failed += 1
            print(f"[FAIL] {name}")
            print(f"       {error}")
    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
