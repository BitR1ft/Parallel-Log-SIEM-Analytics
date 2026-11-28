// Text, CSV and JSON report writers.

#include "log_analyzer/report.hpp"

#include <algorithm>
#include <cstdio>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <string>
#include <vector>

namespace loganalyzer {
namespace {

std::string fixed_double(double value, int precision) {
    std::ostringstream stream;
    stream << std::fixed << std::setprecision(precision) << value;
    return stream.str();
}

std::string number(std::uint64_t value) {
    return std::to_string(value);
}

std::string iso(std::int64_t epoch_seconds) {
    return format_timestamp_utc(epoch_seconds);
}

std::string clock_text(int minutes) {
    const int hour = minutes / 60;
    const int minute = minutes % 60;
    std::ostringstream stream;
    stream << std::setfill('0') << std::setw(2) << hour << ":"
           << std::setw(2) << minute;
    return stream.str();
}

std::string work_days_text(const std::vector<int>& days) {
    std::ostringstream stream;
    for (std::size_t i = 0; i < days.size(); ++i) {
        if (i != 0) {
            stream << ",";
        }
        stream << days[i];
    }
    return stream.str();
}

std::string join_prefixes(const std::vector<std::string>& prefixes) {
    std::ostringstream stream;
    for (std::size_t i = 0; i < prefixes.size(); ++i) {
        if (i != 0) {
            stream << ",";
        }
        stream << prefixes[i];
    }
    return stream.str();
}

std::string escape_csv(const std::string& text) {
    if (text.find_first_of(",\"\n\r") == std::string::npos) {
        return text;
    }
    std::string result = "\"";
    for (char c : text) {
        if (c == '"') {
            result += "\"\"";
        } else {
            result += c;
        }
    }
    result += '"';
    return result;
}

void csv_row(std::ostream& out, const std::vector<std::string>& fields) {
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) {
            out << ',';
        }
        out << escape_csv(fields[i]);
    }
    out << '\n';
}

std::string escape_json(const std::string& text) {
    std::string result;
    result.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                    result += buffer;
                } else {
                    result += static_cast<char>(c);
                }
        }
    }
    return result;
}

std::string json_string(const std::string& text) {
    return "\"" + escape_json(text) + "\"";
}

std::string bool_text(bool value) {
    return value ? "true" : "false";
}

void write_text(std::ostream& out, const AnalysisResult& result) {
    out << "Parallel Log and SIEM Analytics Engine\n";
    out << "Phase 1 - Sequential Baseline\n";
    out << "============================================================\n\n";

    out << "Input\n";
    out << "  " << std::left << std::setw(22) << "File" << ": " << result.input_path << "\n";
    out << "  " << std::left << std::setw(22) << "Format" << ": " << result.input_format << "\n";
    out << "  " << std::left << std::setw(22) << "Records read" << ": " << result.records_read << "\n";
    out << "  " << std::left << std::setw(22) << "Valid records" << ": " << result.valid_records << "\n";
    out << "  " << std::left << std::setw(22) << "Malformed records" << ": " << result.malformed_records << "\n";
    out << "  " << std::left << std::setw(22) << "Blank lines" << ": " << result.blank_lines << "\n";
    out << "  " << std::left << std::setw(22) << "Unique source IPs" << ": " << result.unique_source_ips << "\n";
    out << "  " << std::left << std::setw(22) << "Processing time" << ": "
        << fixed_double(result.processing_seconds, 6) << " s\n";
    out << "  " << std::left << std::setw(22) << "Throughput" << ": "
        << fixed_double(result.records_per_second(), 2) << " valid records/s\n";
    out << "  " << std::left << std::setw(22) << "Unknown severity" << ": "
        << result.unknown_severity_records << " records\n";
    out << "  " << std::left << std::setw(22) << "Unknown event type" << ": "
        << result.unknown_event_type_records << " records\n\n";

    out << "Severity distribution\n";
    bool any_severity = false;
    for (std::size_t i = 0; i < kSeverityCount; ++i) {
        if (result.severity_counts[i] == 0) {
            continue;
        }
        any_severity = true;
        out << "  " << std::left << std::setw(12)
            << severity_name(static_cast<Severity>(i))
            << std::right << std::setw(12) << result.severity_counts[i] << "\n";
    }
    if (!any_severity) {
        out << "  (none)\n";
    }
    out << "\n";

    out << "Event type distribution\n";
    bool any_event = false;
    for (std::size_t i = 0; i < kEventTypeCount; ++i) {
        if (result.event_type_counts[i] == 0) {
            continue;
        }
        any_event = true;
        out << "  " << std::left << std::setw(18)
            << event_type_name(static_cast<EventType>(i))
            << std::right << std::setw(12) << result.event_type_counts[i] << "\n";
    }
    if (!any_event) {
        out << "  (none)\n";
    }
    out << "\n";

    const std::size_t limit =
        result.config.top_n == 0
            ? result.ip_summaries.size()
            : std::min(result.config.top_n, result.ip_summaries.size());

    out << "Source IP activity";
    if (limit < result.ip_summaries.size()) {
        out << " (top " << limit << " of " << result.ip_summaries.size() << ")";
    } else {
        out << " (" << result.ip_summaries.size() << " addresses)";
    }
    out << "\n";
    if (result.ip_summaries.empty()) {
        out << "  (no source IP addresses present)\n";
    } else {
        out << "  " << std::left << std::setw(40) << "IP"
            << std::right << std::setw(9) << "Events"
            << std::setw(9) << "Failed"
            << std::setw(9) << "Denied"
            << std::setw(11) << "Restricted"
            << std::setw(10) << "OffHours"
            << "  " << std::left << std::setw(21) << "First seen"
            << std::setw(21) << "Last seen" << "\n";
        for (std::size_t i = 0; i < limit; ++i) {
            const IpSummary& summary = result.ip_summaries[i];
            out << "  " << std::left << std::setw(40) << summary.ip
                << std::right << std::setw(9) << summary.events
                << std::setw(9) << summary.failed_logins
                << std::setw(9) << summary.access_denied
                << std::setw(11) << summary.restricted_attempts
                << std::setw(10) << summary.off_hours_events
                << "  " << std::left << std::setw(21) << iso(summary.first_seen)
                << std::setw(21) << iso(summary.last_seen) << "\n";
        }
    }
    out << "\n";

    std::vector<const IpSummary*> failed;
    for (const IpSummary& summary : result.ip_summaries) {
        if (summary.failed_logins > 0) {
            failed.push_back(&summary);
        }
    }
    std::sort(failed.begin(), failed.end(),
              [](const IpSummary* left, const IpSummary* right) {
                  if (left->failed_logins != right->failed_logins) {
                      return left->failed_logins > right->failed_logins;
                  }
                  return left->ip < right->ip;
              });
    if (!failed.empty()) {
        const std::size_t failed_limit =
            result.config.top_n == 0 ? failed.size()
                                     : std::min(result.config.top_n, failed.size());
        out << "Top source IPs by failed logins";
        if (failed_limit < failed.size()) {
            out << " (top " << failed_limit << " of " << failed.size() << ")";
        }
        out << "\n";
        for (std::size_t i = 0; i < failed_limit; ++i) {
            out << "  " << std::left << std::setw(40) << failed[i]->ip
                << std::right << std::setw(12) << failed[i]->failed_logins << "\n";
        }
        out << "\n";
    }

    out << "Anomaly findings: " << result.findings.size() << "\n";
    if (result.findings.empty()) {
        out << "  No anomaly findings.\n";
    } else {
        for (std::size_t rule = 0; rule < kRuleCount; ++rule) {
            if (result.findings_by_rule[rule] == 0) {
                continue;
            }
            out << "  " << rule_name(static_cast<RuleId>(rule))
                << " (" << result.findings_by_rule[rule] << ")\n";
            for (const AnomalyFinding& finding : result.findings) {
                if (rule_index(finding.rule) != rule) {
                    continue;
                }
                out << "    - ";
                if (finding.source_ip.empty()) {
                    out << "ip=global";
                } else {
                    out << "ip=" << finding.source_ip;
                }
                if (!finding.resource.empty()) {
                    out << " resource=" << finding.resource;
                }
                out << " events=" << finding.event_count
                    << " window=" << iso(finding.window_start)
                    << ".." << iso(finding.window_end)
                    << " (" << finding.details << ")\n";
            }
        }
    }
    out << "\n";

    out << "Malformed record samples (first " << result.malformed_samples.size()
        << " of " << result.malformed_records << ")\n";
    if (result.malformed_samples.empty()) {
        out << "  (none)\n";
    } else {
        for (const MalformedSample& sample : result.malformed_samples) {
            out << "  line " << sample.line_number << ": " << sample.reason << "\n";
        }
    }
    out << "\n";

    out << "Rule configuration\n";
    out << "  " << std::left << std::setw(28) << "Repeated failed logins"
        << ": " << (result.config.enable_failed_login ? "enabled" : "disabled")
        << ", >" << result.config.failed_login_threshold
        << " in " << result.config.failed_login_window_seconds << " s\n";
    out << "  " << std::left << std::setw(28) << "High event rate"
        << ": " << (result.config.enable_high_event_rate ? "enabled" : "disabled")
        << ", >" << result.config.high_event_threshold
        << " in " << result.config.high_event_window_seconds << " s\n";
    out << "  " << std::left << std::setw(28) << "Error spike"
        << ": " << (result.config.enable_error_spike ? "enabled" : "disabled")
        << ", >= " << result.config.error_min_count
        << " errors/min, >=" << fixed_double(result.config.error_multiplier, 2)
        << "x baseline of " << result.config.error_baseline_minutes << " min\n";
    out << "  " << std::left << std::setw(28) << "Restricted resources"
        << ": " << (result.config.enable_restricted ? "enabled" : "disabled")
        << ", >" << result.config.restricted_threshold
        << " in " << result.config.restricted_window_seconds << " s";
    if (!result.config.restricted_prefixes.empty()) {
        out << ", prefixes=" << join_prefixes(result.config.restricted_prefixes);
    }
    out << "\n";
    out << "  " << std::left << std::setw(28) << "Non-working hours"
        << ": " << (result.config.enable_non_working ? "enabled" : "disabled")
        << ", >= " << result.config.non_working_threshold
        << " events/IP outside "
        << clock_text(result.config.work_start_minute) << "-"
        << clock_text(result.config.work_end_minute) << " UTC on days "
        << work_days_text(result.config.work_days) << "\n";
    out << "\n";
    out << "Note: rule matches are indicators for review, not proof of an attack.\n";
}

void write_csv(std::ostream& out, const AnalysisResult& result) {
    csv_row(out, {"section", "key", "subkey", "metric", "value", "extra"});

    csv_row(out, {"input", "file", "", "path", result.input_path, ""});
    csv_row(out, {"input", "format", "", "format", result.input_format, ""});

    csv_row(out, {"summary", "records", "", "records_read", number(result.records_read), ""});
    csv_row(out, {"summary", "records", "", "valid_records", number(result.valid_records), ""});
    csv_row(out, {"summary", "records", "", "malformed_records", number(result.malformed_records), ""});
    csv_row(out, {"summary", "records", "", "blank_lines", number(result.blank_lines), ""});
    csv_row(out, {"summary", "records", "", "unique_source_ips", number(result.unique_source_ips), ""});
    csv_row(out, {"summary", "records", "", "unknown_severity_records",
                  number(result.unknown_severity_records), ""});
    csv_row(out, {"summary", "records", "", "unknown_event_type_records",
                  number(result.unknown_event_type_records), ""});
    csv_row(out, {"summary", "records", "", "rule_matched_events",
                  number(result.rule_matched_events), ""});

    csv_row(out, {"timing", "processing", "", "seconds",
                  fixed_double(result.processing_seconds, 6), ""});
    csv_row(out, {"timing", "total", "", "seconds",
                  fixed_double(result.total_seconds, 6), ""});
    csv_row(out, {"timing", "throughput", "", "valid_records_per_second",
                  fixed_double(result.records_per_second(), 2), ""});

    for (std::size_t i = 0; i < kSeverityCount; ++i) {
        csv_row(out, {"severity", severity_name(static_cast<Severity>(i)), "", "count",
                      number(result.severity_counts[i]), ""});
    }
    for (std::size_t i = 0; i < kEventTypeCount; ++i) {
        csv_row(out, {"event_type", event_type_name(static_cast<EventType>(i)), "", "count",
                      number(result.event_type_counts[i]), ""});
    }

    for (const IpSummary& summary : result.ip_summaries) {
        csv_row(out, {"source_ip", summary.ip, "", "events", number(summary.events), ""});
        csv_row(out, {"source_ip", summary.ip, "", "failed_logins",
                      number(summary.failed_logins), ""});
        csv_row(out, {"source_ip", summary.ip, "", "access_denied",
                      number(summary.access_denied), ""});
        csv_row(out, {"source_ip", summary.ip, "", "restricted_attempts",
                      number(summary.restricted_attempts), ""});
        csv_row(out, {"source_ip", summary.ip, "", "off_hours_events",
                      number(summary.off_hours_events), ""});
        csv_row(out, {"source_ip", summary.ip, "", "first_seen", iso(summary.first_seen), ""});
        csv_row(out, {"source_ip", summary.ip, "", "last_seen", iso(summary.last_seen), ""});
    }

    for (const AnomalyFinding& finding : result.findings) {
        std::string extra = "window_start=" + iso(finding.window_start) +
                            ";window_end=" + iso(finding.window_end) +
                            ";window_start_epoch=" + std::to_string(finding.window_start) +
                            ";window_end_epoch=" + std::to_string(finding.window_end);
        if (!finding.resource.empty()) {
            extra += ";resource=" + finding.resource;
        }
        if (!finding.details.empty()) {
            extra += ";" + finding.details;
        }
        csv_row(out, {"anomaly", rule_name(finding.rule), finding.source_ip,
                      "event_count", number(finding.event_count), extra});
    }

    for (const MalformedSample& sample : result.malformed_samples) {
        csv_row(out, {"malformed", std::to_string(sample.line_number), "", "reason",
                      sample.reason, ""});
    }

    csv_row(out, {"config", "failed_login", "enabled",
                  "value", bool_text(result.config.enable_failed_login), ""});
    csv_row(out, {"config", "failed_login", "threshold", "value",
                  number(result.config.failed_login_threshold), ""});
    csv_row(out, {"config", "failed_login", "window_seconds", "value",
                  std::to_string(result.config.failed_login_window_seconds), ""});
    csv_row(out, {"config", "high_event_rate", "enabled",
                  "value", bool_text(result.config.enable_high_event_rate), ""});
    csv_row(out, {"config", "high_event_rate", "threshold", "value",
                  number(result.config.high_event_threshold), ""});
    csv_row(out, {"config", "high_event_rate", "window_seconds", "value",
                  std::to_string(result.config.high_event_window_seconds), ""});
    csv_row(out, {"config", "error_spike", "enabled",
                  "value", bool_text(result.config.enable_error_spike), ""});
    csv_row(out, {"config", "error_spike", "min_count", "value",
                  number(result.config.error_min_count), ""});
    csv_row(out, {"config", "error_spike", "multiplier", "value",
                  fixed_double(result.config.error_multiplier, 2), ""});
    csv_row(out, {"config", "error_spike", "baseline_minutes", "value",
                  std::to_string(result.config.error_baseline_minutes), ""});
    csv_row(out, {"config", "restricted", "enabled",
                  "value", bool_text(result.config.enable_restricted), ""});
    csv_row(out, {"config", "restricted", "threshold", "value",
                  number(result.config.restricted_threshold), ""});
    csv_row(out, {"config", "restricted", "window_seconds", "value",
                  std::to_string(result.config.restricted_window_seconds), ""});
    csv_row(out, {"config", "restricted", "prefixes", "value",
                  join_prefixes(result.config.restricted_prefixes), ""});
    csv_row(out, {"config", "non_working", "enabled",
                  "value", bool_text(result.config.enable_non_working), ""});
    csv_row(out, {"config", "non_working", "threshold", "value",
                  number(result.config.non_working_threshold), ""});
    csv_row(out, {"config", "non_working", "work_hours", "value",
                  clock_text(result.config.work_start_minute) + "-" +
                      clock_text(result.config.work_end_minute) + " UTC", ""});
    csv_row(out, {"config", "non_working", "work_days", "value",
                  work_days_text(result.config.work_days), ""});
}

void write_json(std::ostream& out, const AnalysisResult& result) {
    out << "{\n";
    out << "  \"tool\": \"log_analyzer\",\n";
    out << "  \"phase\": \"phase1-sequential-baseline\",\n";

    out << "  \"input\": {\n";
    out << "    \"path\": " << json_string(result.input_path) << ",\n";
    out << "    \"format\": " << json_string(result.input_format) << ",\n";
    out << "    \"records_read\": " << result.records_read << ",\n";
    out << "    \"valid_records\": " << result.valid_records << ",\n";
    out << "    \"malformed_records\": " << result.malformed_records << ",\n";
    out << "    \"blank_lines\": " << result.blank_lines << "\n";
    out << "  },\n";

    out << "  \"timing\": {\n";
    out << "    \"processing_seconds\": " << fixed_double(result.processing_seconds, 6) << ",\n";
    out << "    \"total_seconds\": " << fixed_double(result.total_seconds, 6) << ",\n";
    out << "    \"valid_records_per_second\": " << fixed_double(result.records_per_second(), 2) << "\n";
    out << "  },\n";

    out << "  \"statistics\": {\n";
    out << "    \"unique_source_ips\": " << result.unique_source_ips << ",\n";
    out << "    \"unknown_severity_records\": " << result.unknown_severity_records << ",\n";
    out << "    \"unknown_event_type_records\": " << result.unknown_event_type_records << ",\n";
    out << "    \"rule_matched_events\": " << result.rule_matched_events << ",\n";
    out << "    \"severity_counts\": {\n";
    for (std::size_t i = 0; i < kSeverityCount; ++i) {
        out << "      " << json_string(severity_name(static_cast<Severity>(i)))
            << ": " << result.severity_counts[i]
            << (i + 1 == kSeverityCount ? "\n" : ",\n");
    }
    out << "    },\n";
    out << "    \"event_type_counts\": {\n";
    for (std::size_t i = 0; i < kEventTypeCount; ++i) {
        out << "      " << json_string(event_type_name(static_cast<EventType>(i)))
            << ": " << result.event_type_counts[i]
            << (i + 1 == kEventTypeCount ? "\n" : ",\n");
    }
    out << "    }\n";
    out << "  },\n";

    out << "  \"source_ips\": [\n";
    for (std::size_t i = 0; i < result.ip_summaries.size(); ++i) {
        const IpSummary& summary = result.ip_summaries[i];
        out << "    {\n";
        out << "      \"ip\": " << json_string(summary.ip) << ",\n";
        out << "      \"events\": " << summary.events << ",\n";
        out << "      \"failed_logins\": " << summary.failed_logins << ",\n";
        out << "      \"access_denied\": " << summary.access_denied << ",\n";
        out << "      \"restricted_attempts\": " << summary.restricted_attempts << ",\n";
        out << "      \"off_hours_events\": " << summary.off_hours_events << ",\n";
        out << "      \"first_seen\": " << json_string(iso(summary.first_seen)) << ",\n";
        out << "      \"last_seen\": " << json_string(iso(summary.last_seen)) << ",\n";
        out << "      \"off_hours_first\": " << json_string(
            summary.off_hours_events > 0 ? iso(summary.off_hours_first) : "") << ",\n";
        out << "      \"off_hours_last\": " << json_string(
            summary.off_hours_events > 0 ? iso(summary.off_hours_last) : "") << "\n";
        out << "    }" << (i + 1 == result.ip_summaries.size() ? "\n" : ",\n");
    }
    out << "  ],\n";

    out << "  \"anomalies\": {\n";
    out << "    \"total_findings\": " << result.findings.size() << ",\n";
    out << "    \"by_rule\": {\n";
    for (std::size_t i = 0; i < kRuleCount; ++i) {
        out << "      " << json_string(rule_name(static_cast<RuleId>(i)))
            << ": " << result.findings_by_rule[i]
            << (i + 1 == kRuleCount ? "\n" : ",\n");
    }
    out << "    },\n";
    out << "    \"findings\": [\n";
    for (std::size_t i = 0; i < result.findings.size(); ++i) {
        const AnomalyFinding& finding = result.findings[i];
        out << "      {\n";
        out << "        \"rule\": " << json_string(rule_name(finding.rule)) << ",\n";
        out << "        \"source_ip\": " << json_string(finding.source_ip) << ",\n";
        out << "        \"resource\": " << json_string(finding.resource) << ",\n";
        out << "        \"window_start\": " << json_string(iso(finding.window_start)) << ",\n";
        out << "        \"window_end\": " << json_string(iso(finding.window_end)) << ",\n";
        out << "        \"window_start_epoch\": " << finding.window_start << ",\n";
        out << "        \"window_end_epoch\": " << finding.window_end << ",\n";
        out << "        \"event_count\": " << finding.event_count << ",\n";
        out << "        \"details\": " << json_string(finding.details) << "\n";
        out << "      }" << (i + 1 == result.findings.size() ? "\n" : ",\n");
    }
    out << "    ]\n";
    out << "  },\n";

    out << "  \"malformed_samples\": [\n";
    for (std::size_t i = 0; i < result.malformed_samples.size(); ++i) {
        const MalformedSample& sample = result.malformed_samples[i];
        out << "    {\"line_number\": " << sample.line_number
            << ", \"reason\": " << json_string(sample.reason) << "}"
            << (i + 1 == result.malformed_samples.size() ? "\n" : ",\n");
    }
    out << "  ],\n";

    out << "  \"config\": {\n";
    out << "    \"failed_login\": {\"enabled\": " << bool_text(result.config.enable_failed_login)
        << ", \"threshold\": " << result.config.failed_login_threshold
        << ", \"window_seconds\": " << result.config.failed_login_window_seconds << "},\n";
    out << "    \"high_event_rate\": {\"enabled\": " << bool_text(result.config.enable_high_event_rate)
        << ", \"threshold\": " << result.config.high_event_threshold
        << ", \"window_seconds\": " << result.config.high_event_window_seconds << "},\n";
    out << "    \"error_spike\": {\"enabled\": " << bool_text(result.config.enable_error_spike)
        << ", \"min_count\": " << result.config.error_min_count
        << ", \"multiplier\": " << fixed_double(result.config.error_multiplier, 2)
        << ", \"baseline_minutes\": " << result.config.error_baseline_minutes << "},\n";
    out << "    \"restricted\": {\"enabled\": " << bool_text(result.config.enable_restricted)
        << ", \"threshold\": " << result.config.restricted_threshold
        << ", \"window_seconds\": " << result.config.restricted_window_seconds
        << ", \"prefixes\": [";
    for (std::size_t i = 0; i < result.config.restricted_prefixes.size(); ++i) {
        if (i != 0) {
            out << ", ";
        }
        out << json_string(result.config.restricted_prefixes[i]);
    }
    out << "]},\n";
    out << "    \"non_working\": {\"enabled\": " << bool_text(result.config.enable_non_working)
        << ", \"threshold\": " << result.config.non_working_threshold
        << ", \"work_hours\": " << json_string(clock_text(result.config.work_start_minute) +
                                               "-" + clock_text(result.config.work_end_minute) +
                                               " UTC")
        << ", \"work_days\": [";
    for (std::size_t i = 0; i < result.config.work_days.size(); ++i) {
        if (i != 0) {
            out << ", ";
        }
        out << result.config.work_days[i];
    }
    out << "]}\n";
    out << "  }\n";
    out << "}\n";
}

}  // namespace

ReportFormat parse_report_format(const std::string& input) {
    const std::string format = to_lower(trim(input));
    if (format == "text" || format == "txt") {
        return ReportFormat::Text;
    }
    if (format == "csv") {
        return ReportFormat::Csv;
    }
    if (format == "json") {
        return ReportFormat::Json;
    }
    return ReportFormat::Text;
}

const char* report_format_name(ReportFormat format) {
    switch (format) {
        case ReportFormat::Text: return "text";
        case ReportFormat::Csv: return "csv";
        case ReportFormat::Json: return "json";
    }
    return "text";
}

void write_report(std::ostream& out,
                  const AnalysisResult& result,
                  ReportFormat format) {
    switch (format) {
        case ReportFormat::Text:
            write_text(out, result);
            break;
        case ReportFormat::Csv:
            write_csv(out, result);
            break;
        case ReportFormat::Json:
            write_json(out, result);
            break;
    }
}

}  // namespace loganalyzer
