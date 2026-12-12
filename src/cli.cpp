#include "log_analyzer/cli.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

using namespace std;

namespace loganalyzer {
namespace {

bool parse_u64(const string& text, uint64_t& value) {
    if (text.empty() || text[0] == '-') {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const unsigned long long parsed = strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != '\0') {
        return false;
    }
    value = static_cast<uint64_t>(parsed);
    return true;
}

bool parse_i64(const string& text, int64_t& value) {
    if (text.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const long long parsed = strtoll(text.c_str(), &end, 10);
    if (errno != 0 || end == text.c_str() || *end != '\0') {
        return false;
    }
    value = static_cast<int64_t>(parsed);
    return true;
}

bool parse_double(const string& text, double& value) {
    if (text.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const double parsed = strtod(text.c_str(), &end);
    if (errno != 0 || end == text.c_str() || *end != '\0' || !isfinite(parsed)) {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_clock(const string& text, int& minutes) {
    const size_t colon = text.find(':');
    if (colon == string::npos || text.find(':', colon + 1) != string::npos) {
        return false;
    }
    uint64_t hour = 0;
    uint64_t minute = 0;
    if (!parse_u64(text.substr(0, colon), hour) ||
        !parse_u64(text.substr(colon + 1), minute)) {
        return false;
    }
    if (hour > 24 || minute > 59 || (hour == 24 && minute != 0)) {
        return false;
    }
    minutes = static_cast<int>(hour * 60 + minute);
    return true;
}

bool parse_work_hours(const string& text, AnalysisConfig& config, string& error) {
    if (to_lower(trim(text)) == "off") {
        config.enable_non_working = false;
        return true;
    }
    const size_t dash = text.find('-');
    if (dash == string::npos || dash == 0 || dash + 1 >= text.size()) {
        error = "invalid --work-hours value '" + text + "' (expected HH:MM-HH:MM or off)";
        return false;
    }
    int start = 0;
    int end = 0;
    if (!parse_clock(trim(text.substr(0, dash)), start) ||
        !parse_clock(trim(text.substr(dash + 1)), end)) {
        error = "invalid --work-hours value '" + text + "' (expected HH:MM-HH:MM)";
        return false;
    }
    config.work_start_minute = start;
    config.work_end_minute = end;
    config.enable_non_working = true;
    return true;
}

bool parse_work_days(const string& text, AnalysisConfig& config, string& error) {
    vector<int> days;
    stringstream stream(text);
    string token;
    while (getline(stream, token, ',')) {
        token = trim(token);
        if (token.empty()) {
            continue;
        }
        const size_t dash = token.find('-');
        uint64_t first = 0;
        uint64_t last = 0;
        if (dash == string::npos) {
            if (!parse_u64(token, first)) {
                error = "invalid --work-days token '" + token + "'";
                return false;
            }
            last = first;
        } else {
            if (!parse_u64(trim(token.substr(0, dash)), first) ||
                !parse_u64(trim(token.substr(dash + 1)), last)) {
                error = "invalid --work-days range '" + token + "'";
                return false;
            }
        }
        if (first < 1 || last > 7 || first > last) {
            error = "work days must be in the range 1-7 and ordered (got '" + token + "')";
            return false;
        }
        for (uint64_t day = first; day <= last; ++day) {
            days.push_back(static_cast<int>(day));
        }
    }
    if (days.empty()) {
        error = " --work-days requires at least one day";
        return false;
    }
    sort(days.begin(), days.end());
    days.erase(unique(days.begin(), days.end()), days.end());
    config.work_days = days;
    return true;
}

bool disable_rule(const string& name, AnalysisConfig& config, string& error) {
    const string rule = to_lower(trim(name));
    if (rule == "failed_login" || rule == "failed-logins" ||
        rule == "repeated_failed_logins") {
        config.enable_failed_login = false;
        return true;
    }
    if (rule == "high_rate" || rule == "high-event-rate" ||
        rule == "high_event_rate") {
        config.enable_high_event_rate = false;
        return true;
    }
    if (rule == "error_spike" || rule == "error-spike") {
        config.enable_error_spike = false;
        return true;
    }
    if (rule == "restricted" || rule == "restricted_resource" ||
        rule == "restricted-resource") {
        config.enable_restricted = false;
        return true;
    }
    if (rule == "nonworking" || rule == "non_working" || rule == "non-working") {
        config.enable_non_working = false;
        return true;
    }
    error = "unknown rule for --disable-rule: '" + name + "'";
    return false;
}

string extension_of(const string& path) {
    const size_t slash = path.find_last_of("/\\");
    const size_t dot = path.find_last_of('.');
    if (dot == string::npos || (slash != string::npos && dot < slash)) {
        return {};
    }
    return to_lower(path.substr(dot));
}

}

string usage_text(bool include_parallel, bool include_mpi) {
    string text =
        "Usage: log_analyzer <input-file> [options]\n"
        "\n"
        "Parallel Log and SIEM Analytics Engine.\n"
        "Parses CSV or a documented syslog subset, computes statistics and\n"
        "evaluates configurable time-window detection rules.\n"
        "\n"
        "Input/output:\n"
        "  --input-format auto|csv|syslog  Input format (default: auto)\n"
        "  --format text|csv|json          Report format (default: text)\n"
        "  --output FILE                   Write report to FILE instead of stdout\n"
        "  --reference-year YYYY           Year for RFC3164 syslog timestamps\n"
        "  --quiet                         Suppress the report; print one summary line\n"
        "\n"
        "Detection rules:\n"
        "  --failed-threshold N            Failed logins per IP (default: 5)\n"
        "  --failed-window SEC             Failed-login window (default: 300)\n"
        "  --rate-threshold N              Events per IP (default: 100)\n"
        "  --rate-window SEC               Event-rate window (default: 60)\n"
        "  --restricted PREFIX             Add a restricted resource prefix\n"
        "  --clear-restricted              Remove the default restricted prefixes\n"
        "  --restricted-threshold N        Restricted attempts per IP (default: 3)\n"
        "  --restricted-window SEC         Restricted-attempt window (default: 300)\n"
        "  --error-min N                   Minimum errors in a minute (default: 10)\n"
        "  --error-multiplier X            Spike multiplier vs baseline (default: 2.0)\n"
        "  --error-baseline N              Baseline minutes (default: 5)\n"
        "  --work-hours HH:MM-HH:MM|off    Working hours in UTC (default: 08:00-18:00)\n"
        "  --work-days LIST                ISO weekdays, e.g. 1-5 (default: 1-5)\n"
        "  --nonworking-threshold N        Off-hours events per IP (default: 5)\n"
        "  --disable-rule NAME             Disable a rule (repeatable): failed_login,\n"
        "                                  high_rate, error_spike, restricted, nonworking\n"
        "\n"
        "Report:\n"
        "  --top N                         Source IPs shown in text report (0=all)\n"
        "  --help, -h                      Show this help\n"
        "  --version                       Show version\n"
        "\n";

    if (include_parallel) {
        text +=
            "Parallel execution (OpenMP):\n"
            "  --threads N                     Worker threads (default: runtime max)\n"
            "  --chunk-kb N                    Chunk size in KiB (default: automatic)\n"
            "\n";
    }

    if (include_mpi) {
        text +=
            "Parallel execution (MPI):\n"
            "  Launch with: mpirun -n RANKS ./build/log_analyzer_mpi <input-file> ...\n"
            "  Rank 0 plans and reduces; every rank parses one contiguous range.\n"
            "  --chunk-kb N                    Chunk size in KiB (default: automatic)\n"
            "\n";
    }

    text +=
        "Exit codes: 0 success, 1 input/output error, 2 invalid command line.\n";
    return text;
}

string version_text(bool openmp_build, bool mpi_build) {
    if (mpi_build && openmp_build) {
        return "log_analyzer 1.0.0-phase3 (MPI + OpenMP hybrid)\n";
    }
    if (mpi_build) {
        return "log_analyzer 1.0.0-phase3 (MPI)\n";
    }
    if (openmp_build) {
        return "log_analyzer 1.0.0-phase2 (OpenMP)\n";
    }
    return "log_analyzer 1.0.0-phase1 (sequential baseline)\n";
}

bool parse_cli(int argc, char** argv, CliOptions& options, string& error,
               bool allow_parallel_options) {
    if (argc <= 1) {
        error = "missing input file";
        return false;
    }

    for (int i = 1; i < argc; ++i) {
        string argument = argv[i];
        if (argument == "--help" || argument == "-h") {
            options.show_help = true;
            return true;
        }
        if (argument == "--version") {
            options.show_version = true;
            return true;
        }
        if (argument == "--quiet") {
            options.quiet = true;
            continue;
        }

        if (argument.rfind("--", 0) == 0) {
            string name = argument;
            string inline_value;
            const size_t equals = argument.find('=');
            if (equals != string::npos) {
                name = argument.substr(0, equals);
                inline_value = argument.substr(equals + 1);
            }

            auto take_value = [&](string& value) -> bool {
                if (equals != string::npos) {
                    if (inline_value.empty()) {
                        error = "option " + name + " requires a value";
                        return false;
                    }
                    value = inline_value;
                    return true;
                }
                if (i + 1 >= argc) {
                    error = "option " + name + " requires a value";
                    return false;
                }
                value = argv[++i];
                return true;
            };

            string value;
            uint64_t u64 = 0;
            int64_t i64 = 0;
            double dbl = 0.0;

            if (name == "--input-format") {
                if (!take_value(value)) return false;
                value = to_lower(trim(value));
                if (value != "auto" && value != "csv" && value != "syslog") {
                    error = "invalid --input-format '" + value + "'";
                    return false;
                }
                options.input_format = value;
            } else if (name == "--format") {
                if (!take_value(value)) return false;
                value = to_lower(trim(value));
                if (value != "text" && value != "txt" && value != "csv" && value != "json") {
                    error = "invalid --format '" + value + "' (expected text, csv or json)";
                    return false;
                }
                options.report_format = parse_report_format(value);
                options.report_format_explicit = true;
            } else if (name == "--output") {
                if (!take_value(value)) return false;
                options.output_path = value;
            } else if (name == "--reference-year" || name == "--year") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 < 1 || u64 > 9999) {
                    error = "invalid --reference-year '" + value + "'";
                    return false;
                }
                options.config.reference_year = static_cast<int>(u64);
            } else if (name == "--failed-threshold") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0) {
                    error = "invalid --failed-threshold '" + value + "'";
                    return false;
                }
                options.config.failed_login_threshold = u64;
            } else if (name == "--failed-window") {
                if (!take_value(value)) return false;
                if (!parse_i64(value, i64) || i64 <= 0) {
                    error = "invalid --failed-window '" + value + "'";
                    return false;
                }
                options.config.failed_login_window_seconds = i64;
            } else if (name == "--rate-threshold") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0) {
                    error = "invalid --rate-threshold '" + value + "'";
                    return false;
                }
                options.config.high_event_threshold = u64;
            } else if (name == "--rate-window") {
                if (!take_value(value)) return false;
                if (!parse_i64(value, i64) || i64 <= 0) {
                    error = "invalid --rate-window '" + value + "'";
                    return false;
                }
                options.config.high_event_window_seconds = i64;
            } else if (name == "--restricted") {
                if (!take_value(value)) return false;
                if (trim(value).empty()) {
                    error = "--restricted requires a non-empty prefix";
                    return false;
                }
                options.config.restricted_prefixes.push_back(trim(value));
            } else if (name == "--clear-restricted") {
                options.config.restricted_prefixes.clear();
            } else if (name == "--restricted-threshold") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0) {
                    error = "invalid --restricted-threshold '" + value + "'";
                    return false;
                }
                options.config.restricted_threshold = u64;
            } else if (name == "--restricted-window") {
                if (!take_value(value)) return false;
                if (!parse_i64(value, i64) || i64 <= 0) {
                    error = "invalid --restricted-window '" + value + "'";
                    return false;
                }
                options.config.restricted_window_seconds = i64;
            } else if (name == "--error-min") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0) {
                    error = "invalid --error-min '" + value + "'";
                    return false;
                }
                options.config.error_min_count = u64;
            } else if (name == "--error-multiplier") {
                if (!take_value(value)) return false;
                if (!parse_double(value, dbl) || dbl <= 0.0) {
                    error = "invalid --error-multiplier '" + value + "'";
                    return false;
                }
                options.config.error_multiplier = dbl;
            } else if (name == "--error-baseline") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0 || u64 > 1440) {
                    error = "invalid --error-baseline '" + value + "'";
                    return false;
                }
                options.config.error_baseline_minutes = static_cast<int>(u64);
            } else if (name == "--work-hours") {
                if (!take_value(value)) return false;
                if (!parse_work_hours(value, options.config, error)) {
                    return false;
                }
            } else if (name == "--work-days") {
                if (!take_value(value)) return false;
                if (!parse_work_days(value, options.config, error)) {
                    return false;
                }
            } else if (name == "--nonworking-threshold") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 == 0) {
                    error = "invalid --nonworking-threshold '" + value + "'";
                    return false;
                }
                options.config.non_working_threshold = u64;
            } else if (name == "--disable-rule") {
                if (!take_value(value)) return false;
                if (!disable_rule(value, options.config, error)) {
                    return false;
                }
            } else if (name == "--threads" && allow_parallel_options) {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 < 1 || u64 > 4096) {
                    error = "invalid --threads '" + value + "'";
                    return false;
                }
                options.threads = static_cast<int>(u64);
            } else if (name == "--chunk-kb" && allow_parallel_options) {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64) || u64 < 1 || u64 > 1048576) {
                    error = "invalid --chunk-kb '" + value + "'";
                    return false;
                }
                options.chunk_bytes = static_cast<size_t>(u64) * 1024;
            } else if (name == "--top") {
                if (!take_value(value)) return false;
                if (!parse_u64(value, u64)) {
                    error = "invalid --top '" + value + "'";
                    return false;
                }
                options.config.top_n = static_cast<size_t>(u64);
            } else {
                error = "unknown option '" + name + "'";
                return false;
            }
            continue;
        }

        if (argument.size() > 1 && argument[0] == '-') {
            error = "unknown option '" + argument + "'";
            return false;
        }
        if (!options.input_path.empty()) {
            error = "only one input file may be specified";
            return false;
        }
        options.input_path = argument;
    }

    if (options.input_path.empty()) {
        error = "missing input file";
        return false;
    }

    if (!options.report_format_explicit && !options.output_path.empty()) {
        const string extension = extension_of(options.output_path);
        if (extension == ".csv") {
            options.report_format = ReportFormat::Csv;
        } else if (extension == ".json") {
            options.report_format = ReportFormat::Json;
        }
    }
    return true;
}

}
