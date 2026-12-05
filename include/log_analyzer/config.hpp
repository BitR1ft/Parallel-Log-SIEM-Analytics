// Runtime configuration for the analysis rules.  Every threshold is exposed
// on the command line, so the baseline and the future parallel versions can be
// compared with identical settings.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace loganalyzer {

struct AnalysisConfig {
    int reference_year = 0;  // 0 means "use the current UTC year" for RFC3164.

    bool enable_failed_login = true;
    std::uint64_t failed_login_threshold = 5;
    std::int64_t failed_login_window_seconds = 300;

    bool enable_high_event_rate = true;
    std::uint64_t high_event_threshold = 100;
    std::int64_t high_event_window_seconds = 60;

    bool enable_error_spike = true;
    std::uint64_t error_min_count = 10;
    double error_multiplier = 2.0;
    int error_baseline_minutes = 5;

    bool enable_restricted = true;
    std::vector<std::string> restricted_prefixes = {
        "/admin", "/root", "/etc/shadow", "/wp-admin"
    };
    std::uint64_t restricted_threshold = 3;
    std::int64_t restricted_window_seconds = 300;

    bool enable_non_working = true;
    int work_start_minute = 8 * 60;   // 08:00 UTC
    int work_end_minute = 18 * 60;    // 18:00 UTC
    std::vector<int> work_days = {1, 2, 3, 4, 5};  // ISO: 1=Monday, 7=Sunday
    std::uint64_t non_working_threshold = 5;

    std::size_t top_n = 10;  // 0 = show every source IP in the text report
};

}  // namespace loganalyzer
