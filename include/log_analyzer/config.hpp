#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace loganalyzer {

using namespace std;

struct AnalysisConfig {
    int reference_year = 0;  // 0 means "use the current UTC year" for RFC3164.

    bool enable_failed_login = true;
    uint64_t failed_login_threshold = 5;
    int64_t failed_login_window_seconds = 300;

    bool enable_high_event_rate = true;
    uint64_t high_event_threshold = 100;
    int64_t high_event_window_seconds = 60;

    bool enable_error_spike = true;
    uint64_t error_min_count = 10;
    double error_multiplier = 2.0;
    int error_baseline_minutes = 5;

    bool enable_restricted = true;
    vector<string> restricted_prefixes = {
        "/admin", "/root", "/etc/shadow", "/wp-admin"
    };
    uint64_t restricted_threshold = 3;
    int64_t restricted_window_seconds = 300;

    bool enable_non_working = true;
    int work_start_minute = 8 * 60;   // 08:00 UTC
    int work_end_minute = 18 * 60;    // 18:00 UTC
    vector<int> work_days = {1, 2, 3, 4, 5};  // ISO: 1=Monday, 7=Sunday
    uint64_t non_working_threshold = 5;

    size_t top_n = 10;  // 0 = show every source IP in the text report
};

}
