// Sequential analyzer: consumes parsed records, maintains statistics, and
// evaluates the time-window detection rules at finalisation time.

#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/types.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace loganalyzer {

struct AnalysisResult {
    std::string input_path;
    std::string input_format;
    AnalysisConfig config;

    std::uint64_t records_read = 0;
    std::uint64_t valid_records = 0;
    std::uint64_t malformed_records = 0;
    std::uint64_t blank_lines = 0;
    std::uint64_t unknown_severity_records = 0;
    std::uint64_t unknown_event_type_records = 0;
    std::uint64_t unique_source_ips = 0;
    std::uint64_t rule_matched_events = 0;

    std::array<std::uint64_t, kSeverityCount> severity_counts{};
    std::array<std::uint64_t, kEventTypeCount> event_type_counts{};
    std::array<std::uint64_t, kRuleCount> findings_by_rule{};

    std::vector<IpSummary> ip_summaries;
    std::vector<AnomalyFinding> findings;
    std::vector<MalformedSample> malformed_samples;

    double processing_seconds = 0.0;
    double total_seconds = 0.0;

    double records_per_second() const;
};

class Analyzer {
public:
    explicit Analyzer(const AnalysisConfig& config);

    void observe(const ParseResult& result);
    AnalysisResult finalize();

private:
    struct IpStats {
        std::uint64_t events = 0;
        std::uint64_t failed_logins = 0;
        std::uint64_t access_denied = 0;
        std::uint64_t restricted_attempts = 0;
        std::int64_t first_seen = 0;
        std::int64_t last_seen = 0;
        std::vector<std::int64_t> all_timestamps;
        std::vector<std::int64_t> failed_timestamps;
        std::unordered_map<std::string, std::vector<std::int64_t>> restricted_timestamps;
    };

    void ingest(const LogRecord& record);
    void add_finding(AnomalyFinding finding);
    void detect_failed_logins();
    void detect_high_event_rate();
    void detect_error_spike();
    void detect_restricted_resources();
    void detect_non_working_hours(const std::vector<IpSummary>& summaries);
    bool is_working_time(std::int64_t epoch_seconds) const;
    const std::string* matching_restricted_prefix(const std::string& resource) const;

    AnalysisConfig config_;
    std::uint64_t records_read_ = 0;
    std::uint64_t valid_records_ = 0;
    std::uint64_t malformed_records_ = 0;
    std::uint64_t blank_lines_ = 0;
    std::uint64_t unknown_severity_records_ = 0;
    std::uint64_t unknown_event_type_records_ = 0;

    std::array<std::uint64_t, kSeverityCount> severity_counts_{};
    std::array<std::uint64_t, kEventTypeCount> event_type_counts_{};
    std::array<std::uint64_t, kRuleCount> findings_by_rule_{};

    std::unordered_map<std::string, IpStats> ip_stats_;
    std::map<std::int64_t, std::uint64_t> error_buckets_;
    std::vector<AnomalyFinding> findings_;
    std::vector<MalformedSample> malformed_samples_;
};

}  // namespace loganalyzer
