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

using namespace std;

struct AnalysisResult {
    string input_path;
    string input_format;
    AnalysisConfig config;

    uint64_t records_read = 0;
    uint64_t valid_records = 0;
    uint64_t malformed_records = 0;
    uint64_t blank_lines = 0;
    uint64_t unknown_severity_records = 0;
    uint64_t unknown_event_type_records = 0;
    uint64_t unique_source_ips = 0;
    uint64_t rule_matched_events = 0;

    array<uint64_t, kSeverityCount> severity_counts{};
    array<uint64_t, kEventTypeCount> event_type_counts{};
    array<uint64_t, kRuleCount> findings_by_rule{};

    vector<IpSummary> ip_summaries;
    vector<AnomalyFinding> findings;
    vector<MalformedSample> malformed_samples;

    double processing_seconds = 0.0;
    double total_seconds = 0.0;

    double records_per_second() const;
};

class Analyzer {
public:
    explicit Analyzer(const AnalysisConfig& config);

    void observe(const ParseResult& result);
    void merge_from(Analyzer&& other);
    AnalysisResult finalize();

    // Serialize the pre-finalisation accumulator state for MPI rank reduction.
    // Findings are produced by finalize(), so this is intended for partial
    // analyzers that have not been finalized yet.
    string serialize() const;
    bool deserialize(const string& data, string& error);

private:
    struct IpStats {
        uint64_t events = 0;
        uint64_t failed_logins = 0;
        uint64_t access_denied = 0;
        uint64_t restricted_attempts = 0;
        int64_t first_seen = 0;
        int64_t last_seen = 0;
        vector<int64_t> all_timestamps;
        vector<int64_t> failed_timestamps;
        unordered_map<string, vector<int64_t>> restricted_timestamps;
    };

    void ingest(const LogRecord& record);
    void add_finding(AnomalyFinding finding);
    void detect_failed_logins();
    void detect_high_event_rate();
    void detect_error_spike();
    void detect_restricted_resources();
    void detect_non_working_hours(const vector<IpSummary>& summaries);
    bool is_working_time(int64_t epoch_seconds) const;
    const string* matching_restricted_prefix(const string& resource) const;

    AnalysisConfig config_;
    uint64_t records_read_ = 0;
    uint64_t valid_records_ = 0;
    uint64_t malformed_records_ = 0;
    uint64_t blank_lines_ = 0;
    uint64_t unknown_severity_records_ = 0;
    uint64_t unknown_event_type_records_ = 0;

    array<uint64_t, kSeverityCount> severity_counts_{};
    array<uint64_t, kEventTypeCount> event_type_counts_{};
    array<uint64_t, kRuleCount> findings_by_rule_{};

    unordered_map<string, IpStats> ip_stats_;
    map<int64_t, uint64_t> error_buckets_;
    vector<AnomalyFinding> findings_;
    vector<MalformedSample> malformed_samples_;
};

}
