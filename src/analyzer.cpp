#include "log_analyzer/analyzer.hpp"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <iterator>
#include <limits>
#include <sstream>
#include <utility>

using namespace std;

namespace loganalyzer {
namespace {

constexpr char kStateMagic[8] = {'L', 'A', 'N', 'S', 'T', '0', '0', '1'};

void append_u64(string& out, uint64_t value) {
    char bytes[8];
    memcpy(bytes, &value, sizeof(bytes));
    out.append(bytes, sizeof(bytes));
}

void append_i64(string& out, int64_t value) {
    char bytes[8];
    memcpy(bytes, &value, sizeof(bytes));
    out.append(bytes, sizeof(bytes));
}

void append_string(string& out, const string& value) {
    append_u64(out, static_cast<uint64_t>(value.size()));
    out.append(value);
}

void append_timestamps(string& out, const vector<int64_t>& values) {
    append_u64(out, static_cast<uint64_t>(values.size()));
    for (int64_t value : values) {
        append_i64(out, value);
    }
}

bool take_u64(const char*& cursor, const char* end, uint64_t& value) {
    if (static_cast<size_t>(end - cursor) < sizeof(value)) {
        return false;
    }
    memcpy(&value, cursor, sizeof(value));
    cursor += sizeof(value);
    return true;
}

bool take_i64(const char*& cursor, const char* end, int64_t& value) {
    if (static_cast<size_t>(end - cursor) < sizeof(value)) {
        return false;
    }
    memcpy(&value, cursor, sizeof(value));
    cursor += sizeof(value);
    return true;
}

bool take_string(const char*& cursor, const char* end, string& value) {
    uint64_t length = 0;
    if (!take_u64(cursor, end, length)) {
        return false;
    }
    if (length > static_cast<uint64_t>(end - cursor)) {
        return false;
    }
    value.assign(cursor, static_cast<size_t>(length));
    cursor += length;
    return true;
}

bool take_timestamps(const char*& cursor,
                     const char* end,
                     vector<int64_t>& values) {
    uint64_t count = 0;
    if (!take_u64(cursor, end, count)) {
        return false;
    }
    if (count > static_cast<uint64_t>(end - cursor) / sizeof(int64_t)) {
        return false;
    }
    values.resize(static_cast<size_t>(count));
    for (int64_t& value : values) {
        if (!take_i64(cursor, end, value)) {
            return false;
        }
    }
    return true;
}

template <typename Callback>
void for_each_burst(vector<int64_t>& timestamps,
                    uint64_t threshold,
                    int64_t window_seconds,
                    Callback callback) {
    if (timestamps.empty() ||
        static_cast<uint64_t>(timestamps.size()) <= threshold) {
        return;
    }

    sort(timestamps.begin(), timestamps.end());
    const size_t count = timestamps.size();
    size_t burst_start = 0;

    while (burst_start < count) {
        size_t burst_end = burst_start;
        while (burst_end + 1 < count &&
               timestamps[burst_end + 1] - timestamps[burst_end] <= window_seconds) {
            ++burst_end;
        }

        // Maximum number of events inside any window of this burst.
        size_t left = burst_start;
        uint64_t best_count = 0;
        size_t best_left = burst_start;
        size_t best_right = burst_start;
        for (size_t right = burst_start; right <= burst_end; ++right) {
            while (timestamps[right] - timestamps[left] > window_seconds) {
                ++left;
            }
            const uint64_t current =
                static_cast<uint64_t>(right - left + 1);
            if (current > best_count) {
                best_count = current;
                best_left = left;
                best_right = right;
            }
        }

        if (best_count > threshold) {
            callback(best_count, timestamps[best_left], timestamps[best_right]);
        }
        burst_start = burst_end + 1;
    }
}

string fixed_double(double value, int precision) {
    ostringstream stream;
    stream << fixed << setprecision(precision) << value;
    return stream.str();
}

string clock_text(int minutes) {
    const int hour = minutes / 60;
    const int minute = minutes % 60;
    ostringstream stream;
    stream << setfill('0') << setw(2) << hour << ":"
           << setw(2) << minute;
    return stream.str();
}

string work_days_text(const vector<int>& days) {
    ostringstream stream;
    for (size_t i = 0; i < days.size(); ++i) {
        if (i != 0) {
            stream << ",";
        }
        stream << days[i];
    }
    return stream.str();
}

}

double AnalysisResult::records_per_second() const {
    if (processing_seconds <= 0.0) {
        return 0.0;
    }
    return static_cast<double>(valid_records) / processing_seconds;
}

Analyzer::Analyzer(const AnalysisConfig& config) : config_(config) {
    ip_stats_.reserve(4096);
}

void Analyzer::observe(const ParseResult& result) {
    switch (result.status) {
        case ParseStatus::Eof:
            return;
        case ParseStatus::Blank:
            ++blank_lines_;
            return;
        case ParseStatus::Malformed:
            ++records_read_;
            ++malformed_records_;
            if (malformed_samples_.size() < 5) {
                MalformedSample sample;
                sample.line_number = result.record.line_number;
                sample.reason = result.error.empty() ? "unknown parse error" : result.error;
                malformed_samples_.push_back(move(sample));
            }
            return;
        case ParseStatus::Ok:
            ++records_read_;
            ++valid_records_;
            ingest(result.record);
            return;
    }
}

void Analyzer::ingest(const LogRecord& record) {
    ++severity_counts_[severity_index(record.severity)];
    ++event_type_counts_[static_cast<size_t>(record.event_type)];

    if (record.severity == Severity::Unknown) {
        ++unknown_severity_records_;
    }
    if (record.event_type == EventType::Other) {
        ++unknown_event_type_records_;
    }

    const int64_t timestamp = record.timestamp.epoch_seconds;
    if (is_error_event(record.event_type, record.severity)) {
        ++error_buckets_[floor_div(timestamp, 60)];
    }

    if (record.source_ip.empty()) {
        return;
    }

    IpStats& stats = ip_stats_[record.source_ip];
    if (stats.events == 0) {
        stats.first_seen = timestamp;
        stats.last_seen = timestamp;
    } else {
        stats.first_seen = min(stats.first_seen, timestamp);
        stats.last_seen = max(stats.last_seen, timestamp);
    }
    ++stats.events;
    stats.all_timestamps.push_back(timestamp);

    if (is_failed_login(record.event_type)) {
        ++stats.failed_logins;
        stats.failed_timestamps.push_back(timestamp);
    }
    if (record.event_type == EventType::AccessDenied) {
        ++stats.access_denied;
    }

    if (const string* prefix = matching_restricted_prefix(record.resource)) {
        ++stats.restricted_attempts;
        stats.restricted_timestamps[*prefix].push_back(timestamp);
    }
}

void Analyzer::merge_from(Analyzer&& other) {
    records_read_ += other.records_read_;
    valid_records_ += other.valid_records_;
    malformed_records_ += other.malformed_records_;
    blank_lines_ += other.blank_lines_;
    unknown_severity_records_ += other.unknown_severity_records_;
    unknown_event_type_records_ += other.unknown_event_type_records_;

    for (size_t i = 0; i < kSeverityCount; ++i) {
        severity_counts_[i] += other.severity_counts_[i];
    }
    for (size_t i = 0; i < kEventTypeCount; ++i) {
        event_type_counts_[i] += other.event_type_counts_[i];
    }
    for (size_t i = 0; i < kRuleCount; ++i) {
        findings_by_rule_[i] += other.findings_by_rule_[i];
    }

    for (auto& entry : other.ip_stats_) {
        const auto inserted = ip_stats_.try_emplace(entry.first);
        IpStats& destination = inserted.first->second;
        IpStats& source = entry.second;
        if (inserted.second) {
            destination = move(source);
            continue;
        }

        destination.events += source.events;
        destination.failed_logins += source.failed_logins;
        destination.access_denied += source.access_denied;
        destination.restricted_attempts += source.restricted_attempts;
        destination.first_seen = min(destination.first_seen, source.first_seen);
        destination.last_seen = max(destination.last_seen, source.last_seen);

        destination.all_timestamps.insert(
            destination.all_timestamps.end(),
            make_move_iterator(source.all_timestamps.begin()),
            make_move_iterator(source.all_timestamps.end()));
        destination.failed_timestamps.insert(
            destination.failed_timestamps.end(),
            make_move_iterator(source.failed_timestamps.begin()),
            make_move_iterator(source.failed_timestamps.end()));

        for (auto& restricted : source.restricted_timestamps) {
            vector<int64_t>& timestamps =
                destination.restricted_timestamps[restricted.first];
            timestamps.insert(timestamps.end(),
                              make_move_iterator(restricted.second.begin()),
                              make_move_iterator(restricted.second.end()));
        }
    }

    for (auto& entry : other.error_buckets_) {
        error_buckets_[entry.first] += entry.second;
    }

    for (MalformedSample& sample : other.malformed_samples_) {
        if (malformed_samples_.size() >= 5) {
            break;
        }
        malformed_samples_.push_back(move(sample));
    }
}

string Analyzer::serialize() const {
    string out;
    out.reserve(1024 * 1024);
    out.append(kStateMagic, sizeof(kStateMagic));

    append_u64(out, records_read_);
    append_u64(out, valid_records_);
    append_u64(out, malformed_records_);
    append_u64(out, blank_lines_);
    append_u64(out, unknown_severity_records_);
    append_u64(out, unknown_event_type_records_);

    for (uint64_t value : severity_counts_) {
        append_u64(out, value);
    }
    for (uint64_t value : event_type_counts_) {
        append_u64(out, value);
    }
    for (uint64_t value : findings_by_rule_) {
        append_u64(out, value);
    }

    append_u64(out, static_cast<uint64_t>(ip_stats_.size()));
    for (const auto& entry : ip_stats_) {
        const string& ip = entry.first;
        const IpStats& stats = entry.second;
        append_string(out, ip);
        append_u64(out, stats.events);
        append_u64(out, stats.failed_logins);
        append_u64(out, stats.access_denied);
        append_u64(out, stats.restricted_attempts);
        append_i64(out, stats.first_seen);
        append_i64(out, stats.last_seen);
        append_timestamps(out, stats.all_timestamps);
        append_timestamps(out, stats.failed_timestamps);

        append_u64(out, static_cast<uint64_t>(stats.restricted_timestamps.size()));
        for (const auto& restricted : stats.restricted_timestamps) {
            append_string(out, restricted.first);
            append_timestamps(out, restricted.second);
        }
    }

    append_u64(out, static_cast<uint64_t>(error_buckets_.size()));
    for (const auto& entry : error_buckets_) {
        append_i64(out, entry.first);
        append_u64(out, entry.second);
    }

    append_u64(out, static_cast<uint64_t>(malformed_samples_.size()));
    for (const MalformedSample& sample : malformed_samples_) {
        append_u64(out, sample.line_number);
        append_string(out, sample.reason);
    }

    return out;
}

bool Analyzer::deserialize(const string& data, string& error) {
    if (data.size() < sizeof(kStateMagic) ||
        memcmp(data.data(), kStateMagic, sizeof(kStateMagic)) != 0) {
        error = "serialized analyzer state has an invalid header";
        return false;
    }

    const char* cursor = data.data() + sizeof(kStateMagic);
    const char* end = data.data() + data.size();

    records_read_ = 0;
    valid_records_ = 0;
    malformed_records_ = 0;
    blank_lines_ = 0;
    unknown_severity_records_ = 0;
    unknown_event_type_records_ = 0;
    severity_counts_.fill(0);
    event_type_counts_.fill(0);
    findings_by_rule_.fill(0);
    ip_stats_.clear();
    error_buckets_.clear();
    findings_.clear();
    malformed_samples_.clear();

    auto fail = [&]() {
        error = "serialized analyzer state is truncated or corrupt";
        return false;
    };

    if (!take_u64(cursor, end, records_read_) ||
        !take_u64(cursor, end, valid_records_) ||
        !take_u64(cursor, end, malformed_records_) ||
        !take_u64(cursor, end, blank_lines_) ||
        !take_u64(cursor, end, unknown_severity_records_) ||
        !take_u64(cursor, end, unknown_event_type_records_)) {
        return fail();
    }

    for (uint64_t& value : severity_counts_) {
        if (!take_u64(cursor, end, value)) {
            return fail();
        }
    }
    for (uint64_t& value : event_type_counts_) {
        if (!take_u64(cursor, end, value)) {
            return fail();
        }
    }
    for (uint64_t& value : findings_by_rule_) {
        if (!take_u64(cursor, end, value)) {
            return fail();
        }
    }

    uint64_t ip_count = 0;
    if (!take_u64(cursor, end, ip_count)) {
        return fail();
    }
    if (ip_count > static_cast<uint64_t>(end - cursor)) {
        return fail();
    }
    for (uint64_t index = 0; index < ip_count; ++index) {
        string ip;
        IpStats stats;
        if (!take_string(cursor, end, ip) ||
            !take_u64(cursor, end, stats.events) ||
            !take_u64(cursor, end, stats.failed_logins) ||
            !take_u64(cursor, end, stats.access_denied) ||
            !take_u64(cursor, end, stats.restricted_attempts) ||
            !take_i64(cursor, end, stats.first_seen) ||
            !take_i64(cursor, end, stats.last_seen) ||
            !take_timestamps(cursor, end, stats.all_timestamps) ||
            !take_timestamps(cursor, end, stats.failed_timestamps)) {
            return fail();
        }

        uint64_t restricted_count = 0;
        if (!take_u64(cursor, end, restricted_count)) {
            return fail();
        }
        if (restricted_count > static_cast<uint64_t>(end - cursor)) {
            return fail();
        }
        for (uint64_t restricted_index = 0;
             restricted_index < restricted_count; ++restricted_index) {
            string prefix;
            vector<int64_t> timestamps;
            if (!take_string(cursor, end, prefix) ||
                !take_timestamps(cursor, end, timestamps)) {
                return fail();
            }
            stats.restricted_timestamps.emplace(move(prefix), move(timestamps));
        }
        ip_stats_.emplace(move(ip), move(stats));
    }

    uint64_t bucket_count = 0;
    if (!take_u64(cursor, end, bucket_count)) {
        return fail();
    }
    if (bucket_count > static_cast<uint64_t>(end - cursor) / 16) {
        return fail();
    }
    for (uint64_t index = 0; index < bucket_count; ++index) {
        int64_t minute = 0;
        uint64_t count = 0;
        if (!take_i64(cursor, end, minute) ||
            !take_u64(cursor, end, count)) {
            return fail();
        }
        error_buckets_.emplace(minute, count);
    }

    uint64_t malformed_count = 0;
    if (!take_u64(cursor, end, malformed_count)) {
        return fail();
    }
    if (malformed_count > static_cast<uint64_t>(end - cursor)) {
        return fail();
    }
    for (uint64_t index = 0; index < malformed_count; ++index) {
        MalformedSample sample;
        if (!take_u64(cursor, end, sample.line_number) ||
            !take_string(cursor, end, sample.reason)) {
            return fail();
        }
        malformed_samples_.push_back(move(sample));
    }

    if (cursor != end) {
        return fail();
    }
    return true;
}

const string* Analyzer::matching_restricted_prefix(const string& resource) const {
    if (resource.empty()) {
        return nullptr;
    }
    for (const string& prefix : config_.restricted_prefixes) {
        if (!prefix.empty() && starts_with(resource, prefix)) {
            return &prefix;
        }
    }
    return nullptr;
}

bool Analyzer::is_working_time(int64_t epoch_seconds) const {
    const int64_t day = floor_div(epoch_seconds, 86400);
    const int64_t seconds_of_day = epoch_seconds - day * 86400;
    const int iso_weekday =
        static_cast<int>(((day + 3) % 7 + 7) % 7) + 1;  // 1970-01-01 = Thursday

    bool working_day = config_.work_days.empty();
    for (int configured_day : config_.work_days) {
        if (configured_day == iso_weekday) {
            working_day = true;
            break;
        }
    }
    if (!working_day) {
        return false;
    }

    const int minute_of_day = static_cast<int>(seconds_of_day / 60);
    const int start = config_.work_start_minute;
    const int end = config_.work_end_minute;
    if (start == end) {
        return true;  // A 24-hour configuration.
    }
    if (start < end) {
        return minute_of_day >= start && minute_of_day < end;
    }
    // Overnight working hours, e.g. 22:00-06:00.
    return minute_of_day >= start || minute_of_day < end;
}

void Analyzer::add_finding(AnomalyFinding finding) {
    ++findings_by_rule_[rule_index(finding.rule)];
    findings_.push_back(move(finding));
}

void Analyzer::detect_failed_logins() {
    if (!config_.enable_failed_login) {
        return;
    }
    for (auto& entry : ip_stats_) {
        IpStats& stats = entry.second;
        for_each_burst(
            stats.failed_timestamps,
            config_.failed_login_threshold,
            config_.failed_login_window_seconds,
            [&](uint64_t count, int64_t start, int64_t end) {
                AnomalyFinding finding;
                finding.rule = RuleId::FailedLogins;
                finding.source_ip = entry.first;
                finding.window_start = start;
                finding.window_end = end;
                finding.event_count = count;
                finding.details = "failed_logins=" + to_string(count) +
                                  "; threshold=" +
                                  to_string(config_.failed_login_threshold) +
                                  "; window_seconds=" +
                                  to_string(config_.failed_login_window_seconds);
                add_finding(move(finding));
            });
    }
}

void Analyzer::detect_high_event_rate() {
    if (!config_.enable_high_event_rate) {
        return;
    }
    for (auto& entry : ip_stats_) {
        IpStats& stats = entry.second;
        for_each_burst(
            stats.all_timestamps,
            config_.high_event_threshold,
            config_.high_event_window_seconds,
            [&](uint64_t count, int64_t start, int64_t end) {
                AnomalyFinding finding;
                finding.rule = RuleId::HighEventRate;
                finding.source_ip = entry.first;
                finding.window_start = start;
                finding.window_end = end;
                finding.event_count = count;
                finding.details = "events=" + to_string(count) +
                                  "; threshold=" +
                                  to_string(config_.high_event_threshold) +
                                  "; window_seconds=" +
                                  to_string(config_.high_event_window_seconds);
                add_finding(move(finding));
            });
    }
}

void Analyzer::detect_error_spike() {
    if (!config_.enable_error_spike || error_buckets_.empty()) {
        return;
    }

    const int baseline_minutes = config_.error_baseline_minutes;
    for (const auto& entry : error_buckets_) {
        const int64_t minute = entry.first;
        const uint64_t count = entry.second;
        if (count < config_.error_min_count) {
            continue;
        }

        uint64_t baseline_sum = 0;
        for (int offset = 1; offset <= baseline_minutes; ++offset) {
            const auto found = error_buckets_.find(minute - offset);
            if (found != error_buckets_.end()) {
                baseline_sum += found->second;
            }
        }
        const double baseline =
            static_cast<double>(baseline_sum) / static_cast<double>(baseline_minutes);
        const bool spike = baseline <= 0.0 ||
                           static_cast<double>(count) >=
                               config_.error_multiplier * baseline;
        if (!spike) {
            continue;
        }

        AnomalyFinding finding;
        finding.rule = RuleId::ErrorSpike;
        finding.window_start = minute * 60;
        finding.window_end = minute * 60 + 59;
        finding.event_count = count;
        finding.details = "errors_in_minute=" + to_string(count) +
                          "; baseline_avg=" + fixed_double(baseline, 2) +
                          "; baseline_minutes=" + to_string(baseline_minutes) +
                          "; multiplier=" + fixed_double(config_.error_multiplier, 2);
        add_finding(move(finding));
    }
}

void Analyzer::detect_restricted_resources() {
    if (!config_.enable_restricted || config_.restricted_prefixes.empty()) {
        return;
    }
    for (auto& entry : ip_stats_) {
        for (auto& restricted : entry.second.restricted_timestamps) {
            const string& prefix = restricted.first;
            for_each_burst(
                restricted.second,
                config_.restricted_threshold,
                config_.restricted_window_seconds,
                [&](uint64_t count, int64_t start, int64_t end) {
                    AnomalyFinding finding;
                    finding.rule = RuleId::RestrictedResource;
                    finding.source_ip = entry.first;
                    finding.resource = prefix;
                    finding.window_start = start;
                    finding.window_end = end;
                    finding.event_count = count;
                    finding.details = "restricted_attempts=" + to_string(count) +
                                      "; threshold=" +
                                      to_string(config_.restricted_threshold) +
                                      "; window_seconds=" +
                                      to_string(config_.restricted_window_seconds);
                    add_finding(move(finding));
                });
        }
    }
}

void Analyzer::detect_non_working_hours(const vector<IpSummary>& summaries) {
    if (!config_.enable_non_working) {
        return;
    }
    for (const IpSummary& summary : summaries) {
        if (summary.off_hours_events < config_.non_working_threshold) {
            continue;
        }
        AnomalyFinding finding;
        finding.rule = RuleId::NonWorkingHours;
        finding.source_ip = summary.ip;
        finding.window_start = summary.off_hours_first;
        finding.window_end = summary.off_hours_last;
        finding.event_count = summary.off_hours_events;
        finding.details = "off_hours_events=" + to_string(summary.off_hours_events) +
                          "; threshold=" +
                          to_string(config_.non_working_threshold) +
                          "; work_hours=" + clock_text(config_.work_start_minute) +
                          "-" + clock_text(config_.work_end_minute) +
                          " UTC; work_days=" + work_days_text(config_.work_days);
        add_finding(move(finding));
    }
}

AnalysisResult Analyzer::finalize() {
    AnalysisResult result;
    result.config = config_;
    result.records_read = records_read_;
    result.valid_records = valid_records_;
    result.malformed_records = malformed_records_;
    result.blank_lines = blank_lines_;
    result.unknown_severity_records = unknown_severity_records_;
    result.unknown_event_type_records = unknown_event_type_records_;
    result.unique_source_ips = static_cast<uint64_t>(ip_stats_.size());
    result.severity_counts = severity_counts_;
    result.event_type_counts = event_type_counts_;
    result.malformed_samples = malformed_samples_;

    vector<IpSummary> summaries;
    summaries.reserve(ip_stats_.size());
    for (const auto& entry : ip_stats_) {
        const string& ip = entry.first;
        const IpStats& stats = entry.second;

        IpSummary summary;
        summary.ip = ip;
        summary.events = stats.events;
        summary.failed_logins = stats.failed_logins;
        summary.access_denied = stats.access_denied;
        summary.restricted_attempts = stats.restricted_attempts;
        summary.first_seen = stats.first_seen;
        summary.last_seen = stats.last_seen;

        uint64_t off_hours = 0;
        int64_t off_first = 0;
        int64_t off_last = 0;
        for (int64_t timestamp : stats.all_timestamps) {
            if (!is_working_time(timestamp)) {
                if (off_hours == 0) {
                    off_first = timestamp;
                    off_last = timestamp;
                } else {
                    off_first = min(off_first, timestamp);
                    off_last = max(off_last, timestamp);
                }
                ++off_hours;
            }
        }
        summary.off_hours_events = off_hours;
        summary.off_hours_first = off_first;
        summary.off_hours_last = off_last;
        summaries.push_back(move(summary));
    }

    sort(summaries.begin(), summaries.end(),
         [](const IpSummary& left, const IpSummary& right) {
             if (left.events != right.events) {
                 return left.events > right.events;
             }
             return left.ip < right.ip;
         });
    result.ip_summaries = summaries;

    detect_failed_logins();
    detect_high_event_rate();
    detect_error_spike();
    detect_restricted_resources();
    detect_non_working_hours(summaries);

    sort(findings_.begin(), findings_.end(),
         [](const AnomalyFinding& left, const AnomalyFinding& right) {
             if (left.rule != right.rule) {
                 return rule_index(left.rule) < rule_index(right.rule);
             }
             if (left.source_ip != right.source_ip) {
                 return left.source_ip < right.source_ip;
             }
             if (left.resource != right.resource) {
                 return left.resource < right.resource;
             }
             if (left.window_start != right.window_start) {
                 return left.window_start < right.window_start;
             }
             return left.event_count < right.event_count;
         });

    result.findings = findings_;
    result.findings_by_rule = findings_by_rule_;
    for (const AnomalyFinding& finding : findings_) {
        result.rule_matched_events += finding.event_count;
    }
    return result;
}

}
