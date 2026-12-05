// Sequential statistics and rule evaluation.  The analyzer is intentionally
// independent of the input format: parsers produce LogRecord objects and this
// class performs all counting and detection.

#include "log_analyzer/analyzer.hpp"

#include <algorithm>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace loganalyzer {
namespace {

template <typename Callback>
void for_each_burst(std::vector<std::int64_t>& timestamps,
                    std::uint64_t threshold,
                    std::int64_t window_seconds,
                    Callback callback) {
    if (timestamps.empty() ||
        static_cast<std::uint64_t>(timestamps.size()) <= threshold) {
        return;
    }

    std::sort(timestamps.begin(), timestamps.end());
    const std::size_t count = timestamps.size();
    std::size_t burst_start = 0;

    while (burst_start < count) {
        std::size_t burst_end = burst_start;
        while (burst_end + 1 < count &&
               timestamps[burst_end + 1] - timestamps[burst_end] <= window_seconds) {
            ++burst_end;
        }

        // Maximum number of events inside any window of this burst.
        std::size_t left = burst_start;
        std::uint64_t best_count = 0;
        std::size_t best_left = burst_start;
        std::size_t best_right = burst_start;
        for (std::size_t right = burst_start; right <= burst_end; ++right) {
            while (timestamps[right] - timestamps[left] > window_seconds) {
                ++left;
            }
            const std::uint64_t current =
                static_cast<std::uint64_t>(right - left + 1);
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

std::string fixed_double(double value, int precision) {
    std::ostringstream stream;
    stream << std::fixed << std::setprecision(precision) << value;
    return stream.str();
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

}  // namespace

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
                malformed_samples_.push_back(std::move(sample));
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
    ++event_type_counts_[static_cast<std::size_t>(record.event_type)];

    if (record.severity == Severity::Unknown) {
        ++unknown_severity_records_;
    }
    if (record.event_type == EventType::Other) {
        ++unknown_event_type_records_;
    }

    const std::int64_t timestamp = record.timestamp.epoch_seconds;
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
        stats.first_seen = std::min(stats.first_seen, timestamp);
        stats.last_seen = std::max(stats.last_seen, timestamp);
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

    if (const std::string* prefix = matching_restricted_prefix(record.resource)) {
        ++stats.restricted_attempts;
        stats.restricted_timestamps[*prefix].push_back(timestamp);
    }
}

const std::string* Analyzer::matching_restricted_prefix(const std::string& resource) const {
    if (resource.empty()) {
        return nullptr;
    }
    for (const std::string& prefix : config_.restricted_prefixes) {
        if (!prefix.empty() && starts_with(resource, prefix)) {
            return &prefix;
        }
    }
    return nullptr;
}

bool Analyzer::is_working_time(std::int64_t epoch_seconds) const {
    const std::int64_t day = floor_div(epoch_seconds, 86400);
    const std::int64_t seconds_of_day = epoch_seconds - day * 86400;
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
    findings_.push_back(std::move(finding));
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
            [&](std::uint64_t count, std::int64_t start, std::int64_t end) {
                AnomalyFinding finding;
                finding.rule = RuleId::FailedLogins;
                finding.source_ip = entry.first;
                finding.window_start = start;
                finding.window_end = end;
                finding.event_count = count;
                finding.details = "failed_logins=" + std::to_string(count) +
                                  "; threshold=" +
                                  std::to_string(config_.failed_login_threshold) +
                                  "; window_seconds=" +
                                  std::to_string(config_.failed_login_window_seconds);
                add_finding(std::move(finding));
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
            [&](std::uint64_t count, std::int64_t start, std::int64_t end) {
                AnomalyFinding finding;
                finding.rule = RuleId::HighEventRate;
                finding.source_ip = entry.first;
                finding.window_start = start;
                finding.window_end = end;
                finding.event_count = count;
                finding.details = "events=" + std::to_string(count) +
                                  "; threshold=" +
                                  std::to_string(config_.high_event_threshold) +
                                  "; window_seconds=" +
                                  std::to_string(config_.high_event_window_seconds);
                add_finding(std::move(finding));
            });
    }
}

void Analyzer::detect_error_spike() {
    if (!config_.enable_error_spike || error_buckets_.empty()) {
        return;
    }

    const int baseline_minutes = config_.error_baseline_minutes;
    for (const auto& entry : error_buckets_) {
        const std::int64_t minute = entry.first;
        const std::uint64_t count = entry.second;
        if (count < config_.error_min_count) {
            continue;
        }

        std::uint64_t baseline_sum = 0;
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
        finding.details = "errors_in_minute=" + std::to_string(count) +
                          "; baseline_avg=" + fixed_double(baseline, 2) +
                          "; baseline_minutes=" + std::to_string(baseline_minutes) +
                          "; multiplier=" + fixed_double(config_.error_multiplier, 2);
        add_finding(std::move(finding));
    }
}

void Analyzer::detect_restricted_resources() {
    if (!config_.enable_restricted || config_.restricted_prefixes.empty()) {
        return;
    }
    for (auto& entry : ip_stats_) {
        for (auto& restricted : entry.second.restricted_timestamps) {
            const std::string& prefix = restricted.first;
            for_each_burst(
                restricted.second,
                config_.restricted_threshold,
                config_.restricted_window_seconds,
                [&](std::uint64_t count, std::int64_t start, std::int64_t end) {
                    AnomalyFinding finding;
                    finding.rule = RuleId::RestrictedResource;
                    finding.source_ip = entry.first;
                    finding.resource = prefix;
                    finding.window_start = start;
                    finding.window_end = end;
                    finding.event_count = count;
                    finding.details = "restricted_attempts=" + std::to_string(count) +
                                      "; threshold=" +
                                      std::to_string(config_.restricted_threshold) +
                                      "; window_seconds=" +
                                      std::to_string(config_.restricted_window_seconds);
                    add_finding(std::move(finding));
                });
        }
    }
}

void Analyzer::detect_non_working_hours(const std::vector<IpSummary>& summaries) {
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
        finding.details = "off_hours_events=" + std::to_string(summary.off_hours_events) +
                          "; threshold=" +
                          std::to_string(config_.non_working_threshold) +
                          "; work_hours=" + clock_text(config_.work_start_minute) +
                          "-" + clock_text(config_.work_end_minute) +
                          " UTC; work_days=" + work_days_text(config_.work_days);
        add_finding(std::move(finding));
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
    result.unique_source_ips = static_cast<std::uint64_t>(ip_stats_.size());
    result.severity_counts = severity_counts_;
    result.event_type_counts = event_type_counts_;
    result.malformed_samples = malformed_samples_;

    std::vector<IpSummary> summaries;
    summaries.reserve(ip_stats_.size());
    for (const auto& entry : ip_stats_) {
        const std::string& ip = entry.first;
        const IpStats& stats = entry.second;

        IpSummary summary;
        summary.ip = ip;
        summary.events = stats.events;
        summary.failed_logins = stats.failed_logins;
        summary.access_denied = stats.access_denied;
        summary.restricted_attempts = stats.restricted_attempts;
        summary.first_seen = stats.first_seen;
        summary.last_seen = stats.last_seen;

        std::uint64_t off_hours = 0;
        std::int64_t off_first = 0;
        std::int64_t off_last = 0;
        for (std::int64_t timestamp : stats.all_timestamps) {
            if (!is_working_time(timestamp)) {
                if (off_hours == 0) {
                    off_first = timestamp;
                    off_last = timestamp;
                } else {
                    off_first = std::min(off_first, timestamp);
                    off_last = std::max(off_last, timestamp);
                }
                ++off_hours;
            }
        }
        summary.off_hours_events = off_hours;
        summary.off_hours_first = off_first;
        summary.off_hours_last = off_last;
        summaries.push_back(std::move(summary));
    }

    std::sort(summaries.begin(), summaries.end(),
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

    std::sort(findings_.begin(), findings_.end(),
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

}  // namespace loganalyzer
