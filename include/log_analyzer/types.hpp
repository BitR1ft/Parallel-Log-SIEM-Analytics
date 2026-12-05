// Core types shared by the sequential baseline and the future parallel
// implementations.  Keeping these definitions in one place means the OpenMP,
// MPI and hybrid versions can reuse exactly the same parser and rules.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace loganalyzer {

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

enum class Severity : std::uint8_t {
    Debug = 0,
    Info,
    Low,
    Medium,
    High,
    Critical,
    Unknown
};

constexpr std::size_t kSeverityCount = 7;

const char* severity_name(Severity severity);
Severity parse_severity(const std::string& text);
std::size_t severity_index(Severity severity);

// ---------------------------------------------------------------------------
// Event type
// ---------------------------------------------------------------------------

enum class EventType : std::uint8_t {
    LoginSuccess = 0,
    LoginFailure,
    Logout,
    AccessAllowed,
    AccessDenied,
    FirewallAllow,
    FirewallDeny,
    FileAccess,
    PrivilegeChange,
    Error,
    Warning,
    Info,
    System,
    Other
};

constexpr std::size_t kEventTypeCount = 14;

const char* event_type_name(EventType type);
EventType classify_event(const std::string& raw_type,
                         const std::string& status,
                         const std::string& message);
bool is_failed_login(EventType type);
bool is_error_event(EventType type, Severity severity);

// ---------------------------------------------------------------------------
// Detection rules
// ---------------------------------------------------------------------------

enum class RuleId : std::uint8_t {
    FailedLogins = 0,
    HighEventRate,
    ErrorSpike,
    RestrictedResource,
    NonWorkingHours
};

constexpr std::size_t kRuleCount = 5;

const char* rule_name(RuleId rule);
std::size_t rule_index(RuleId rule);

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

struct Timestamp {
    std::int64_t epoch_seconds = 0;
    bool valid = false;
};

struct LogRecord {
    Timestamp timestamp;
    std::string source_ip;
    EventType event_type = EventType::Other;
    Severity severity = Severity::Unknown;
    std::string user;
    std::string message;
    std::string resource;
    std::string status;
    std::uint64_t line_number = 0;
};

enum class ParseStatus {
    Ok,
    Malformed,
    Blank,
    Eof
};

struct ParseResult {
    ParseStatus status = ParseStatus::Eof;
    LogRecord record;
    std::string error;
};

struct MalformedSample {
    std::uint64_t line_number = 0;
    std::string reason;
};

struct AnomalyFinding {
    RuleId rule = RuleId::FailedLogins;
    std::string source_ip;
    std::string resource;
    std::int64_t window_start = 0;
    std::int64_t window_end = 0;
    std::uint64_t event_count = 0;
    std::string details;
};

struct IpSummary {
    std::string ip;
    std::uint64_t events = 0;
    std::uint64_t failed_logins = 0;
    std::uint64_t access_denied = 0;
    std::uint64_t restricted_attempts = 0;
    std::uint64_t off_hours_events = 0;
    std::int64_t first_seen = 0;
    std::int64_t last_seen = 0;
    std::int64_t off_hours_first = 0;
    std::int64_t off_hours_last = 0;
};

// ---------------------------------------------------------------------------
// Small utilities shared by parsers, analyzer and reports
// ---------------------------------------------------------------------------

std::string trim(const std::string& text);
std::string to_lower(std::string text);
bool starts_with(const std::string& text, const std::string& prefix);
bool contains(const std::string& text, const std::string& needle);

// Timestamp helpers.  All timestamps are normalised to UTC seconds since the
// Unix epoch.  Fractional seconds are accepted but truncated to whole seconds.
bool parse_timestamp(const std::string& text, int reference_year, Timestamp& out);
bool parse_rfc3164_timestamp(const std::string& month,
                             const std::string& day,
                             const std::string& clock,
                             int reference_year,
                             Timestamp& out);
std::string format_timestamp_utc(std::int64_t epoch_seconds);
int current_utc_year();

// Calendar helpers (Howard Hinnant's public-domain algorithms).
std::int64_t days_from_civil(int year, unsigned month, unsigned day);
void civil_from_days(std::int64_t days, int& year, unsigned& month, unsigned& day);
std::int64_t floor_div(std::int64_t value, std::int64_t divisor);

// Network helpers.
bool parse_ip_address(const std::string& text, std::string& normalized);
std::string extract_ip_from_text(const std::string& text);
std::string extract_resource_from_text(const std::string& text);
std::string extract_user_from_text(const std::string& text);

}  // namespace loganalyzer
