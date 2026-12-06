#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace loganalyzer {

using namespace std;

enum class Severity : uint8_t {
    Debug = 0,
    Info,
    Low,
    Medium,
    High,
    Critical,
    Unknown
};

constexpr size_t kSeverityCount = 7;

const char* severity_name(Severity severity);
Severity parse_severity(const string& text);
size_t severity_index(Severity severity);

enum class EventType : uint8_t {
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

constexpr size_t kEventTypeCount = 14;

const char* event_type_name(EventType type);
EventType classify_event(const string& raw_type,
                         const string& status,
                         const string& message);
bool is_failed_login(EventType type);
bool is_error_event(EventType type, Severity severity);

enum class RuleId : uint8_t {
    FailedLogins = 0,
    HighEventRate,
    ErrorSpike,
    RestrictedResource,
    NonWorkingHours
};

constexpr size_t kRuleCount = 5;

const char* rule_name(RuleId rule);
size_t rule_index(RuleId rule);

struct Timestamp {
    int64_t epoch_seconds = 0;
    bool valid = false;
};

struct LogRecord {
    Timestamp timestamp;
    string source_ip;
    EventType event_type = EventType::Other;
    Severity severity = Severity::Unknown;
    string user;
    string message;
    string resource;
    string status;
    uint64_t line_number = 0;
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
    string error;
};

struct MalformedSample {
    uint64_t line_number = 0;
    string reason;
};

struct AnomalyFinding {
    RuleId rule = RuleId::FailedLogins;
    string source_ip;
    string resource;
    int64_t window_start = 0;
    int64_t window_end = 0;
    uint64_t event_count = 0;
    string details;
};

struct IpSummary {
    string ip;
    uint64_t events = 0;
    uint64_t failed_logins = 0;
    uint64_t access_denied = 0;
    uint64_t restricted_attempts = 0;
    uint64_t off_hours_events = 0;
    int64_t first_seen = 0;
    int64_t last_seen = 0;
    int64_t off_hours_first = 0;
    int64_t off_hours_last = 0;
};

string trim(const string& text);
string to_lower(string text);
bool starts_with(const string& text, const string& prefix);
bool contains(const string& text, const string& needle);

// Timestamp helpers.  All timestamps are normalised to UTC seconds since the
// Unix epoch.  Fractional seconds are accepted but truncated to whole seconds.
bool parse_timestamp(const string& text, int reference_year, Timestamp& out);
bool parse_rfc3164_timestamp(const string& month,
                             const string& day,
                             const string& clock,
                             int reference_year,
                             Timestamp& out);
string format_timestamp_utc(int64_t epoch_seconds);
int current_utc_year();

// Calendar helpers (Howard Hinnant's public-domain algorithms).
int64_t days_from_civil(int year, unsigned month, unsigned day);
void civil_from_days(int64_t days, int& year, unsigned& month, unsigned& day);
int64_t floor_div(int64_t value, int64_t divisor);

bool parse_ip_address(const string& text, string& normalized);
string extract_ip_from_text(const string& text);
string extract_resource_from_text(const string& text);
string extract_user_from_text(const string& text);

}
