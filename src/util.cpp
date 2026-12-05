// Small, dependency-free helpers used by the parsers, analyzer and reports.
// This file deliberately contains no OpenMP or MPI code so that every future
// implementation can share the same normalisation behaviour.

#include "log_analyzer/types.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>
#include <sstream>

namespace loganalyzer {
namespace {

bool read_digits(const std::string& text, std::size_t& pos, std::size_t count, int& value) {
    if (pos + count > text.size()) {
        return false;
    }
    int result = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const char c = text[pos + i];
        if (c < '0' || c > '9') {
            return false;
        }
        result = result * 10 + (c - '0');
    }
    pos += count;
    value = result;
    return true;
}

bool read_var_digits(const std::string& text, std::size_t& pos, std::size_t max_count, int& value) {
    const std::size_t start = pos;
    int result = 0;
    while (pos < text.size() && pos - start < max_count &&
           text[pos] >= '0' && text[pos] <= '9') {
        result = result * 10 + (text[pos] - '0');
        ++pos;
    }
    if (pos == start) {
        return false;
    }
    value = result;
    return true;
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

bool has_any(const std::string& text, std::initializer_list<const char*> needles) {
    for (const char* needle : needles) {
        if (text.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool month_number(const std::string& month, unsigned& number) {
    static const char* names[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                  "jul", "aug", "sep", "oct", "nov", "dec"};
    const std::string lower = to_lower(trim(month));
    for (unsigned i = 0; i < 12; ++i) {
        if (lower == names[i]) {
            number = i + 1;
            return true;
        }
    }
    return false;
}

std::string strip_token_punctuation(std::string token) {
    while (!token.empty() && (token.front() == '"' || token.front() == '\'' ||
                              token.front() == '(' || token.front() == '[' ||
                              token.front() == '<' || token.front() == '{')) {
        token.erase(token.begin());
    }
    while (!token.empty() && (token.back() == '"' || token.back() == '\'' ||
                              token.back() == ')' || token.back() == ']' ||
                              token.back() == '>' || token.back() == '}' ||
                              token.back() == ',' || token.back() == ';' ||
                              token.back() == '.')) {
        token.pop_back();
    }
    return token;
}

}  // namespace

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

std::string trim(const std::string& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && is_space(text[begin])) {
        ++begin;
    }
    while (end > begin && is_space(text[end - 1])) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::string to_lower(std::string text) {
    for (char& c : text) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return text;
}

bool starts_with(const std::string& text, const std::string& prefix) {
    return text.size() >= prefix.size() &&
           text.compare(0, prefix.size(), prefix) == 0;
}

bool contains(const std::string& text, const std::string& needle) {
    return text.find(needle) != std::string::npos;
}

// ---------------------------------------------------------------------------
// Calendar
// ---------------------------------------------------------------------------

std::int64_t floor_div(std::int64_t value, std::int64_t divisor) {
    std::int64_t quotient = value / divisor;
    const std::int64_t remainder = value % divisor;
    if (remainder != 0 && ((remainder < 0) != (divisor < 0))) {
        --quotient;
    }
    return quotient;
}

std::int64_t days_from_civil(int year, unsigned month, unsigned day) {
    year -= month <= 2;
    const int era = (year >= 0 ? year : year - 399) / 400;
    const unsigned year_of_era = static_cast<unsigned>(year - era * 400);
    const unsigned adjusted_month = month > 2u ? month - 3u : month + 9u;
    const unsigned day_of_year =
        (153u * adjusted_month + 2u) / 5u + day - 1u;
    const unsigned day_of_era =
        year_of_era * 365u + year_of_era / 4u - year_of_era / 100u + day_of_year;
    return static_cast<std::int64_t>(era) * 146097 + static_cast<std::int64_t>(day_of_era) -
           719468;
}

void civil_from_days(std::int64_t days, int& year, unsigned& month, unsigned& day) {
    days += 719468;
    const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const unsigned day_of_era = static_cast<unsigned>(days - era * 146097);
    const unsigned year_of_era =
        (day_of_era - day_of_era / 1460u + day_of_era / 36524u -
         day_of_era / 146096u) / 365u;
    year = static_cast<int>(year_of_era) + static_cast<int>(era) * 400;
    const unsigned day_of_year =
        day_of_era - (365u * year_of_era + year_of_era / 4u - year_of_era / 100u);
    const unsigned month_prime = (5u * day_of_year + 2u) / 153u;
    day = day_of_year - (153u * month_prime + 2u) / 5u + 1u;
    month = month_prime < 10u ? month_prime + 3u : month_prime - 9u;
    year += (month <= 2u);
}

int current_utc_year() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    return tm.tm_year + 1900;
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

bool parse_timestamp(const std::string& input, int /*reference_year*/, Timestamp& out) {
    const std::string text = trim(input);
    if (text.empty()) {
        return false;
    }

    // Explicit Unix epoch, either "@1700000000" or a plain 10/13 digit value.
    if (text.front() == '@') {
        char* end = nullptr;
        const long long value = std::strtoll(text.c_str() + 1, &end, 10);
        if (end == nullptr || *end != '\0') {
            return false;
        }
        out.epoch_seconds = static_cast<std::int64_t>(value);
        out.valid = true;
        return true;
    }

    bool all_digits = true;
    for (char c : text) {
        if (c < '0' || c > '9') {
            all_digits = false;
            break;
        }
    }
    if (all_digits && (text.size() == 10 || text.size() == 13)) {
        const long long value = std::strtoll(text.c_str(), nullptr, 10);
        out.epoch_seconds = static_cast<std::int64_t>(text.size() == 13 ? value / 1000 : value);
        out.valid = true;
        return true;
    }

    std::size_t pos = 0;
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    if (!read_digits(text, pos, 4, year)) {
        return false;
    }
    if (pos >= text.size() || (text[pos] != '-' && text[pos] != '/')) {
        return false;
    }
    const char date_separator = text[pos++];
    if (!read_var_digits(text, pos, 2, month)) {
        return false;
    }
    if (pos >= text.size() || text[pos] != date_separator) {
        return false;
    }
    ++pos;
    if (!read_var_digits(text, pos, 2, day)) {
        return false;
    }

    if (pos < text.size() && (text[pos] == 'T' || text[pos] == 't' || text[pos] == ' ')) {
        ++pos;
        if (!read_var_digits(text, pos, 2, hour)) {
            return false;
        }
        if (pos >= text.size() || text[pos] != ':') {
            return false;
        }
        ++pos;
        if (!read_var_digits(text, pos, 2, minute)) {
            return false;
        }
        if (pos < text.size() && text[pos] == ':') {
            ++pos;
            if (!read_var_digits(text, pos, 2, second)) {
                return false;
            }
        }
        // Fractional seconds are accepted and intentionally truncated.
        if (pos < text.size() && (text[pos] == '.' || text[pos] == ',')) {
            ++pos;
            while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
                ++pos;
            }
        }
    }

    int offset_seconds = 0;
    if (pos < text.size()) {
        if (text[pos] == 'Z' || text[pos] == 'z') {
            ++pos;
        } else if (text[pos] == '+' || text[pos] == '-') {
            const int sign = text[pos] == '+' ? 1 : -1;
            ++pos;
            int offset_hour = 0;
            int offset_minute = 0;
            if (!read_digits(text, pos, 2, offset_hour)) {
                return false;
            }
            if (pos < text.size() && text[pos] == ':') {
                ++pos;
            }
            if (pos < text.size()) {
                if (!read_digits(text, pos, 2, offset_minute)) {
                    return false;
                }
            }
            if (offset_hour > 23 || offset_minute > 59) {
                return false;
            }
            offset_seconds = sign * (offset_hour * 3600 + offset_minute * 60);
        } else if (text[pos] == ' ') {
            const std::string suffix = to_lower(trim(text.substr(pos)));
            if (suffix != "utc" && suffix != "gmt") {
                return false;
            }
            pos = text.size();
        } else {
            return false;
        }
    }
    if (pos != text.size()) {
        return false;
    }

    if (month < 1 || month > 12 || day < 1 || day > 31 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 ||
        second < 0 || second > 60) {
        return false;
    }

    const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month),
                                              static_cast<unsigned>(day));
    int check_year = 0;
    unsigned check_month = 0;
    unsigned check_day = 0;
    civil_from_days(days, check_year, check_month, check_day);
    if (check_year != year || check_month != static_cast<unsigned>(month) ||
        check_day != static_cast<unsigned>(day)) {
        return false;
    }

    out.epoch_seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    out.valid = true;
    return true;
}

bool parse_rfc3164_timestamp(const std::string& month,
                             const std::string& day,
                             const std::string& clock,
                             int reference_year,
                             Timestamp& out) {
    unsigned month_number_value = 0;
    if (!month_number(month, month_number_value)) {
        return false;
    }

    std::size_t pos = 0;
    int day_value = 0;
    if (!read_var_digits(day, pos, 2, day_value) || pos != day.size()) {
        return false;
    }

    pos = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (!read_digits(clock, pos, 2, hour) || pos >= clock.size() || clock[pos] != ':') {
        return false;
    }
    ++pos;
    if (!read_digits(clock, pos, 2, minute) || pos >= clock.size() || clock[pos] != ':') {
        return false;
    }
    ++pos;
    if (!read_digits(clock, pos, 2, second) || pos != clock.size()) {
        return false;
    }

    if (day_value < 1 || day_value > 31 || hour > 23 || minute > 59 || second > 60) {
        return false;
    }

    const int year = reference_year > 0 ? reference_year : current_utc_year();
    const std::int64_t days = days_from_civil(year, month_number_value,
                                              static_cast<unsigned>(day_value));
    int check_year = 0;
    unsigned check_month = 0;
    unsigned check_day = 0;
    civil_from_days(days, check_year, check_month, check_day);
    if (check_year != year || check_month != month_number_value ||
        check_day != static_cast<unsigned>(day_value)) {
        return false;
    }

    out.epoch_seconds = days * 86400 + hour * 3600 + minute * 60 + second;
    out.valid = true;
    return true;
}

std::string format_timestamp_utc(std::int64_t epoch_seconds) {
    const std::int64_t days = floor_div(epoch_seconds, 86400);
    const std::int64_t seconds_of_day = epoch_seconds - days * 86400;
    int year = 0;
    unsigned month = 0;
    unsigned day = 0;
    civil_from_days(days, year, month, day);

    const int hour = static_cast<int>(seconds_of_day / 3600);
    const int minute = static_cast<int>((seconds_of_day % 3600) / 60);
    const int second = static_cast<int>(seconds_of_day % 60);

    char buffer[40];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02u-%02uT%02d:%02d:%02dZ",
                  year, month, day, hour, minute, second);
    return std::string(buffer);
}

// ---------------------------------------------------------------------------
// Network helpers
// ---------------------------------------------------------------------------

bool parse_ip_address(const std::string& input, std::string& normalized) {
    std::string text = trim(input);
    if (text.size() >= 2 && text.front() == '[' && text.back() == ']') {
        text = text.substr(1, text.size() - 2);
    }
    if (text.empty()) {
        return false;
    }

    in_addr address4{};
    if (inet_pton(AF_INET, text.c_str(), &address4) == 1) {
        char buffer[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &address4, buffer, sizeof(buffer)) != nullptr) {
            normalized = buffer;
            return true;
        }
    }

    in6_addr address6{};
    if (inet_pton(AF_INET6, text.c_str(), &address6) == 1) {
        char buffer[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &address6, buffer, sizeof(buffer)) != nullptr) {
            normalized = buffer;
            return true;
        }
    }
    return false;
}

std::string extract_ip_from_text(const std::string& text) {
    std::string candidate;
    auto try_candidate = [&](const std::string& value) -> std::string {
        std::string normalized;
        if (parse_ip_address(value, normalized)) {
            return normalized;
        }
        // Accept IPv4:port in messages such as "from 10.0.0.1:22".
        const std::size_t colon = value.rfind(':');
        if (colon != std::string::npos && value.find('.') != std::string::npos &&
            value.find(':') == colon) {
            if (parse_ip_address(value.substr(0, colon), normalized)) {
                return normalized;
            }
        }
        return {};
    };

    for (char c : text) {
        const bool candidate_char =
            (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F') || c == '.' || c == ':';
        if (candidate_char) {
            candidate.push_back(c);
            continue;
        }
        if (!candidate.empty()) {
            std::string found = try_candidate(candidate);
            if (!found.empty()) {
                return found;
            }
            candidate.clear();
        }
    }
    if (!candidate.empty()) {
        std::string found = try_candidate(candidate);
        if (!found.empty()) {
            return found;
        }
    }
    return {};
}

std::string extract_resource_from_text(const std::string& text) {
    const std::string lower = to_lower(text);
    static const char* keys[] = {"resource=", "path=", "url=", "file=", "target="};
    for (const char* key : keys) {
        const std::size_t key_pos = lower.find(key);
        if (key_pos == std::string::npos) {
            continue;
        }
        std::size_t pos = key_pos + std::string(key).size();
        while (pos < text.size() && is_space(text[pos])) {
            ++pos;
        }
        if (pos >= text.size()) {
            return {};
        }
        if (text[pos] == '"' || text[pos] == '\'') {
            const char quote = text[pos++];
            const std::size_t end = text.find(quote, pos);
            if (end != std::string::npos) {
                return text.substr(pos, end - pos);
            }
        }
        const std::size_t start = pos;
        while (pos < text.size() && !is_space(text[pos]) && text[pos] != ',' &&
               text[pos] != ';') {
            ++pos;
        }
        if (pos > start) {
            return text.substr(start, pos - start);
        }
    }

    // Fallback: a path-looking token, e.g. "denied access to /admin".
    std::size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() && is_space(text[pos])) {
            ++pos;
        }
        const std::size_t start = pos;
        while (pos < text.size() && !is_space(text[pos])) {
            ++pos;
        }
        std::string token = strip_token_punctuation(text.substr(start, pos - start));
        if (token.size() > 1 && token.front() == '/') {
            return token;
        }
    }
    return {};
}

std::string extract_user_from_text(const std::string& text) {
    const std::string lower = to_lower(text);
    static const char* keys[] = {"user=", "username=", "for invalid user ", "for user "};
    for (const char* key : keys) {
        const std::size_t key_pos = lower.find(key);
        if (key_pos == std::string::npos) {
            continue;
        }
        std::size_t pos = key_pos + std::string(key).size();
        while (pos < text.size() && is_space(text[pos])) {
            ++pos;
        }
        const std::size_t start = pos;
        while (pos < text.size() && !is_space(text[pos]) && text[pos] != ',' &&
               text[pos] != ';' && text[pos] != ')') {
            ++pos;
        }
        if (pos > start) {
            return text.substr(start, pos - start);
        }
    }
    return {};
}

// ---------------------------------------------------------------------------
// Severity and event classification
// ---------------------------------------------------------------------------

const char* severity_name(Severity severity) {
    switch (severity) {
        case Severity::Debug: return "DEBUG";
        case Severity::Info: return "INFO";
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
        case Severity::Critical: return "CRITICAL";
        case Severity::Unknown: return "UNKNOWN";
    }
    return "UNKNOWN";
}

std::size_t severity_index(Severity severity) {
    return static_cast<std::size_t>(severity);
}

Severity parse_severity(const std::string& input) {
    const std::string text = to_lower(trim(input));
    if (text == "debug" || text == "trace") return Severity::Debug;
    if (text == "info" || text == "informational" || text == "notice") return Severity::Info;
    if (text == "low" || text == "minor") return Severity::Low;
    if (text == "medium" || text == "moderate" || text == "warn" ||
        text == "warning") return Severity::Medium;
    if (text == "high" || text == "error" || text == "err") return Severity::High;
    if (text == "critical" || text == "crit" || text == "fatal" ||
        text == "alert" || text == "emergency" || text == "emerg") {
        return Severity::Critical;
    }
    return Severity::Unknown;
}

const char* event_type_name(EventType type) {
    switch (type) {
        case EventType::LoginSuccess: return "LOGIN_SUCCESS";
        case EventType::LoginFailure: return "LOGIN_FAILURE";
        case EventType::Logout: return "LOGOUT";
        case EventType::AccessAllowed: return "ACCESS_ALLOWED";
        case EventType::AccessDenied: return "ACCESS_DENIED";
        case EventType::FirewallAllow: return "FIREWALL_ALLOW";
        case EventType::FirewallDeny: return "FIREWALL_DENY";
        case EventType::FileAccess: return "FILE_ACCESS";
        case EventType::PrivilegeChange: return "PRIVILEGE_CHANGE";
        case EventType::Error: return "ERROR";
        case EventType::Warning: return "WARNING";
        case EventType::Info: return "INFO";
        case EventType::System: return "SYSTEM";
        case EventType::Other: return "OTHER";
    }
    return "OTHER";
}

bool is_failed_login(EventType type) {
    return type == EventType::LoginFailure;
}

bool is_error_event(EventType type, Severity severity) {
    // The error-spike rule is about error messages, not every high-severity
    // login failure.  An explicit ERROR event or a CRITICAL record qualifies.
    return type == EventType::Error || severity == Severity::Critical;
}

EventType classify_event(const std::string& raw_type,
                         const std::string& status,
                         const std::string& message) {
    const std::string type = to_lower(trim(raw_type));
    const std::string state = to_lower(trim(status));

    // Lower-casing the message is only needed when the event_type and status
    // fields do not already decide the category.  This matters for the large
    // CSV benchmarks, where most rows carry an explicit type and status.
    std::string lower_message_storage;
    bool lower_message_ready = false;
    auto lower_message = [&]() -> const std::string& {
        if (!lower_message_ready) {
            lower_message_storage = to_lower(message);
            lower_message_ready = true;
        }
        return lower_message_storage;
    };
    auto message_has_failure = [&]() -> bool {
        if (message.empty()) {
            return false;
        }
        const std::string& lower = lower_message();
        return has_any(lower, {"failed", "failure", "denied", "invalid",
                               "unauthorized", "forbidden", "rejected"});
    };

    bool failure =
        has_any(type, {"fail", "denied", "deny", "invalid", "error", "reject",
                       "block", "unauthor", "forbidden"}) ||
        has_any(state, {"fail", "denied", "deny", "invalid", "error", "reject",
                        "block", "unauthor", "forbidden"});

    if (contains(type, "logout") || contains(type, "signout")) {
        return EventType::Logout;
    }
    if (type.empty()) {
        const std::string& text = lower_message();
        if (contains(text, "logout") || contains(text, "session closed")) {
            return EventType::Logout;
        }
    }
    if (contains(type, "login") || contains(type, "auth") ||
        contains(type, "signin") || contains(type, "logon")) {
        if (!failure && state.empty() && message_has_failure()) {
            failure = true;
        }
        return failure ? EventType::LoginFailure : EventType::LoginSuccess;
    }
    if (contains(type, "firewall") || contains(type, "iptables") ||
        contains(type, "netfilter") || type == "fw") {
        if (!failure && state.empty() && message_has_failure()) {
            failure = true;
        }
        return failure ? EventType::FirewallDeny : EventType::FirewallAllow;
    }
    if (contains(type, "file") || contains(type, "read") ||
        contains(type, "write") || contains(type, "open") ||
        contains(type, "upload") || contains(type, "download")) {
        return EventType::FileAccess;
    }
    if (contains(type, "access") || contains(type, "authoriz") ||
        contains(type, "authoris") || contains(type, "permission")) {
        if (!failure && state.empty() && message_has_failure()) {
            failure = true;
        }
        return failure ? EventType::AccessDenied : EventType::AccessAllowed;
    }
    if (contains(type, "priv") || contains(type, "sudo") ||
        contains(type, "role") || contains(type, "elevat")) {
        return EventType::PrivilegeChange;
    }
    if (contains(type, "error") || contains(type, "exception") ||
        contains(type, "crash")) {
        return EventType::Error;
    }
    if (contains(type, "warn")) {
        return EventType::Warning;
    }
    if (contains(type, "system") || contains(type, "service") ||
        contains(type, "daemon") || contains(type, "kernel")) {
        return EventType::System;
    }
    if (contains(type, "info") || contains(type, "audit") ||
        type == "event" || type == "events") {
        return EventType::Info;
    }

    // No useful event_type field: infer from the message text.
    if (message.empty()) {
        return EventType::Other;
    }
    const std::string& text = lower_message();
    if (contains(text, "failed password") || contains(text, "failed login") ||
        contains(text, "login failed") || contains(text, "authentication failure") ||
        contains(text, "auth failure") || contains(text, "invalid user")) {
        return EventType::LoginFailure;
    }
    if (contains(text, "accepted password") || contains(text, "login success") ||
        contains(text, "session opened")) {
        return EventType::LoginSuccess;
    }
    if (contains(text, "access denied") || contains(text, "permission denied") ||
        contains(text, "unauthorized") || contains(text, "forbidden") ||
        contains(text, "not authorized")) {
        return EventType::AccessDenied;
    }
    if (contains(text, "firewall deny") || contains(text, "dropped") ||
        contains(text, "blocked")) {
        return EventType::FirewallDeny;
    }
    if (contains(text, "file") || contains(text, "read") ||
        contains(text, "write") || contains(text, "open")) {
        return EventType::FileAccess;
    }
    if (contains(text, "privilege") || contains(text, "sudo")) {
        return EventType::PrivilegeChange;
    }
    if (contains(text, "error") || contains(text, "exception") ||
        contains(text, "fatal") || contains(text, "critical")) {
        return EventType::Error;
    }
    if (contains(text, "warning") || contains(text, "warn")) {
        return EventType::Warning;
    }
    if (contains(text, "systemd") || contains(text, "kernel") ||
        contains(text, "service")) {
        return EventType::System;
    }
    if (contains(text, "audit") || contains(text, "info")) {
        return EventType::Info;
    }
    return EventType::Other;
}

const char* rule_name(RuleId rule) {
    switch (rule) {
        case RuleId::FailedLogins: return "REPEATED_FAILED_LOGINS";
        case RuleId::HighEventRate: return "HIGH_EVENT_RATE";
        case RuleId::ErrorSpike: return "ERROR_SPIKE";
        case RuleId::RestrictedResource: return "RESTRICTED_RESOURCE_ATTEMPTS";
        case RuleId::NonWorkingHours: return "NON_WORKING_HOURS_ACTIVITY";
    }
    return "UNKNOWN_RULE";
}

std::size_t rule_index(RuleId rule) {
    return static_cast<std::size_t>(rule);
}

}  // namespace loganalyzer
