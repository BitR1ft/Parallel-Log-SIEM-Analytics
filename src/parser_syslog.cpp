// Parser for a documented subset of syslog:
//   * RFC 5424: <PRI>1 TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA MSG
//   * RFC 3164: [<PRI>]Mmm dd HH:MM:SS HOST TAG: MSG
//
// The parser extracts the timestamp, a source IP when one is present, a
// severity, an event category and a resource path.  It never invents a missing
// timestamp or IP address.

#include "log_analyzer/parser.hpp"

#include <fstream>
#include <string>
#include <vector>

namespace loganalyzer {
namespace {

std::string shorten(const std::string& text, std::size_t limit = 80) {
    if (text.size() <= limit) {
        return text;
    }
    return text.substr(0, limit) + "...";
}

bool parse_priority(const std::string& text, int& priority, std::size_t& position) {
    if (text.empty() || text[0] != '<') {
        return false;
    }
    const std::size_t close = text.find('>');
    if (close == std::string::npos || close < 2 || close > 4) {
        return false;
    }
    int value = 0;
    for (std::size_t i = 1; i < close; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        value = value * 10 + (text[i] - '0');
    }
    if (value < 0 || value > 191) {
        return false;
    }
    priority = value;
    position = close + 1;
    return true;
}

Severity severity_from_priority(int priority) {
    switch (priority % 8) {
        case 0:  // Emergency
        case 1:  // Alert
        case 2:  // Critical
            return Severity::Critical;
        case 3:  // Error
            return Severity::High;
        case 4:  // Warning
            return Severity::Medium;
        case 5:  // Notice
        case 6:  // Informational
            return Severity::Info;
        case 7:  // Debug
            return Severity::Debug;
        default:
            return Severity::Unknown;
    }
}

Severity infer_severity(const std::string& message) {
    const std::string lower = to_lower(message);
    if (contains(lower, "critical") || contains(lower, "fatal") ||
        contains(lower, "emergency") || contains(lower, "alert")) {
        return Severity::Critical;
    }
    if (contains(lower, "error") || contains(lower, "failed") ||
        contains(lower, "failure") || contains(lower, "denied") ||
        contains(lower, "invalid") || contains(lower, "rejected")) {
        return Severity::High;
    }
    if (contains(lower, "warning") || contains(lower, "warn")) {
        return Severity::Medium;
    }
    if (contains(lower, "debug") || contains(lower, "trace")) {
        return Severity::Debug;
    }
    return Severity::Info;
}

bool next_token(const std::string& text, std::size_t& position, std::string& token) {
    while (position < text.size() && text[position] == ' ') {
        ++position;
    }
    if (position >= text.size()) {
        return false;
    }
    const std::size_t start = position;
    while (position < text.size() && text[position] != ' ') {
        ++position;
    }
    token = text.substr(start, position - start);
    return true;
}

class SyslogParser final : public LogParser {
public:
    SyslogParser(std::string path, const AnalysisConfig& config)
        : path_(std::move(path)), config_(config) {}

    bool initialize(std::string& error) {
        input_.open(path_);
        if (!input_.is_open()) {
            error = "cannot open input file: " + path_;
            return false;
        }
        return true;
    }

    ParseResult next() override {
        if (terminal_error_) {
            ParseResult result;
            result.status = ParseStatus::Eof;
            return result;
        }
        std::string line;
        if (!std::getline(input_, line)) {
            ParseResult result;
            if (input_.bad()) {
                terminal_error_ = true;
                result.status = ParseStatus::Malformed;
                result.error = "I/O error while reading syslog input";
            } else {
                result.status = ParseStatus::Eof;
            }
            return result;
        }

        ++line_number_;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (trim(line).empty()) {
            ParseResult result;
            result.status = ParseStatus::Blank;
            return result;
        }

        return parse_line(trim(line), line_number_);
    }

    std::string format_name() const override {
        return "syslog";
    }

private:
    ParseResult parse_line(const std::string& input, std::uint64_t line_number) {
        ParseResult result;
        result.record.line_number = line_number;

        std::string text = input;
        int priority = -1;
        std::size_t position = 0;
        if (!text.empty() && text[0] == '<') {
            if (!parse_priority(text, priority, position)) {
                result.status = ParseStatus::Malformed;
                result.error = "invalid syslog priority";
                return result;
            }
            text = trim(text.substr(position));
            if (text.empty()) {
                result.status = ParseStatus::Malformed;
                result.error = "syslog record has no content after priority";
                return result;
            }
        }

        // RFC 5424 starts with version "1".  Require a following space.
        const std::size_t first_space = text.find(' ');
        const std::string version = first_space == std::string::npos
                                        ? text
                                        : text.substr(0, first_space);
        if (version == "1" && first_space != std::string::npos) {
            return parse_rfc5424(text, priority, result);
        }
        return parse_rfc3164(text, priority, result);
    }

    ParseResult parse_rfc5424(const std::string& text,
                              int priority,
                              ParseResult& result) {
        std::size_t position = 0;
        std::string token;

        if (!next_token(text, position, token) || token != "1") {
            result.status = ParseStatus::Malformed;
            result.error = "invalid RFC5424 version";
            return result;
        }

        std::string timestamp_text;
        std::string host;
        std::string app;
        std::string procid;
        std::string msgid;
        if (!next_token(text, position, timestamp_text) ||
            !next_token(text, position, host) ||
            !next_token(text, position, app) ||
            !next_token(text, position, procid) ||
            !next_token(text, position, msgid)) {
            result.status = ParseStatus::Malformed;
            result.error = "incomplete RFC5424 header";
            return result;
        }

        if (timestamp_text == "-") {
            result.status = ParseStatus::Malformed;
            result.error = "RFC5424 record has no timestamp";
            return result;
        }
        Timestamp timestamp;
        if (!parse_timestamp(timestamp_text, config_.reference_year, timestamp)) {
            result.status = ParseStatus::Malformed;
            result.error = "invalid RFC5424 timestamp '" + shorten(timestamp_text) + "'";
            return result;
        }

        while (position < text.size() && text[position] == ' ') {
            ++position;
        }
        if (position >= text.size()) {
            result.status = ParseStatus::Malformed;
            result.error = "RFC5424 record has no structured data or message";
            return result;
        }

        if (text[position] == '-') {
            ++position;
        } else if (text[position] == '[') {
            while (position < text.size() && text[position] == '[') {
                bool closed = false;
                ++position;
                while (position < text.size()) {
                    if (text[position] == '\\' && position + 1 < text.size()) {
                        position += 2;
                    } else if (text[position] == ']') {
                        ++position;
                        closed = true;
                        break;
                    } else {
                        ++position;
                    }
                }
                if (!closed) {
                    result.status = ParseStatus::Malformed;
                    result.error = "unterminated RFC5424 structured data";
                    return result;
                }
                while (position < text.size() && text[position] == ' ') {
                    ++position;
                }
            }
        } else {
            result.status = ParseStatus::Malformed;
            result.error = "invalid RFC5424 structured data";
            return result;
        }

        while (position < text.size() && text[position] == ' ') {
            ++position;
        }
        const std::string message = position < text.size() ? text.substr(position) : "";

        result.record.timestamp = timestamp;
        result.record.source_ip = host == "-" ? extract_ip_from_text(message)
                                              : normalized_host(host, message);
        result.record.severity = priority >= 0 ? severity_from_priority(priority)
                                               : infer_severity(message);
        result.record.event_type = classify_event("", "", message);
        result.record.message = message;
        result.record.resource = extract_resource_from_text(message);
        result.record.user = extract_user_from_text(message);
        result.record.status = failure_word(message) ? "failure" : "";
        result.status = ParseStatus::Ok;
        return result;
    }

    ParseResult parse_rfc3164(const std::string& text,
                              int priority,
                              ParseResult& result) {
        std::size_t position = 0;
        std::string month;
        std::string day;
        std::string clock;
        std::string host;
        if (!next_token(text, position, month) ||
            !next_token(text, position, day) ||
            !next_token(text, position, clock) ||
            !next_token(text, position, host)) {
            result.status = ParseStatus::Malformed;
            result.error = "incomplete RFC3164 header";
            return result;
        }

        Timestamp timestamp;
        if (!parse_rfc3164_timestamp(month, day, clock, config_.reference_year, timestamp)) {
            result.status = ParseStatus::Malformed;
            result.error = "invalid RFC3164 timestamp";
            return result;
        }

        while (position < text.size() && text[position] == ' ') {
            ++position;
        }
        const std::string message = position < text.size() ? text.substr(position) : "";

        result.record.timestamp = timestamp;
        result.record.source_ip = normalized_host(host, message);
        result.record.severity = priority >= 0 ? severity_from_priority(priority)
                                               : infer_severity(message);
        result.record.event_type = classify_event("", "", message);
        result.record.message = message;
        result.record.resource = extract_resource_from_text(message);
        result.record.user = extract_user_from_text(message);
        result.record.status = failure_word(message) ? "failure" : "";
        result.status = ParseStatus::Ok;
        return result;
    }

    static std::string normalized_host(const std::string& host, const std::string& message) {
        std::string normalized;
        if (host != "-" && parse_ip_address(host, normalized)) {
            return normalized;
        }
        return extract_ip_from_text(message);
    }

    static bool failure_word(const std::string& message) {
        const std::string lower = to_lower(message);
        return contains(lower, "fail") || contains(lower, "denied") ||
               contains(lower, "invalid") || contains(lower, "reject");
    }

    std::string path_;
    AnalysisConfig config_;
    std::ifstream input_;
    std::uint64_t line_number_ = 0;
    bool terminal_error_ = false;
};

}  // namespace

std::unique_ptr<LogParser> create_syslog_parser(const std::string& path,
                                                const AnalysisConfig& config,
                                                std::string& error) {
    auto parser = std::make_unique<SyslogParser>(path, config);
    if (!parser->initialize(error)) {
        return nullptr;
    }
    return parser;
}

}  // namespace loganalyzer
