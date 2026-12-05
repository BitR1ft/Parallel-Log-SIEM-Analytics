// Streaming CSV parser.  It supports a header row (columns may be reordered),
// quoted fields, escaped quotes, commas inside quotes, and quoted fields that
// span physical lines.  The file is never loaded into memory as a whole.

#include "log_analyzer/parser.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <utility>
#include <vector>

namespace loganalyzer {
namespace {

std::string shorten(const std::string& text, std::size_t limit = 80) {
    if (text.size() <= limit) {
        return text;
    }
    return text.substr(0, limit) + "...";
}

std::string strip_bom(const std::string& text) {
    if (text.size() >= 3 &&
        static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        return text.substr(3);
    }
    return text;
}

std::string normalize_header(const std::string& text) {
    std::string value = to_lower(trim(text));
    value = strip_bom(value);
    std::replace(value.begin(), value.end(), '-', '_');
    return value;
}

bool matches_any(const std::string& value, std::initializer_list<const char*> aliases) {
    for (const char* alias : aliases) {
        if (value == alias) {
            return true;
        }
    }
    return false;
}

bool is_known_header(const std::string& value) {
    return matches_any(value, {"timestamp", "time", "event_time", "@timestamp", "ts",
                               "datetime", "date_time", "source_ip", "src_ip", "ip",
                               "source_address", "src", "client_ip", "remote_ip",
                               "address", "event_type", "event", "type", "action",
                               "event_name", "activity", "severity", "level", "sev",
                               "priority", "loglevel", "log_level", "user", "username",
                               "account", "user_name", "actor", "message", "msg",
                               "description", "detail", "details", "text", "resource",
                               "target", "object", "path", "url", "file", "endpoint",
                               "status", "result", "outcome", "disposition"});
}

bool looks_like_header(const std::vector<std::string>& fields) {
    if (fields.empty()) {
        return false;
    }
    std::size_t matches = 0;
    bool has_timestamp_header = false;
    for (const std::string& field : fields) {
        const std::string name = normalize_header(field);
        if (is_known_header(name)) {
            ++matches;
        }
        if (matches_any(name, {"timestamp", "time", "event_time", "@timestamp",
                               "ts", "datetime", "date_time"})) {
            has_timestamp_header = true;
        }
    }
    // A real header must identify a timestamp column and enough other
    // columns.  This avoids treating a data row containing values such as
    // "info" and "file" as a header.
    return has_timestamp_header && matches >= 3;
}

int find_column(const std::vector<std::string>& headers,
                std::initializer_list<const char*> aliases) {
    for (std::size_t i = 0; i < headers.size(); ++i) {
        const std::string name = normalize_header(headers[i]);
        if (matches_any(name, aliases)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool parse_csv_fields(const std::string& line,
                      std::vector<std::string>& fields,
                      std::string& error) {
    fields.clear();
    std::string field;
    bool in_quotes = false;
    bool after_quote = false;

    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < line.size() && line[i + 1] == '"') {
                    field.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                    after_quote = true;
                }
            } else {
                field.push_back(c);
            }
            continue;
        }

        if (after_quote) {
            if (c == ',') {
                fields.push_back(trim(field));
                field.clear();
                after_quote = false;
            } else if (c == ' ' || c == '\t') {
                // Ignore spaces between a closing quote and the delimiter.
            } else {
                error = "unexpected character after a closing quote";
                return false;
            }
            continue;
        }

        if (c == '"' && field.empty()) {
            in_quotes = true;
        } else if (c == ',') {
            fields.push_back(trim(field));
            field.clear();
        } else {
            field.push_back(c);
        }
    }

    if (in_quotes) {
        error = "unterminated quoted field";
        return false;
    }
    fields.push_back(trim(field));
    return true;
}

bool line_has_unclosed_quote(const std::string& text) {
    bool in_quotes = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '"') {
            continue;
        }
        if (in_quotes && i + 1 < text.size() && text[i + 1] == '"') {
            ++i;
        } else {
            in_quotes = !in_quotes;
        }
    }
    return in_quotes;
}

class CsvParser final : public LogParser {
public:
    CsvParser(std::string path, const AnalysisConfig& config)
        : path_(std::move(path)), config_(config) {}

    bool initialize(std::string& error) {
        input_.open(path_);
        if (!input_.is_open()) {
            error = "cannot open input file: " + path_;
            return false;
        }

        LogicalLine first = read_logical_line();
        while (first.status == LineStatus::Blank) {
            ++pending_blanks_;
            first = read_logical_line();
        }
        if (first.status == LineStatus::Eof) {
            eof_ = true;
            return true;
        }
        if (first.status == LineStatus::Error) {
            error = "while reading " + path_ + ": " + first.error;
            return false;
        }

        std::vector<std::string> fields;
        std::string field_error;
        if (!parse_csv_fields(first.text, fields, field_error)) {
            pending_record_ = true;
            pending_text_ = first.text;
            pending_line_ = first.start_line;
            pending_error_ = "CSV syntax error: " + field_error;
            return true;
        }

        if (looks_like_header(fields)) {
            headers_ = fields;
            if (!map_header(error)) {
                return false;
            }
            header_mode_ = true;
            return true;
        }

        pending_record_ = true;
        pending_text_ = first.text;
        pending_line_ = first.start_line;
        return true;
    }

    ParseResult next() override {
        if (terminal_error_) {
            ParseResult result;
            result.status = ParseStatus::Eof;
            return result;
        }
        if (pending_blanks_ > 0) {
            --pending_blanks_;
            ParseResult result;
            result.status = ParseStatus::Blank;
            return result;
        }
        if (!pending_error_.empty()) {
            ParseResult result;
            result.status = ParseStatus::Malformed;
            result.record.line_number = pending_line_;
            result.error = pending_error_;
            pending_error_.clear();
            return result;
        }
        if (pending_record_) {
            pending_record_ = false;
            const std::string text = std::move(pending_text_);
            pending_text_.clear();
            const std::uint64_t line = pending_line_;
            return parse_record(text, line);
        }
        if (eof_) {
            ParseResult result;
            result.status = ParseStatus::Eof;
            return result;
        }

        LogicalLine line = read_logical_line();
        if (line.status == LineStatus::Eof) {
            eof_ = true;
            ParseResult result;
            result.status = ParseStatus::Eof;
            return result;
        }
        if (line.status == LineStatus::Blank) {
            ParseResult result;
            result.status = ParseStatus::Blank;
            return result;
        }
        if (line.status == LineStatus::Error) {
            terminal_error_ = true;
            ParseResult result;
            result.status = ParseStatus::Malformed;
            result.record.line_number = line.start_line;
            result.error = line.error;
            return result;
        }
        return parse_record(line.text, line.start_line);
    }

    std::string format_name() const override {
        return "csv";
    }

private:
    enum class LineStatus { Data, Blank, Eof, Error };

    struct LogicalLine {
        LineStatus status = LineStatus::Eof;
        std::string text;
        std::uint64_t start_line = 0;
        std::string error;
    };

    LogicalLine read_logical_line() {
        LogicalLine result;
        std::string line;
        bool any = false;

        while (std::getline(input_, line)) {
            ++physical_line_;
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (!any) {
                result.start_line = physical_line_;
                any = true;
            } else {
                result.text.push_back('\n');
            }
            result.text += line;

            if (!line_has_unclosed_quote(result.text)) {
                break;
            }
        }

        if (input_.bad()) {
            result.status = LineStatus::Error;
            result.error = "I/O error while reading CSV input";
            return result;
        }
        if (!any) {
            result.status = LineStatus::Eof;
            return result;
        }
        if (line_has_unclosed_quote(result.text)) {
            result.status = LineStatus::Error;
            result.error = "unterminated quoted field at end of file";
            return result;
        }

        result.text = strip_bom(result.text);
        if (trim(result.text).empty()) {
            result.status = LineStatus::Blank;
        } else {
            result.status = LineStatus::Data;
        }
        return result;
    }

    bool map_header(std::string& error) {
        col_timestamp_ = find_column(headers_, {"timestamp", "time", "event_time",
                                                "@timestamp", "ts", "datetime",
                                                "date_time"});
        col_source_ip_ = find_column(headers_, {"source_ip", "src_ip", "ip",
                                                "source_address", "src", "client_ip",
                                                "remote_ip", "address"});
        col_event_type_ = find_column(headers_, {"event_type", "event", "type",
                                                 "action", "event_name", "activity"});
        col_severity_ = find_column(headers_, {"severity", "level", "sev",
                                               "priority", "loglevel", "log_level"});
        col_user_ = find_column(headers_, {"user", "username", "account",
                                           "user_name", "actor"});
        col_message_ = find_column(headers_, {"message", "msg", "description",
                                              "detail", "details", "text"});
        col_resource_ = find_column(headers_, {"resource", "target", "object",
                                               "path", "url", "file", "endpoint"});
        col_status_ = find_column(headers_, {"status", "result", "outcome",
                                             "disposition"});

        if (col_timestamp_ < 0 || col_event_type_ < 0 || col_severity_ < 0) {
            error = "CSV header must contain timestamp, event_type and severity columns";
            return false;
        }
        return true;
    }

    std::string field_at(const std::vector<std::string>& fields, int index) const {
        if (index < 0 || static_cast<std::size_t>(index) >= fields.size()) {
            return {};
        }
        return fields[static_cast<std::size_t>(index)];
    }

    ParseResult parse_record(const std::string& text, std::uint64_t line_number) {
        ParseResult result;
        result.record.line_number = line_number;

        std::vector<std::string> fields;
        std::string field_error;
        if (!parse_csv_fields(text, fields, field_error)) {
            result.status = ParseStatus::Malformed;
            result.error = "CSV syntax error: " + field_error;
            return result;
        }

        std::string timestamp_text;
        std::string source_ip_text;
        std::string event_type_text;
        std::string severity_text;
        std::string user_text;
        std::string message_text;
        std::string resource_text;
        std::string status_text;

        if (header_mode_) {
            const int required[] = {col_timestamp_, col_event_type_, col_severity_};
            for (int index : required) {
                if (index >= 0 && static_cast<std::size_t>(index) >= fields.size()) {
                    result.status = ParseStatus::Malformed;
                    result.error = "row has fewer fields than the header requires";
                    return result;
                }
            }
            timestamp_text = field_at(fields, col_timestamp_);
            source_ip_text = field_at(fields, col_source_ip_);
            event_type_text = field_at(fields, col_event_type_);
            severity_text = field_at(fields, col_severity_);
            user_text = field_at(fields, col_user_);
            message_text = field_at(fields, col_message_);
            resource_text = field_at(fields, col_resource_);
            status_text = field_at(fields, col_status_);
        } else {
            if (fields.size() < 4) {
                result.status = ParseStatus::Malformed;
                result.error = "expected at least 4 CSV fields "
                               "(timestamp,source_ip,event_type,severity)";
                return result;
            }
            timestamp_text = fields[0];
            source_ip_text = fields[1];
            event_type_text = fields[2];
            severity_text = fields[3];
            if (fields.size() > 4) user_text = fields[4];
            if (fields.size() > 5) message_text = fields[5];
            if (fields.size() > 6) resource_text = fields[6];
            if (fields.size() > 7) status_text = fields[7];
        }

        if (trim(timestamp_text).empty()) {
            result.status = ParseStatus::Malformed;
            result.error = "missing timestamp";
            return result;
        }
        Timestamp timestamp;
        if (!parse_timestamp(timestamp_text, config_.reference_year, timestamp)) {
            result.status = ParseStatus::Malformed;
            result.error = "invalid timestamp '" + shorten(trim(timestamp_text)) + "'";
            return result;
        }

        std::string normalized_ip;
        if (!trim(source_ip_text).empty()) {
            if (!parse_ip_address(source_ip_text, normalized_ip)) {
                result.status = ParseStatus::Malformed;
                result.error = "invalid source IP '" + shorten(trim(source_ip_text)) + "'";
                return result;
            }
        }

        LogRecord record;
        record.line_number = line_number;
        record.timestamp = timestamp;
        record.source_ip = normalized_ip;
        record.event_type = classify_event(event_type_text, status_text, message_text);
        record.severity = parse_severity(severity_text);
        record.user = trim(user_text);
        record.message = trim(message_text);
        record.resource = trim(resource_text);
        if (record.resource.empty() && !record.message.empty()) {
            record.resource = extract_resource_from_text(record.message);
        }
        record.status = trim(status_text);

        result.status = ParseStatus::Ok;
        result.record = std::move(record);
        return result;
    }

    std::string path_;
    AnalysisConfig config_;
    std::ifstream input_;
    std::uint64_t physical_line_ = 0;
    std::uint64_t pending_blanks_ = 0;
    bool eof_ = false;
    bool terminal_error_ = false;
    bool header_mode_ = false;
    bool pending_record_ = false;
    std::string pending_text_;
    std::uint64_t pending_line_ = 0;
    std::string pending_error_;
    std::vector<std::string> headers_;

    int col_timestamp_ = -1;
    int col_source_ip_ = -1;
    int col_event_type_ = -1;
    int col_severity_ = -1;
    int col_user_ = -1;
    int col_message_ = -1;
    int col_resource_ = -1;
    int col_status_ = -1;
};

}  // namespace

std::unique_ptr<LogParser> create_csv_parser(const std::string& path,
                                             const AnalysisConfig& config,
                                             std::string& error) {
    auto parser = std::make_unique<CsvParser>(path, config);
    if (!parser->initialize(error)) {
        return nullptr;
    }
    return parser;
}

}  // namespace loganalyzer
