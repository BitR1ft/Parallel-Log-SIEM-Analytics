#include "log_analyzer/parser.hpp"
#include "log_analyzer/parser_internal.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <utility>
#include <vector>

using namespace std;

namespace loganalyzer {
namespace {

string shorten(const string& text, size_t limit = 80) {
    if (text.size() <= limit) {
        return text;
    }
    return text.substr(0, limit) + "...";
}

string normalize_header(const string& text) {
    string value = to_lower(trim(text));
    value = strip_bom(value);
    replace(value.begin(), value.end(), '-', '_');
    return value;
}

bool matches_any(const string& value, initializer_list<const char*> aliases) {
    for (const char* alias : aliases) {
        if (value == alias) {
            return true;
        }
    }
    return false;
}

bool is_known_header(const string& value) {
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

}

bool looks_like_header(const vector<string>& fields) {
    if (fields.empty()) {
        return false;
    }
    size_t matches = 0;
    bool has_timestamp_header = false;
    for (const string& field : fields) {
        const string name = normalize_header(field);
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

namespace {

int find_column(const vector<string>& headers,
                initializer_list<const char*> aliases) {
    for (size_t i = 0; i < headers.size(); ++i) {
        const string name = normalize_header(headers[i]);
        if (matches_any(name, aliases)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

}

bool parse_csv_fields(const string& line,
                      vector<string>& fields,
                      string& error) {
    fields.clear();
    string field;
    bool in_quotes = false;
    bool after_quote = false;

    for (size_t i = 0; i < line.size(); ++i) {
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

bool line_has_unclosed_quote(const string& text) {
    bool in_quotes = false;
    for (size_t i = 0; i < text.size(); ++i) {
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

bool map_csv_header(const vector<string>& headers,
                    CsvSchema& schema,
                    string& error) {
    schema.headers = headers;
    schema.header_mode = true;
    schema.col_timestamp = find_column(headers, {"timestamp", "time", "event_time",
                                                 "@timestamp", "ts", "datetime",
                                                 "date_time"});
    schema.col_source_ip = find_column(headers, {"source_ip", "src_ip", "ip",
                                                 "source_address", "src", "client_ip",
                                                 "remote_ip", "address"});
    schema.col_event_type = find_column(headers, {"event_type", "event", "type",
                                                  "action", "event_name", "activity"});
    schema.col_severity = find_column(headers, {"severity", "level", "sev",
                                                "priority", "loglevel", "log_level"});
    schema.col_user = find_column(headers, {"user", "username", "account",
                                            "user_name", "actor"});
    schema.col_message = find_column(headers, {"message", "msg", "description",
                                               "detail", "details", "text"});
    schema.col_resource = find_column(headers, {"resource", "target", "object",
                                                "path", "url", "file", "endpoint"});
    schema.col_status = find_column(headers, {"status", "result", "outcome",
                                              "disposition"});

    if (schema.col_timestamp < 0 || schema.col_event_type < 0 ||
        schema.col_severity < 0) {
        error = "CSV header must contain timestamp, event_type and severity columns";
        return false;
    }
    return true;
}

namespace {

string field_at(const vector<string>& fields, int index) {
    if (index < 0 || static_cast<size_t>(index) >= fields.size()) {
        return {};
    }
    return fields[static_cast<size_t>(index)];
}

}

ParseResult parse_csv_record(const string& text,
                             uint64_t line_number,
                             const AnalysisConfig& config,
                             const CsvSchema& schema) {
    ParseResult result;
    result.record.line_number = line_number;

    vector<string> fields;
    string field_error;
    if (!parse_csv_fields(text, fields, field_error)) {
        result.status = ParseStatus::Malformed;
        result.error = "CSV syntax error: " + field_error;
        return result;
    }

    string timestamp_text;
    string source_ip_text;
    string event_type_text;
    string severity_text;
    string user_text;
    string message_text;
    string resource_text;
    string status_text;

    if (schema.header_mode) {
        const int required[] = {schema.col_timestamp, schema.col_event_type,
                                schema.col_severity};
        for (int index : required) {
            if (index >= 0 && static_cast<size_t>(index) >= fields.size()) {
                result.status = ParseStatus::Malformed;
                result.error = "row has fewer fields than the header requires";
                return result;
            }
        }
        timestamp_text = field_at(fields, schema.col_timestamp);
        source_ip_text = field_at(fields, schema.col_source_ip);
        event_type_text = field_at(fields, schema.col_event_type);
        severity_text = field_at(fields, schema.col_severity);
        user_text = field_at(fields, schema.col_user);
        message_text = field_at(fields, schema.col_message);
        resource_text = field_at(fields, schema.col_resource);
        status_text = field_at(fields, schema.col_status);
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
    if (!parse_timestamp(timestamp_text, config.reference_year, timestamp)) {
        result.status = ParseStatus::Malformed;
        result.error = "invalid timestamp '" + shorten(trim(timestamp_text)) + "'";
        return result;
    }

    string normalized_ip;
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
    result.record = move(record);
    return result;
}

namespace {

class CsvParser final : public LogParser {
public:
    CsvParser(string path, const AnalysisConfig& config)
        : path_(move(path)), config_(config) {}

    bool initialize(string& error) {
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

        vector<string> fields;
        string field_error;
        if (!parse_csv_fields(first.text, fields, field_error)) {
            pending_record_ = true;
            pending_text_ = first.text;
            pending_line_ = first.start_line;
            pending_error_ = "CSV syntax error: " + field_error;
            return true;
        }

        if (looks_like_header(fields)) {
            return map_csv_header(fields, schema_, error);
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
            const string text = move(pending_text_);
            pending_text_.clear();
            const uint64_t line = pending_line_;
            return parse_csv_record(text, line, config_, schema_);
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
        return parse_csv_record(line.text, line.start_line, config_, schema_);
    }

    string format_name() const override {
        return "csv";
    }

private:
    enum class LineStatus { Data, Blank, Eof, Error };

    struct LogicalLine {
        LineStatus status = LineStatus::Eof;
        string text;
        uint64_t start_line = 0;
        string error;
    };

    LogicalLine read_logical_line() {
        LogicalLine result;
        string line;
        bool any = false;

        while (getline(input_, line)) {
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

    string path_;
    AnalysisConfig config_;
    ifstream input_;
    uint64_t physical_line_ = 0;
    uint64_t pending_blanks_ = 0;
    bool eof_ = false;
    bool terminal_error_ = false;
    bool pending_record_ = false;
    string pending_text_;
    uint64_t pending_line_ = 0;
    string pending_error_;
    CsvSchema schema_;
};

}

unique_ptr<LogParser> create_csv_parser(const string& path,
                                        const AnalysisConfig& config,
                                        string& error) {
    auto parser = make_unique<CsvParser>(path, config);
    if (!parser->initialize(error)) {
        return nullptr;
    }
    return parser;
}

}
