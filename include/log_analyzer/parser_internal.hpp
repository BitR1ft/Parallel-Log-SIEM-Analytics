#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/types.hpp"

#include <string>
#include <vector>

namespace loganalyzer {

using namespace std;

string strip_bom(const string& text);
bool detect_input_format(const string& path, string& detected, string& error);

struct CsvSchema {
    bool header_mode = false;
    vector<string> headers;
    int col_timestamp = -1;
    int col_source_ip = -1;
    int col_event_type = -1;
    int col_severity = -1;
    int col_user = -1;
    int col_message = -1;
    int col_resource = -1;
    int col_status = -1;
};

bool parse_csv_fields(const string& line,
                      vector<string>& fields,
                      string& error);
bool line_has_unclosed_quote(const string& text);
bool looks_like_header(const vector<string>& fields);
bool map_csv_header(const vector<string>& headers,
                    CsvSchema& schema,
                    string& error);
ParseResult parse_csv_record(const string& text,
                             uint64_t line_number,
                             const AnalysisConfig& config,
                             const CsvSchema& schema);

ParseResult parse_syslog_record(const string& input,
                                uint64_t line_number,
                                const AnalysisConfig& config);

}
