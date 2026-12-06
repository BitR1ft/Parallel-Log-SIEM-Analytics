#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/types.hpp"

#include <memory>
#include <string>

namespace loganalyzer {

using namespace std;

class LogParser {
public:
    virtual ~LogParser() = default;
    virtual ParseResult next() = 0;
    virtual string format_name() const = 0;
};

// Opens the file and selects CSV or syslog parsing.  Returns nullptr and sets
// error on failure.
unique_ptr<LogParser> create_parser(const string& path,
                                    const string& requested_format,
                                    const AnalysisConfig& config,
                                    string& error);

unique_ptr<LogParser> create_csv_parser(const string& path,
                                        const AnalysisConfig& config,
                                        string& error);

unique_ptr<LogParser> create_syslog_parser(const string& path,
                                           const AnalysisConfig& config,
                                           string& error);

}
