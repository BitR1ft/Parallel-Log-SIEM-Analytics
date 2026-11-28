// Parser interface.  A parser turns one input record at a time into a
// ParseResult.  The sequential driver consumes the stream; the OpenMP and MPI
// versions will reuse the same parsers over independent byte ranges.

#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/types.hpp"

#include <memory>
#include <string>

namespace loganalyzer {

class LogParser {
public:
    virtual ~LogParser() = default;
    virtual ParseResult next() = 0;
    virtual std::string format_name() const = 0;
};

// Opens the file and selects CSV or syslog parsing.  Returns nullptr and sets
// error on failure.
std::unique_ptr<LogParser> create_parser(const std::string& path,
                                         const std::string& requested_format,
                                         const AnalysisConfig& config,
                                         std::string& error);

std::unique_ptr<LogParser> create_csv_parser(const std::string& path,
                                             const AnalysisConfig& config,
                                             std::string& error);

std::unique_ptr<LogParser> create_syslog_parser(const std::string& path,
                                                const AnalysisConfig& config,
                                                std::string& error);

}  // namespace loganalyzer
