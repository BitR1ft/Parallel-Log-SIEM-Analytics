// Report writers.  All three formats contain the same logical information so
// the parallel versions can be diffed against the sequential reference.

#pragma once

#include "log_analyzer/analyzer.hpp"

#include <iosfwd>
#include <string>

namespace loganalyzer {

enum class ReportFormat {
    Text,
    Csv,
    Json
};

ReportFormat parse_report_format(const std::string& text);
const char* report_format_name(ReportFormat format);

void write_report(std::ostream& out,
                  const AnalysisResult& result,
                  ReportFormat format);

}  // namespace loganalyzer
