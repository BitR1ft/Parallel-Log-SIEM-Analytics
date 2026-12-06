#pragma once

#include "log_analyzer/analyzer.hpp"

#include <iosfwd>
#include <string>

namespace loganalyzer {

using namespace std;

enum class ReportFormat {
    Text,
    Csv,
    Json
};

ReportFormat parse_report_format(const string& text);
const char* report_format_name(ReportFormat format);

void write_report(ostream& out,
                  const AnalysisResult& result,
                  ReportFormat format);

}
