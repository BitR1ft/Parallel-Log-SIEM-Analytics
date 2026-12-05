#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/report.hpp"

#include <string>

namespace loganalyzer {

using namespace std;

struct CliOptions {
    string input_path;
    string output_path;
    string input_format = "auto";
    ReportFormat report_format = ReportFormat::Text;
    bool report_format_explicit = false;
    bool quiet = false;
    bool show_help = false;
    bool show_version = false;
    AnalysisConfig config;
};

bool parse_cli(int argc, char** argv, CliOptions& options, string& error);
string usage_text();
string version_text();

}
