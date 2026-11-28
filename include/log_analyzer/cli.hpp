// Command-line parsing for the sequential executable.

#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/report.hpp"

#include <string>

namespace loganalyzer {

struct CliOptions {
    std::string input_path;
    std::string output_path;
    std::string input_format = "auto";
    ReportFormat report_format = ReportFormat::Text;
    bool report_format_explicit = false;
    bool quiet = false;
    bool show_help = false;
    bool show_version = false;
    AnalysisConfig config;
};

bool parse_cli(int argc, char** argv, CliOptions& options, std::string& error);
std::string usage_text();
std::string version_text();

}  // namespace loganalyzer
