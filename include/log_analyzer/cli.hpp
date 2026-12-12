#pragma once

#include "log_analyzer/config.hpp"
#include "log_analyzer/report.hpp"

#include <cstddef>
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
    int threads = 0;
    size_t chunk_bytes = 0;
    AnalysisConfig config;
};

bool parse_cli(int argc, char** argv, CliOptions& options, string& error,
               bool allow_parallel_options);
string usage_text(bool include_parallel, bool include_mpi = false);
string version_text(bool openmp_build, bool mpi_build = false);

}
