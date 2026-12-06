#pragma once

#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/config.hpp"

#include <cstddef>
#include <string>

namespace loganalyzer {

using namespace std;

struct ParallelOptions {
    int threads = 0;
    size_t chunk_bytes = 0;
};

bool analyze_parallel(const string& path,
                      const string& requested_format,
                      const AnalysisConfig& config,
                      const ParallelOptions& options,
                      AnalysisResult& result,
                      string& error);

}
