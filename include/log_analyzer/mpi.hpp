#pragma once

#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/config.hpp"

#include <cstddef>
#include <string>

namespace loganalyzer {

using namespace std;

struct MpiOptions {
    int threads = 0;          // OpenMP threads per rank in the hybrid build.
    size_t chunk_bytes = 0;   // Explicit chunk size, or 0 for automatic.
    size_t chunks_per_rank = 0;  // 0 selects a build-appropriate default.
};

// Analyze one file across an MPI communicator.  Rank 0 plans the partition,
// every rank parses its local range, and rank 0 reduces the partial analyzer
// states into the final result.  All ranks must call this function.
bool analyze_mpi(const string& path,
                 const string& requested_format,
                 const AnalysisConfig& config,
                 const MpiOptions& options,
                 int rank,
                 int size,
                 AnalysisResult& result,
                 string& error);

}
