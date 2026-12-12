#pragma once

#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/config.hpp"
#include "log_analyzer/parser_internal.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace loganalyzer {
namespace chunked {

using namespace std;

// Read-only mmap wrapper used by the OpenMP and MPI range parsers.
class MappedFile {
public:
    ~MappedFile();

    bool open_file(const string& path, string& error);

    const char* data() const { return data_; }
    size_t size() const { return size_; }

private:
    int descriptor_ = -1;
    const char* data_ = nullptr;
    size_t size_ = 0;
};

struct CsvLogicalLine {
    bool eof = false;
    bool error = false;
    string text;
    string error_text;
    uint64_t start_line = 0;
};

CsvLogicalLine read_csv_logical_line(const char* data,
                                     size_t end,
                                     size_t& position,
                                     uint64_t& next_line,
                                     bool at_file_end);

struct CsvHeaderInfo {
    bool header_mode = false;
    CsvSchema schema;
    size_t data_start = 0;
    uint64_t data_start_line = 1;
    uint64_t leading_blanks = 0;
};

bool inspect_csv_header(const string& path,
                        const char* data,
                        size_t size,
                        CsvHeaderInfo& info,
                        string& error);

struct Boundary {
    size_t offset = 0;
    uint64_t line = 0;
};

vector<Boundary> scan_csv_boundaries(const char* data,
                                     size_t data_start,
                                     uint64_t data_start_line,
                                     size_t size);
vector<Boundary> scan_syslog_boundaries(const char* data, size_t size);

struct Chunk {
    size_t begin = 0;
    size_t end = 0;
    uint64_t start_line = 0;
};

// OpenMP-style planning: desired chunks are derived from the thread count,
// then clamped by the target byte size and the hard chunk cap.
vector<Chunk> plan_chunks(size_t size,
                          size_t data_start,
                          uint64_t data_start_line,
                          const vector<Boundary>& boundaries,
                          int threads,
                          size_t requested_chunk_bytes);

// MPI-style planning: the caller selects the exact upper bound on chunk count.
vector<Chunk> plan_chunks_exact(size_t size,
                                size_t data_start,
                                uint64_t data_start_line,
                                const vector<Boundary>& boundaries,
                                size_t desired_chunks);

void analyze_syslog_chunk(const char* data,
                          const Chunk& chunk,
                          const AnalysisConfig& config,
                          Analyzer& analyzer);

void analyze_csv_chunk(const char* data,
                       size_t size,
                       const Chunk& chunk,
                       const AnalysisConfig& config,
                       const CsvSchema& schema,
                       Analyzer& analyzer);

}
}
