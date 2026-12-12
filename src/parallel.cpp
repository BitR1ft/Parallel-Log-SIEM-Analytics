#include "log_analyzer/parallel.hpp"
#include "log_analyzer/chunked.hpp"
#include "log_analyzer/parser_internal.hpp"

#include <omp.h>

#include <atomic>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace std;

namespace loganalyzer {

bool analyze_parallel(const string& path,
                      const string& requested_format,
                      const AnalysisConfig& config,
                      const ParallelOptions& options,
                      AnalysisResult& result,
                      string& error) {
    string format = to_lower(trim(requested_format));
    if (format.empty() || format == "auto") {
        if (!detect_input_format(path, format, error)) {
            return false;
        }
    }
    if (format != "csv" && format != "syslog") {
        error = "unsupported input format '" + requested_format +
                "' (expected auto, csv or syslog)";
        return false;
    }

    chunked::MappedFile file;
    if (!file.open_file(path, error)) {
        return false;
    }

    const char* data = file.data();
    const size_t size = file.size();

    chunked::CsvHeaderInfo header;
    if (format == "csv") {
        if (!chunked::inspect_csv_header(path, data, size, header, error)) {
            return false;
        }
    }

    const size_t data_start = format == "csv" ? header.data_start : 0;
    const uint64_t data_start_line =
        format == "csv" ? header.data_start_line : 1;

    vector<chunked::Boundary> boundaries =
        format == "csv"
            ? chunked::scan_csv_boundaries(data, data_start, data_start_line, size)
            : chunked::scan_syslog_boundaries(data, size);

    int threads = options.threads > 0 ? options.threads : omp_get_max_threads();
    if (threads < 1) {
        threads = 1;
    }
    omp_set_dynamic(0);

    vector<chunked::Chunk> chunks = chunked::plan_chunks(
        size, data_start, data_start_line, boundaries, threads,
        options.chunk_bytes);
    vector<unique_ptr<Analyzer>> partial;
    partial.resize(chunks.size());
    vector<atomic<bool>> ready(chunks.size());
    for (atomic<bool>& flag : ready) {
        flag.store(false, memory_order_relaxed);
    }

#pragma omp parallel for schedule(dynamic, 1) num_threads(threads)
    for (long long index = 0; index < static_cast<long long>(chunks.size());
         ++index) {
        auto analyzer = make_unique<Analyzer>(config);
        const chunked::Chunk& chunk = chunks[static_cast<size_t>(index)];
        if (format == "csv") {
            chunked::analyze_csv_chunk(data, size, chunk, config, header.schema,
                                       *analyzer);
        } else {
            chunked::analyze_syslog_chunk(data, chunk, config, *analyzer);
        }
        partial[static_cast<size_t>(index)] = move(analyzer);
        ready[static_cast<size_t>(index)].store(true, memory_order_release);
    }

    Analyzer merged(config);
    if (header.header_mode) {
        ParseResult blank;
        blank.status = ParseStatus::Blank;
        for (uint64_t i = 0; i < header.leading_blanks; ++i) {
            merged.observe(blank);
        }
    }
    for (size_t index = 0; index < partial.size(); ++index) {
        while (!ready[index].load(memory_order_acquire)) {
        }
        merged.merge_from(move(*partial[index]));
    }

    result = merged.finalize();
    result.input_format = format;
    return true;
}

}
