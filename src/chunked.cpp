#include "log_analyzer/chunked.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

using namespace std;

namespace loganalyzer {
namespace chunked {
namespace {

constexpr size_t kMinChunkBytes = 256 * 1024;
constexpr size_t kMaxChunkBytes = 16 * 1024 * 1024;
constexpr size_t kMaxChunks = 65536;

vector<Chunk> choose_chunks(size_t size,
                            size_t data_start,
                            uint64_t data_start_line,
                            const vector<Boundary>& boundaries,
                            size_t chunk_count) {
    if (data_start >= size) {
        return {};
    }

    chunk_count = max<size_t>(chunk_count, 1);
    chunk_count = min(chunk_count, kMaxChunks);

    vector<Chunk> chunks;
    chunks.reserve(chunk_count);
    size_t begin = data_start;
    uint64_t begin_line = data_start_line;
    size_t boundary_index = 0;

    for (size_t index = 1; index < chunk_count; ++index) {
        const size_t candidate =
            data_start + ((size - data_start) * index) / chunk_count;
        while (boundary_index < boundaries.size() &&
               boundaries[boundary_index].offset < candidate) {
            ++boundary_index;
        }
        if (boundary_index >= boundaries.size()) {
            break;
        }
        const Boundary& boundary = boundaries[boundary_index];
        if (boundary.offset <= begin) {
            continue;
        }
        chunks.push_back({begin, boundary.offset, begin_line});
        begin = boundary.offset;
        begin_line = boundary.line;
        ++boundary_index;
    }

    if (begin < size) {
        chunks.push_back({begin, size, begin_line});
    }
    return chunks;
}

}

MappedFile::~MappedFile() {
    if (data_ != nullptr) {
        munmap(const_cast<char*>(data_), size_);
    }
    if (descriptor_ >= 0) {
        close(descriptor_);
    }
}

bool MappedFile::open_file(const string& path, string& error) {
    descriptor_ = open(path.c_str(), O_RDONLY);
    if (descriptor_ < 0) {
        error = "cannot open input file: " + path;
        return false;
    }

    struct stat status {};
    if (fstat(descriptor_, &status) != 0) {
        error = "cannot read input file: " + path;
        return false;
    }
    size_ = static_cast<size_t>(status.st_size);
    if (size_ == 0) {
        return true;
    }

    void* mapped = mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, descriptor_, 0);
    if (mapped == MAP_FAILED) {
        error = "cannot map input file: " + path;
        return false;
    }
    data_ = static_cast<const char*>(mapped);
    return true;
}

CsvLogicalLine read_csv_logical_line(const char* data,
                                     size_t end,
                                     size_t& position,
                                     uint64_t& next_line,
                                     bool at_file_end) {
    CsvLogicalLine result;
    if (position >= end) {
        result.eof = true;
        return result;
    }

    bool any = false;
    while (position < end) {
        const char* newline =
            static_cast<const char*>(memchr(data + position, '\n', end - position));
        const size_t line_end =
            newline == nullptr ? end : static_cast<size_t>(newline - data);
        size_t length = line_end - position;
        if (length > 0 && data[position + length - 1] == '\r') {
            --length;
        }

        if (!any) {
            result.start_line = next_line;
            any = true;
        } else {
            result.text.push_back('\n');
        }
        result.text.append(data + position, length);
        ++next_line;
        position = newline == nullptr ? end : line_end + 1;

        if (!line_has_unclosed_quote(result.text)) {
            result.text = strip_bom(result.text);
            return result;
        }
    }

    result.error = true;
    result.error_text = at_file_end
                            ? "unterminated quoted field at end of file"
                            : "unterminated quoted field at chunk boundary";
    return result;
}

bool inspect_csv_header(const string& path,
                        const char* data,
                        size_t size,
                        CsvHeaderInfo& info,
                        string& error) {
    size_t position = 0;
    uint64_t next_line = 1;

    while (true) {
        CsvLogicalLine line =
            read_csv_logical_line(data, size, position, next_line, true);
        if (line.eof) {
            return true;
        }
        if (line.error) {
            error = "while reading " + path + ": " + line.error_text;
            return false;
        }
        if (trim(line.text).empty()) {
            ++info.leading_blanks;
            continue;
        }

        vector<string> fields;
        string field_error;
        if (!parse_csv_fields(line.text, fields, field_error)) {
            info.data_start = 0;
            info.data_start_line = 1;
            info.leading_blanks = 0;
            return true;
        }
        if (!looks_like_header(fields)) {
            info.data_start = 0;
            info.data_start_line = 1;
            info.leading_blanks = 0;
            return true;
        }
        if (!map_csv_header(fields, info.schema, error)) {
            return false;
        }
        info.header_mode = true;
        info.data_start = position;
        info.data_start_line = next_line;
        return true;
    }
}

vector<Boundary> scan_csv_boundaries(const char* data,
                                     size_t data_start,
                                     uint64_t data_start_line,
                                     size_t size) {
    vector<Boundary> boundaries;
    bool in_quotes = false;
    uint64_t next_line = data_start_line;

    for (size_t i = data_start; i < size; ++i) {
        const char c = data[i];
        if (c == '"') {
            if (in_quotes && i + 1 < size && data[i + 1] == '"') {
                ++i;
            } else {
                in_quotes = !in_quotes;
            }
        } else if (c == '\n') {
            ++next_line;
            if (!in_quotes) {
                boundaries.push_back({i + 1, next_line});
            }
        }
    }
    return boundaries;
}

vector<Boundary> scan_syslog_boundaries(const char* data, size_t size) {
    vector<Boundary> boundaries;
    uint64_t next_line = 1;
    for (size_t i = 0; i < size; ++i) {
        if (data[i] == '\n') {
            ++next_line;
            boundaries.push_back({i + 1, next_line});
        }
    }
    return boundaries;
}

vector<Chunk> plan_chunks(size_t size,
                          size_t data_start,
                          uint64_t data_start_line,
                          const vector<Boundary>& boundaries,
                          int threads,
                          size_t requested_chunk_bytes) {
    if (data_start >= size) {
        return {};
    }

    const size_t data_size = size - data_start;
    size_t target = requested_chunk_bytes;
    if (target == 0) {
        const size_t desired_chunks =
            static_cast<size_t>(max(1, threads)) * 8;
        target = data_size / desired_chunks;
        target = max(target, kMinChunkBytes);
        target = min(target, kMaxChunkBytes);
    }
    target = max<size_t>(target, 1);

    size_t chunk_count = (data_size + target - 1) / target;
    chunk_count = max<size_t>(chunk_count, 1);
    chunk_count = min(chunk_count, kMaxChunks);
    return choose_chunks(size, data_start, data_start_line, boundaries, chunk_count);
}

vector<Chunk> plan_chunks_exact(size_t size,
                                size_t data_start,
                                uint64_t data_start_line,
                                const vector<Boundary>& boundaries,
                                size_t desired_chunks) {
    return choose_chunks(size, data_start, data_start_line, boundaries,
                         desired_chunks);
}

void analyze_syslog_chunk(const char* data,
                          const Chunk& chunk,
                          const AnalysisConfig& config,
                          Analyzer& analyzer) {
    size_t position = chunk.begin;
    uint64_t line_number = chunk.start_line;

    while (position < chunk.end) {
        const char* newline = static_cast<const char*>(
            memchr(data + position, '\n', chunk.end - position));
        const size_t line_end =
            newline == nullptr ? chunk.end : static_cast<size_t>(newline - data);
        size_t length = line_end - position;
        if (length > 0 && data[position + length - 1] == '\r') {
            --length;
        }

        string text(data + position, length);
        ParseResult result;
        if (trim(text).empty()) {
            result.status = ParseStatus::Blank;
        } else {
            result = parse_syslog_record(trim(text), line_number, config);
        }
        analyzer.observe(result);

        ++line_number;
        position = newline == nullptr ? chunk.end : line_end + 1;
    }
}

void analyze_csv_chunk(const char* data,
                       size_t size,
                       const Chunk& chunk,
                       const AnalysisConfig& config,
                       const CsvSchema& schema,
                       Analyzer& analyzer) {
    size_t position = chunk.begin;
    uint64_t next_line = chunk.start_line;
    const bool at_file_end = chunk.end == size;

    while (true) {
        CsvLogicalLine line =
            read_csv_logical_line(data, chunk.end, position, next_line, at_file_end);
        if (line.eof) {
            break;
        }

        ParseResult result;
        if (line.error) {
            result.status = ParseStatus::Malformed;
            result.record.line_number = line.start_line;
            result.error = line.error_text;
        } else if (trim(line.text).empty()) {
            result.status = ParseStatus::Blank;
        } else {
            result = parse_csv_record(line.text, line.start_line, config, schema);
        }
        analyzer.observe(result);
    }
}

}
}
