#include "log_analyzer/mpi.hpp"
#include "log_analyzer/chunked.hpp"
#include "log_analyzer/parser_internal.hpp"

#include <mpi.h>

#ifdef USE_OPENMP
#include <omp.h>
#endif

#include <algorithm>
#include <climits>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace std;

namespace loganalyzer {
namespace {

constexpr int kStateSizeTag = 3101;
constexpr int kStateDataTag = 3102;
constexpr char kPlanMagic[8] = {'M', 'P', 'I', 'P', 'L', 'A', 'N', '1'};

struct Plan {
    string format;
    chunked::CsvHeaderInfo header;
    vector<chunked::Chunk> chunks;
};

void append_u64(string& out, uint64_t value) {
    char bytes[8];
    memcpy(bytes, &value, sizeof(bytes));
    out.append(bytes, sizeof(bytes));
}

void append_i64(string& out, int64_t value) {
    char bytes[8];
    memcpy(bytes, &value, sizeof(bytes));
    out.append(bytes, sizeof(bytes));
}

void append_string(string& out, const string& value) {
    append_u64(out, static_cast<uint64_t>(value.size()));
    out.append(value);
}

bool take_u64(const char*& cursor, const char* end, uint64_t& value) {
    if (static_cast<size_t>(end - cursor) < sizeof(value)) {
        return false;
    }
    memcpy(&value, cursor, sizeof(value));
    cursor += sizeof(value);
    return true;
}

bool take_i64(const char*& cursor, const char* end, int64_t& value) {
    if (static_cast<size_t>(end - cursor) < sizeof(value)) {
        return false;
    }
    memcpy(&value, cursor, sizeof(value));
    cursor += sizeof(value);
    return true;
}

bool take_string(const char*& cursor, const char* end, string& value) {
    uint64_t length = 0;
    if (!take_u64(cursor, end, length)) {
        return false;
    }
    if (length > static_cast<uint64_t>(end - cursor)) {
        return false;
    }
    value.assign(cursor, static_cast<size_t>(length));
    cursor += length;
    return true;
}

string encode_plan(const Plan& plan) {
    string out;
    out.append(kPlanMagic, sizeof(kPlanMagic));
    append_string(out, plan.format);
    append_u64(out, plan.header.header_mode ? 1 : 0);
    append_u64(out, static_cast<uint64_t>(plan.header.data_start));
    append_u64(out, plan.header.data_start_line);
    append_u64(out, plan.header.leading_blanks);

    const CsvSchema& schema = plan.header.schema;
    append_i64(out, schema.col_timestamp);
    append_i64(out, schema.col_source_ip);
    append_i64(out, schema.col_event_type);
    append_i64(out, schema.col_severity);
    append_i64(out, schema.col_user);
    append_i64(out, schema.col_message);
    append_i64(out, schema.col_resource);
    append_i64(out, schema.col_status);
    append_u64(out, static_cast<uint64_t>(schema.headers.size()));
    for (const string& header : schema.headers) {
        append_string(out, header);
    }

    append_u64(out, static_cast<uint64_t>(plan.chunks.size()));
    for (const chunked::Chunk& chunk : plan.chunks) {
        append_u64(out, static_cast<uint64_t>(chunk.begin));
        append_u64(out, static_cast<uint64_t>(chunk.end));
        append_u64(out, chunk.start_line);
    }
    return out;
}

bool decode_plan(const string& data, Plan& plan, string& error) {
    if (data.size() < sizeof(kPlanMagic) ||
        memcmp(data.data(), kPlanMagic, sizeof(kPlanMagic)) != 0) {
        error = "MPI partition plan has an invalid header";
        return false;
    }

    const char* cursor = data.data() + sizeof(kPlanMagic);
    const char* end = data.data() + data.size();
    auto fail = [&]() {
        error = "MPI partition plan is truncated or corrupt";
        return false;
    };

    uint64_t header_mode = 0;
    if (!take_string(cursor, end, plan.format) ||
        !take_u64(cursor, end, header_mode) ||
        !take_u64(cursor, end, plan.header.data_start) ||
        !take_u64(cursor, end, plan.header.data_start_line) ||
        !take_u64(cursor, end, plan.header.leading_blanks)) {
        return fail();
    }
    plan.header.header_mode = header_mode != 0;
    plan.header.schema.header_mode = plan.header.header_mode;

    int* columns[] = {
        &plan.header.schema.col_timestamp,
        &plan.header.schema.col_source_ip,
        &plan.header.schema.col_event_type,
        &plan.header.schema.col_severity,
        &plan.header.schema.col_user,
        &plan.header.schema.col_message,
        &plan.header.schema.col_resource,
        &plan.header.schema.col_status,
    };
    for (int* column : columns) {
        int64_t value = 0;
        if (!take_i64(cursor, end, value) ||
            value < static_cast<int64_t>(INT_MIN) ||
            value > static_cast<int64_t>(INT_MAX)) {
            return fail();
        }
        *column = static_cast<int>(value);
    }

    uint64_t header_count = 0;
    if (!take_u64(cursor, end, header_count)) {
        return fail();
    }
    if (header_count > static_cast<uint64_t>(end - cursor)) {
        return fail();
    }
    plan.header.schema.headers.resize(static_cast<size_t>(header_count));
    for (string& header : plan.header.schema.headers) {
        if (!take_string(cursor, end, header)) {
            return fail();
        }
    }

    uint64_t chunk_count = 0;
    if (!take_u64(cursor, end, chunk_count)) {
        return fail();
    }
    if (chunk_count > static_cast<uint64_t>(end - cursor) / 24) {
        return fail();
    }
    plan.chunks.resize(static_cast<size_t>(chunk_count));
    for (chunked::Chunk& chunk : plan.chunks) {
        uint64_t begin = 0;
        uint64_t chunk_end = 0;
        if (!take_u64(cursor, end, begin) ||
            !take_u64(cursor, end, chunk_end) ||
            !take_u64(cursor, end, chunk.start_line)) {
            return fail();
        }
        chunk.begin = static_cast<size_t>(begin);
        chunk.end = static_cast<size_t>(chunk_end);
    }

    if (cursor != end) {
        return fail();
    }
    return true;
}

bool broadcast_string(string& value, int rank, string& error) {
    uint64_t length = rank == 0 ? static_cast<uint64_t>(value.size()) : 0;
    MPI_Bcast(&length, 1, MPI_UINT64_T, 0, MPI_COMM_WORLD);
    if (length > static_cast<uint64_t>(INT_MAX)) {
        error = "MPI message exceeds the supported size";
        return false;
    }
    if (rank != 0) {
        value.resize(static_cast<size_t>(length));
    }
    if (length > 0) {
        MPI_Bcast(value.data(), static_cast<int>(length), MPI_BYTE, 0,
                  MPI_COMM_WORLD);
    }
    return true;
}

bool build_plan(const string& path,
                const string& requested_format,
                const MpiOptions& options,
                int ranks,
                Plan& plan,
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

    if (options.chunk_bytes > 0) {
        plan.chunks = chunked::plan_chunks(size, data_start, data_start_line,
                                           boundaries, 1, options.chunk_bytes);
    } else {
        size_t chunks_per_rank = options.chunks_per_rank;
        if (chunks_per_rank == 0) {
#ifdef USE_OPENMP
            chunks_per_rank = 8;
#else
            chunks_per_rank = 4;
#endif
        }
        const size_t desired =
            max(1, ranks) * max<size_t>(chunks_per_rank, 1);
        plan.chunks = chunked::plan_chunks_exact(
            size, data_start, data_start_line, boundaries, desired);
    }

    plan.format = format;
    plan.header = move(header);
    return true;
}

bool parse_local_chunks(const Plan& plan,
                        const char* data,
                        size_t size,
                        const AnalysisConfig& config,
                        const MpiOptions& options,
                        size_t begin,
                        size_t count,
                        Analyzer& local) {
#ifdef USE_OPENMP
    int threads = options.threads > 0 ? options.threads : omp_get_max_threads();
    if (threads < 1) {
        threads = 1;
    }
    omp_set_dynamic(0);

    vector<unique_ptr<Analyzer>> partial;
    partial.resize(count);
#pragma omp parallel for schedule(dynamic, 1) num_threads(threads)
    for (long long index = 0; index < static_cast<long long>(count); ++index) {
        auto analyzer = make_unique<Analyzer>(config);
        const chunked::Chunk& chunk = plan.chunks[begin + static_cast<size_t>(index)];
        if (plan.format == "csv") {
            chunked::analyze_csv_chunk(data, size, chunk, config, plan.header.schema,
                                       *analyzer);
        } else {
            chunked::analyze_syslog_chunk(data, chunk, config, *analyzer);
        }
        partial[static_cast<size_t>(index)] = move(analyzer);
    }
    for (unique_ptr<Analyzer>& analyzer : partial) {
        local.merge_from(move(*analyzer));
    }
#else
    (void)options;
    for (size_t index = 0; index < count; ++index) {
        const chunked::Chunk& chunk = plan.chunks[begin + index];
        if (plan.format == "csv") {
            chunked::analyze_csv_chunk(data, size, chunk, config, plan.header.schema,
                                       local);
        } else {
            chunked::analyze_syslog_chunk(data, chunk, config, local);
        }
    }
#endif
    return true;
}

bool receive_state(int source, Analyzer& destination, string& error) {
    uint64_t length = 0;
    MPI_Recv(&length, 1, MPI_UINT64_T, source, kStateSizeTag,
             MPI_COMM_WORLD, MPI_STATUS_IGNORE);
    if (length > static_cast<uint64_t>(INT_MAX)) {
        error = "MPI rank state exceeds the supported message size";
        return false;
    }

    string buffer(static_cast<size_t>(length), '\0');
    if (length > 0) {
        MPI_Recv(buffer.data(), static_cast<int>(length), MPI_BYTE, source,
                 kStateDataTag, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
    }
    string decode_error;
    if (!destination.deserialize(buffer, decode_error)) {
        error = "rank " + to_string(source) + ": " + decode_error;
        return false;
    }
    return true;
}

}

bool analyze_mpi(const string& path,
                 const string& requested_format,
                 const AnalysisConfig& config,
                 const MpiOptions& options,
                 int rank,
                 int size,
                 AnalysisResult& result,
                 string& error) {
    Plan plan;
    string plan_error;
    int build_ok = 1;
    if (rank == 0) {
        build_ok = build_plan(path, requested_format, options, size, plan,
                              plan_error)
                       ? 1
                       : 0;
    }
    MPI_Bcast(&build_ok, 1, MPI_INT, 0, MPI_COMM_WORLD);
    if (!build_ok) {
        if (rank == 0) {
            error = plan_error;
        }
        broadcast_string(error, rank, error);
        return false;
    }

    string plan_data;
    if (rank == 0) {
        plan_data = encode_plan(plan);
    }
    if (!broadcast_string(plan_data, rank, error)) {
        return false;
    }
    int plan_ok = 1;
    if (rank != 0 && !decode_plan(plan_data, plan, error)) {
        plan_ok = 0;
    }
    int all_plan_ok = 0;
    MPI_Allreduce(&plan_ok, &all_plan_ok, 1, MPI_INT, MPI_MIN, MPI_COMM_WORLD);
    if (!all_plan_ok) {
        return false;
    }

    chunked::MappedFile file;
    string open_error;
    const bool opened = file.open_file(path, open_error);
    int local_open = opened ? 1 : 0;
    int all_open = 0;
    MPI_Allreduce(&local_open, &all_open, 1, MPI_INT, MPI_MIN, MPI_COMM_WORLD);
    if (!all_open) {
        if (rank == 0) {
            error = open_error.empty() ? "one or more ranks could not open the input file"
                                       : open_error;
        }
        return false;
    }

    const char* data = file.data();
    const size_t file_size = file.size();

    const size_t base = plan.chunks.size() / static_cast<size_t>(size);
    const size_t extra = plan.chunks.size() % static_cast<size_t>(size);
    const size_t begin =
        static_cast<size_t>(rank) * base +
        min<size_t>(static_cast<size_t>(rank), extra);
    const size_t count =
        base + (static_cast<size_t>(rank) < extra ? 1 : 0);

    Analyzer local(config);
    if (rank == 0 && plan.header.header_mode) {
        ParseResult blank;
        blank.status = ParseStatus::Blank;
        for (uint64_t i = 0; i < plan.header.leading_blanks; ++i) {
            local.observe(blank);
        }
    }
    parse_local_chunks(plan, data, file_size, config, options, begin, count,
                       local);

    if (rank != 0) {
        const string state = local.serialize();
        const uint64_t length = static_cast<uint64_t>(state.size());
        if (length > static_cast<uint64_t>(INT_MAX)) {
            error = "local analyzer state exceeds the supported message size";
            return false;
        }
        MPI_Send(&length, 1, MPI_UINT64_T, 0, kStateSizeTag, MPI_COMM_WORLD);
        if (length > 0) {
            MPI_Send(state.data(), static_cast<int>(length), MPI_BYTE, 0,
                     kStateDataTag, MPI_COMM_WORLD);
        }
        return true;
    }

    Analyzer merged(config);
    merged.merge_from(move(local));
    bool receive_ok = true;
    for (int source = 1; source < size; ++source) {
        Analyzer remote(config);
        string receive_error;
        if (!receive_state(source, remote, receive_error)) {
            receive_ok = false;
            error = receive_error;
            continue;
        }
        merged.merge_from(move(remote));
    }
    if (!receive_ok) {
        return false;
    }

    result = merged.finalize();
    result.input_format = plan.format;
    return true;
}

}
