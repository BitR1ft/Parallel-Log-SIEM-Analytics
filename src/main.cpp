#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/cli.hpp"
#include "log_analyzer/parallel.hpp"
#include "log_analyzer/parser.hpp"
#include "log_analyzer/report.hpp"
#include "log_analyzer/types.hpp"

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

using namespace std;

#ifdef USE_OPENMP
constexpr bool kOpenMPBuild = true;
#else
constexpr bool kOpenMPBuild = false;
#endif

int main(int argc, char** argv) {
    using Clock = chrono::steady_clock;

    const auto program_start = Clock::now();

    loganalyzer::CliOptions options;
    string error;
    if (!loganalyzer::parse_cli(argc, argv, options, error, kOpenMPBuild)) {
        cerr << "error: " << error << "\n\n";
        cerr << loganalyzer::usage_text(kOpenMPBuild);
        return 2;
    }

    if (options.show_help) {
        cout << loganalyzer::usage_text(kOpenMPBuild);
        return 0;
    }
    if (options.show_version) {
        cout << loganalyzer::version_text(kOpenMPBuild);
        return 0;
    }

    if (options.config.reference_year == 0) {
        options.config.reference_year = loganalyzer::current_utc_year();
    }

    const auto processing_start = Clock::now();

    loganalyzer::AnalysisResult analysis;

#ifdef USE_OPENMP
    loganalyzer::ParallelOptions parallel_options;
    parallel_options.threads = options.threads;
    parallel_options.chunk_bytes = options.chunk_bytes;
    string parallel_error;
    if (!loganalyzer::analyze_parallel(options.input_path,
                                       options.input_format,
                                       options.config,
                                       parallel_options,
                                       analysis,
                                       parallel_error)) {
        cerr << "error: " << parallel_error << "\n";
        return 1;
    }
#else
    string parser_error;
    auto parser = loganalyzer::create_parser(options.input_path,
                                             options.input_format,
                                             options.config,
                                             parser_error);
    if (!parser) {
        cerr << "error: " << parser_error << "\n";
        return 1;
    }

    loganalyzer::Analyzer analyzer(options.config);
    while (true) {
        loganalyzer::ParseResult result = parser->next();
        if (result.status == loganalyzer::ParseStatus::Eof) {
            break;
        }
        analyzer.observe(result);
    }

    analysis = analyzer.finalize();
    analysis.input_format = parser->format_name();
#endif

    const auto processing_end = Clock::now();

    analysis.input_path = options.input_path;
    analysis.processing_seconds =
        chrono::duration<double>(processing_end - processing_start).count();
    analysis.total_seconds =
        chrono::duration<double>(processing_end - program_start).count();

    if (options.quiet && options.output_path.empty()) {
        cout << "processed=" << analysis.records_read
             << " valid=" << analysis.valid_records
             << " malformed=" << analysis.malformed_records
             << " findings=" << analysis.findings.size()
             << " processing_seconds=" << fixed << setprecision(6)
             << analysis.processing_seconds << "\n";
        return 0;
    }

    ofstream output_file;
    ostream* output = &cout;
    if (!options.output_path.empty() && options.output_path != "-") {
        output_file.open(options.output_path);
        if (!output_file.is_open()) {
            cerr << "error: cannot open output file: " << options.output_path << "\n";
            return 1;
        }
        output = &output_file;
    }

    loganalyzer::write_report(*output, analysis, options.report_format);
    if (!*output) {
        cerr << "error: failed while writing the report\n";
        return 1;
    }

    if (output_file.is_open()) {
        output_file.close();
        if (output_file.fail()) {
            cerr << "error: failed while closing the output file\n";
            return 1;
        }
    }
    return 0;
}
