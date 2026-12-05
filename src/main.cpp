// Sequential baseline driver for the Parallel Log and SIEM Analytics Engine.
// One process, one thread: no OpenMP, no MPI, no background workers.

#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/cli.hpp"
#include "log_analyzer/parser.hpp"
#include "log_analyzer/report.hpp"
#include "log_analyzer/types.hpp"

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    using Clock = std::chrono::steady_clock;

    const auto program_start = Clock::now();

    loganalyzer::CliOptions options;
    std::string error;
    if (!loganalyzer::parse_cli(argc, argv, options, error)) {
        std::cerr << "error: " << error << "\n\n";
        std::cerr << loganalyzer::usage_text();
        return 2;
    }

    if (options.show_help) {
        std::cout << loganalyzer::usage_text();
        return 0;
    }
    if (options.show_version) {
        std::cout << loganalyzer::version_text();
        return 0;
    }

    if (options.config.reference_year == 0) {
        options.config.reference_year = loganalyzer::current_utc_year();
    }

    const auto processing_start = Clock::now();

    std::string parser_error;
    auto parser = loganalyzer::create_parser(options.input_path,
                                             options.input_format,
                                             options.config,
                                             parser_error);
    if (!parser) {
        std::cerr << "error: " << parser_error << "\n";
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

    loganalyzer::AnalysisResult analysis = analyzer.finalize();
    const auto processing_end = Clock::now();

    analysis.input_path = options.input_path;
    analysis.input_format = parser->format_name();
    analysis.processing_seconds =
        std::chrono::duration<double>(processing_end - processing_start).count();
    analysis.total_seconds =
        std::chrono::duration<double>(processing_end - program_start).count();

    if (options.quiet && options.output_path.empty()) {
        std::cout << "processed=" << analysis.records_read
                  << " valid=" << analysis.valid_records
                  << " malformed=" << analysis.malformed_records
                  << " findings=" << analysis.findings.size()
                  << " processing_seconds=" << std::fixed << std::setprecision(6)
                  << analysis.processing_seconds << "\n";
        return 0;
    }

    std::ofstream output_file;
    std::ostream* output = &std::cout;
    if (!options.output_path.empty() && options.output_path != "-") {
        output_file.open(options.output_path);
        if (!output_file.is_open()) {
            std::cerr << "error: cannot open output file: " << options.output_path << "\n";
            return 1;
        }
        output = &output_file;
    }

    loganalyzer::write_report(*output, analysis, options.report_format);
    if (!*output) {
        std::cerr << "error: failed while writing the report\n";
        return 1;
    }

    if (output_file.is_open()) {
        output_file.close();
        if (output_file.fail()) {
            std::cerr << "error: failed while closing the output file\n";
            return 1;
        }
    }
    return 0;
}
