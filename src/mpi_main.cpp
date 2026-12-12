#include "log_analyzer/analyzer.hpp"
#include "log_analyzer/cli.hpp"
#include "log_analyzer/mpi.hpp"
#include "log_analyzer/report.hpp"
#include "log_analyzer/types.hpp"

#include <mpi.h>

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

using namespace std;

#ifdef USE_OPENMP
constexpr bool kHybridBuild = true;
#else
constexpr bool kHybridBuild = false;
#endif

int main(int argc, char** argv) {
    using Clock = chrono::steady_clock;

    if (MPI_Init(&argc, &argv) != MPI_SUCCESS) {
        cerr << "error: MPI initialization failed\n";
        return 1;
    }

    int rank = 0;
    int size = 1;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);

    const auto program_start = Clock::now();

    loganalyzer::CliOptions options;
    string error;
    if (!loganalyzer::parse_cli(argc, argv, options, error, true)) {
        if (rank == 0) {
            cerr << "error: " << error << "\n\n";
            cerr << loganalyzer::usage_text(kHybridBuild, true);
        }
        MPI_Finalize();
        return 2;
    }

    if (options.show_help) {
        if (rank == 0) {
            cout << loganalyzer::usage_text(kHybridBuild, true);
        }
        MPI_Finalize();
        return 0;
    }
    if (options.show_version) {
        if (rank == 0) {
            cout << loganalyzer::version_text(kHybridBuild, true);
        }
        MPI_Finalize();
        return 0;
    }

    if (options.config.reference_year == 0) {
        options.config.reference_year = loganalyzer::current_utc_year();
    }

    loganalyzer::MpiOptions mpi_options;
    mpi_options.threads = options.threads;
    mpi_options.chunk_bytes = options.chunk_bytes;

    const auto processing_start = Clock::now();
    loganalyzer::AnalysisResult analysis;
    if (!loganalyzer::analyze_mpi(options.input_path,
                                  options.input_format,
                                  options.config,
                                  mpi_options,
                                  rank,
                                  size,
                                  analysis,
                                  error)) {
        if (rank == 0) {
            cerr << "error: " << error << "\n";
        }
        MPI_Finalize();
        return 1;
    }
    const auto processing_end = Clock::now();

    if (rank == 0) {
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
        } else {
            ofstream output_file;
            ostream* output = &cout;
            if (!options.output_path.empty() && options.output_path != "-") {
                output_file.open(options.output_path);
                if (!output_file.is_open()) {
                    cerr << "error: cannot open output file: "
                         << options.output_path << "\n";
                    MPI_Finalize();
                    return 1;
                }
                output = &output_file;
            }

            loganalyzer::write_report(*output, analysis, options.report_format);
            if (!*output) {
                cerr << "error: failed while writing the report\n";
                MPI_Finalize();
                return 1;
            }

            if (output_file.is_open()) {
                output_file.close();
                if (output_file.fail()) {
                    cerr << "error: failed while closing the output file\n";
                    MPI_Finalize();
                    return 1;
                }
            }
        }
    }

    MPI_Finalize();
    return 0;
}
