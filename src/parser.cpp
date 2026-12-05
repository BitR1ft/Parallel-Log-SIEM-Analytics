#include "log_analyzer/parser.hpp"

#include <algorithm>
#include <fstream>
#include <string>

using namespace std;

namespace loganalyzer {
namespace {

string extension_of(const string& path) {
    const size_t slash = path.find_last_of("/\\");
    const size_t dot = path.find_last_of('.');
    if (dot == string::npos || (slash != string::npos && dot < slash)) {
        return {};
    }
    return to_lower(path.substr(dot));
}

string strip_bom(const string& text) {
    if (text.size() >= 3 &&
        static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        return text.substr(3);
    }
    return text;
}

bool starts_with_month(const string& line) {
    if (line.size() < 3) {
        return false;
    }
    const string prefix = to_lower(line.substr(0, 3));
    static const char* months[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                   "jul", "aug", "sep", "oct", "nov", "dec"};
    for (const char* month : months) {
        if (prefix == month) {
            return true;
        }
    }
    return false;
}

bool detect_format(const string& path, string& detected, string& error) {
    const string extension = extension_of(path);
    if (extension == ".csv") {
        detected = "csv";
        return true;
    }
    if (extension == ".log" || extension == ".syslog") {
        detected = "syslog";
        return true;
    }

    ifstream input(path);
    if (!input.is_open()) {
        error = "cannot open input file: " + path;
        return false;
    }

    string line;
    while (getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        line = trim(strip_bom(line));
        if (line.empty()) {
            continue;
        }
        if (line[0] == '<' && line.find('>') != string::npos) {
            detected = "syslog";
            return true;
        }
        if (starts_with_month(line)) {
            detected = "syslog";
            return true;
        }
        if (line.find(',') != string::npos) {
            detected = "csv";
            return true;
        }
        detected = "csv";
        return true;
    }

    // An empty file is valid; CSV is the least surprising default.
    detected = "csv";
    return true;
}

}

unique_ptr<LogParser> create_parser(const string& path,
                                    const string& requested_format,
                                    const AnalysisConfig& config,
                                    string& error) {
    string format = to_lower(trim(requested_format));
    if (format.empty() || format == "auto") {
        if (!detect_format(path, format, error)) {
            return nullptr;
        }
    }

    if (format == "csv") {
        return create_csv_parser(path, config, error);
    }
    if (format == "syslog") {
        return create_syslog_parser(path, config, error);
    }

    error = "unsupported input format '" + requested_format +
            "' (expected auto, csv or syslog)";
    return nullptr;
}

}
