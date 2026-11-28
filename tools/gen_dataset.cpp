// Deterministic synthetic CSV log generator for correctness and benchmark
// datasets.  The generator is deliberately separate from the analyzer so
// dataset generation time is never included in a timing measurement.

#include "log_analyzer/types.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <utility>
#include <vector>

using namespace std;

namespace {

string csv_escape(const string& text) {
    if (text.find_first_of(",\"\n\r") == string::npos) {
        return text;
    }
    string result = "\"";
    for (char c : text) {
        if (c == '"') {
            result += "\"\"";
        } else {
            result += c;
        }
    }
    result += '"';
    return result;
}

void append_row(string& buffer,
                int64_t timestamp,
                const string& ip,
                const string& event_type,
                const string& severity,
                const string& user,
                const string& message,
                const string& resource,
                const string& status) {
    buffer += loganalyzer::format_timestamp_utc(timestamp);
    buffer += ',';
    buffer += ip;
    buffer += ',';
    buffer += event_type;
    buffer += ',';
    buffer += severity;
    buffer += ',';
    buffer += user;
    buffer += ',';
    buffer += csv_escape(message);
    buffer += ',';
    buffer += resource;
    buffer += ',';
    buffer += status;
    buffer += '\n';
}

void append_row(vector<string>& rows,
                int64_t timestamp,
                const string& ip,
                const string& event_type,
                const string& severity,
                const string& user,
                const string& message,
                const string& resource,
                const string& status) {
    string row;
    append_row(row, timestamp, ip, event_type, severity, user, message, resource, status);
    rows.push_back(move(row));
}

string ip_for(uint64_t index) {
    const uint64_t block = index / 250;
    const uint64_t host = index % 250 + 1;
    return "10.0." + to_string(block) + "." + to_string(host);
}

void print_usage() {
    cout
        << "Usage: gen_dataset --records N --output FILE [options]\n"
        << "\n"
        << "Options:\n"
        << "  --records N       Number of data records (default: 100000)\n"
        << "  --output FILE     Output CSV path (required)\n"
        << "  --seed N          Deterministic random seed (default: 426)\n"
        << "  --start TIME      ISO-8601 start time (default: 2026-01-01T00:00:00Z)\n"
        << "  --days N          Time span in days (default: 30)\n"
        << "  --help, -h        Show this help\n";
}

bool parse_u64(const string& text, uint64_t& value) {
    if (text.empty() || text[0] == '-') {
        return false;
    }
    char* end = nullptr;
    const unsigned long long parsed = strtoull(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0') {
        return false;
    }
    value = static_cast<uint64_t>(parsed);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    uint64_t records = 100000;
    uint64_t seed = 426;
    uint64_t days = 30;
    string output_path;
    string start_text = "2026-01-01T00:00:00Z";

    for (int i = 1; i < argc; ++i) {
        const string argument = argv[i];
        if (argument == "--help" || argument == "-h") {
            print_usage();
            return 0;
        }
        if (i + 1 >= argc) {
            cerr << "error: missing value for " << argument << "\n";
            return 2;
        }
        const string value = argv[++i];
        if (argument == "--records") {
            if (!parse_u64(value, records)) {
                cerr << "error: invalid --records value\n";
                return 2;
            }
        } else if (argument == "--output") {
            output_path = value;
        } else if (argument == "--seed") {
            if (!parse_u64(value, seed)) {
                cerr << "error: invalid --seed value\n";
                return 2;
            }
        } else if (argument == "--start") {
            start_text = value;
        } else if (argument == "--days") {
            if (!parse_u64(value, days) || days == 0 || days > 3650) {
                cerr << "error: invalid --days value\n";
                return 2;
            }
        } else {
            cerr << "error: unknown option " << argument << "\n";
            return 2;
        }
    }

    if (output_path.empty()) {
        cerr << "error: --output is required\n";
        return 2;
    }

    loganalyzer::Timestamp start;
    if (!loganalyzer::parse_timestamp(start_text, 2026, start)) {
        cerr << "error: invalid --start timestamp\n";
        return 2;
    }

    ofstream output(output_path, ios::binary);
    if (!output.is_open()) {
        cerr << "error: cannot open output file: " << output_path << "\n";
        return 1;
    }

    string buffer;
    buffer.reserve(1 << 20);
    auto flush_if_needed = [&]() {
        if (buffer.size() >= (1u << 20)) {
            output.write(buffer.data(), static_cast<streamsize>(buffer.size()));
            buffer.clear();
        }
    };

    buffer += "timestamp,source_ip,event_type,severity,user,message,resource,status\n";

    // Build the deliberately injected anomaly records first.  They are
    // appended after the normal records; the analyzer sorts timestamps before
    // evaluating sliding windows, so input order is not assumed.
    vector<string> anomalies;
    anomalies.reserve(1200);

    const int64_t base_time = start.epoch_seconds;
    const int64_t span = static_cast<int64_t>(days) * 86400;

    // Five failed-login bursts (8 failures in about 2.5 minutes each).
    for (int burst = 0; burst < 5; ++burst) {
        const string ip = "10.9.0." + to_string(burst + 1);
        const int64_t burst_start = base_time + 5 * 86400 + 10 * 3600 + burst * 600;
        for (int event = 0; event < 8; ++event) {
            append_row(anomalies, burst_start + event * 20, ip, "login", "HIGH",
                       "attacker", "failed password for user attacker", "", "failure");
        }
    }

    // Three high-event-rate bursts (150 events in 30 seconds each).
    for (int burst = 0; burst < 3; ++burst) {
        const string ip = "10.9.1." + to_string(burst + 1);
        const int64_t burst_start = base_time + 10 * 86400 + 12 * 3600 + burst * 900;
        for (int event = 0; event < 150; ++event) {
            append_row(anomalies, burst_start + event / 5, ip, "access", "INFO",
                       "service", "access granted to /dashboard", "/dashboard", "success");
        }
    }

    // One error-spike minute: 300 errors in 60 seconds.
    {
        const int64_t spike_start = base_time + 12 * 86400 + 9 * 3600;
        for (int event = 0; event < 300; ++event) {
            append_row(anomalies, spike_start + event / 5, "10.9.2.1", "error", "HIGH",
                       "system", "service error code=500", "", "failure");
        }
    }

    // Restricted-resource bursts: 6 attempts per IP to /admin.
    for (int burst = 0; burst < 4; ++burst) {
        const string ip = "10.9.3." + to_string(burst + 1);
        const int64_t burst_start = base_time + 15 * 86400 + 14 * 3600 + burst * 600;
        for (int event = 0; event < 6; ++event) {
            append_row(anomalies, burst_start + event * 15, ip, "access", "MEDIUM",
                       "unknown", "access denied to /admin", "/admin", "denied");
        }
    }

    // Off-hours activity: 100 events around 02:00 UTC.
    {
        const int64_t off_start = base_time + 2 * 3600;
        for (int event = 0; event < 100; ++event) {
            append_row(anomalies, off_start + event * 6, "10.9.4.1", "login", "INFO",
                       "nightops", "login success", "", "success");
        }
    }

    const uint64_t anomaly_budget =
        min<uint64_t>(1200, records / 10);
    if (anomalies.size() > anomaly_budget) {
        anomalies.resize(static_cast<size_t>(anomaly_budget));
    }
    if (anomalies.size() > records) {
        anomalies.resize(static_cast<size_t>(records));
    }

    const uint64_t base_records =
        records - static_cast<uint64_t>(anomalies.size());

    mt19937_64 rng(seed);
    const char* users[] = {"alice", "bob", "carol", "dave", "erin", "frank",
                           "grace", "heidi", "ivan", "judy"};
    const char* resources[] = {"/dashboard", "/api/events", "/var/log/app.log",
                               "/home/alice/report.csv", "/admin", "/root",
                               "/etc/shadow", "/wp-admin"};

    for (uint64_t i = 0; i < base_records; ++i) {
        const uint64_t ip_index = rng() % 2000;
        const string ip = ip_for(ip_index);
        const int64_t jitter = static_cast<int64_t>(rng() % 120) - 60;
        const int64_t timestamp =
            base_time + (span * static_cast<int64_t>(i)) /
                            static_cast<int64_t>(base_records > 0 ? base_records : 1) +
            jitter;

        const unsigned bucket = static_cast<unsigned>(rng() % 100);
        string event_type = "system";
        string severity = "INFO";
        string message = "systemd service restarted";
        string resource;
        string status = "success";
        string user = users[rng() % 10];

        if (bucket < 40) {
            event_type = "login";
            if (rng() % 100 < 30) {
                severity = "HIGH";
                message = "login failed";
                status = "failure";
            } else {
                severity = "INFO";
                message = "login success";
                status = "success";
            }
        } else if (bucket < 60) {
            event_type = "access";
            resource = resources[rng() % 8];
            if (rng() % 100 < 20) {
                severity = "HIGH";
                message = "access denied";
                status = "denied";
            } else {
                severity = "INFO";
                message = "access granted";
                status = "success";
            }
        } else if (bucket < 75) {
            event_type = "firewall";
            if (rng() % 100 < 30) {
                severity = "MEDIUM";
                message = "firewall deny";
                status = "denied";
            } else {
                severity = "INFO";
                message = "firewall allow";
                status = "success";
            }
        } else if (bucket < 85) {
            event_type = "file";
            resource = resources[rng() % 8];
            severity = (rng() % 100 < 10) ? "LOW" : "INFO";
            message = "file read complete";
        } else if (bucket < 93) {
            event_type = "error";
            severity = (rng() % 100 < 20) ? "CRITICAL" : "HIGH";
            message = "service error code=500";
            status = "failure";
        } else if (bucket < 97) {
            event_type = "warning";
            severity = "MEDIUM";
            message = "warning: queue depth high";
        } else {
            event_type = "system";
            severity = "INFO";
            message = "systemd service restarted";
        }

        // Occasionally use a message containing a comma to exercise CSV
        // quoting in realistic data.
        if (rng() % 1000 == 0) {
            message += ", retry scheduled";
        }

        append_row(buffer, timestamp, ip, event_type, severity, user, message,
                   resource, status);
        flush_if_needed();
    }

    for (const string& row : anomalies) {
        buffer += row;
        flush_if_needed();
    }

    if (!buffer.empty()) {
        output.write(buffer.data(), static_cast<streamsize>(buffer.size()));
    }
    output.close();
    if (!output) {
        cerr << "error: failed while writing " << output_path << "\n";
        return 1;
    }

    cout << "generated=" << records << " seed=" << seed
         << " base=" << base_records
         << " anomalies=" << anomalies.size()
         << " output=" << output_path << "\n";
    return 0;
}