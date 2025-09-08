#include "cli.h"
#include "scanner.h"
#include <iostream>
#include <iomanip>
#include <algorithm>

namespace fidel_av {

CLI::CLI() {}

bool CLI::parse_arguments(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << get_help();
        return false;
    }
    
    command_ = argv[1];
    
    // Parse arguments
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        
        if (arg == "--recursive" || arg == "-r") {
            recursive_ = true;
        } else if (arg == "--verbose" || arg == "-v") {
            verbose_ = true;
        } else if (arg == "--format" || arg == "-f") {
            if (i + 1 < argc) {
                output_format_ = argv[++i];
            }
        } else if (arg == "--help" || arg == "-h") {
            std::cout << get_help();
            return false;
        } else if (arg == "--version") {
            std::cout << get_version();
            return false;
        } else {
            arguments_.push_back(arg);
        }
    }
    
    return true;
}

int CLI::execute() {
    if (command_ == "scan") {
        return handle_scan();
    } else if (command_ == "update-signatures") {
        return handle_update_signatures();
    } else if (command_ == "list-signatures") {
        return handle_list_signatures();
    } else if (command_ == "quarantine-list") {
        return handle_quarantine_list();
    } else if (command_ == "quarantine-restore") {
        return handle_quarantine_restore();
    } else if (command_ == "quarantine-clean") {
        return handle_quarantine_clean();
    } else {
        print_error("Unknown command: " + command_);
        std::cout << get_help();
        return 1;
    }
}

int CLI::handle_scan() {
    if (arguments_.empty()) {
        print_error("No file or directory specified for scanning");
        return 1;
    }
    
    auto scanner = create_scanner();
    std::vector<ScanResult> results;
    
    for (const auto& path : arguments_) {
        if (validate_path(path)) {
            if (fs::is_directory(path)) {
                auto dir_results = scanner->scan_directory(path, recursive_);
                results.insert(results.end(), dir_results.begin(), dir_results.end());
            } else {
                results.push_back(scanner->scan_file(path));
            }
        } else {
            print_error("Invalid path: " + path);
        }
    }
    
    // Print results
    std::vector<std::string> output_lines;
    for (const auto& result : results) {
        std::stringstream ss;
        ss << "File: " << result.file_path << "\n"
           << "Verdict: ";
        
        switch (result.verdict) {
            case ScanVerdict::CLEAN:
                ss << "CLEAN";
                break;
            case ScanVerdict::SUSPICIOUS:
                ss << "SUSPICIOUS";
                break;
            case ScanVerdict::MATCHED_SIGNATURE:
                ss << "INFECTED (Matched: " << result.matched_signature << ")";
                break;
        }
        
        ss << "\nType: " << result.file_type
           << "\nSHA-256: " << result.sha256_hash
           << "\nEntropy: " << std::fixed << std::setprecision(2) << result.entropy
           << "\nDetails: " << result.details
           << "\n" << std::string(50, '-') << "\n";
        
        output_lines.push_back(ss.str());
    }
    
    print_scan_results(output_lines);
    return 0;
}

int CLI::handle_update_signatures() {
    auto scanner = create_scanner();
    std::string signature_path = arguments_.empty() ? "" : arguments_[0];
    
    if (scanner->update_signatures(signature_path)) {
        print_info("Signature database updated successfully");
        return 0;
    } else {
        print_error("Failed to update signature database");
        return 1;
    }
}

int CLI::handle_list_signatures() {
    // This would list all available signatures
    print_info("Signature listing not yet implemented");
    return 0;
}

int CLI::handle_quarantine_list() {
    QuarantineManager qm;
    auto files = qm.list_quarantined_files();
    
    if (files.empty()) {
        print_info("No files in quarantine");
        return 0;
    }
    
    for (const auto& file : files) {
        std::cout << file << "\n";
    }
    
    return 0;
}

int CLI::handle_quarantine_restore() {
    if (arguments_.empty()) {
        print_error("No quarantine ID specified");
        return 1;
    }
    
    QuarantineManager qm;
    std::string destination = arguments_.size() > 1 ? arguments_[1] : "";
    
    if (qm.restore_file(arguments_[0], destination)) {
        print_info("File restored successfully");
        return 0;
    } else {
        print_error("Failed to restore file");
        return 1;
    }
}

int CLI::handle_quarantine_clean() {
    int max_age = 30; // default 30 days
    if (!arguments_.empty()) {
        try {
            max_age = std::stoi(arguments_[0]);
        } catch (...) {
            print_error("Invalid age parameter");
            return 1;
        }
    }
    
    QuarantineManager qm;
    if (qm.clean_quarantine(max_age)) {
        print_info("Quarantine cleaned successfully");
        return 0;
    } else {
        print_info("No files to clean or error occurred");
        return 0;
    }
}

std::string CLI::get_help() {
    return R"(
Fidel Antivirus - Command Line Interface

Usage:
  fidel_av <command> [options] [arguments]

Commands:
  scan <path> [path2...]     Scan file or directory
  update-signatures [path]   Update signature database
  list-signatures            List all available signatures
  quarantine-list            List quarantined files
  quarantine-restore <id> [dest] Restore file from quarantine
  quarantine-clean [days]    Clean old files from quarantine

Options:
  -r, --recursive            Scan directories recursively
  -v, --verbose              Enable verbose output
  -f, --format <format>      Output format (text, json)
  -h, --help                 Show this help message
  --version                  Show version information

Examples:
  fidel_av scan /path/to/file.exe
  fidel_av scan /path/to/directory --recursive
  fidel_av update-signatures
  fidel_av quarantine-list
)";
}

std::string CLI::get_version() {
    return "Fidel Antivirus v1.0.0\n";
}

void CLI::print_scan_results(const std::vector<std::string>& results) {
    for (const auto& result : results) {
        std::cout << result;
    }
}

void CLI::print_error(const std::string& message) {
    std::cerr << "ERROR: " << message << "\n";
}

void CLI::print_info(const std::string& message) {
    std::cout << "INFO: " << message << "\n";
}

bool CLI::validate_path(const std::string& path) {
    // Basic path validation
    if (path.empty()) {
        return false;
    }
    
    // Check if path contains invalid characters (basic check)
    if (path.find("..") != std::string::npos) {
        return false;
    }
    
    return true;
}

} // namespace fidel_av
