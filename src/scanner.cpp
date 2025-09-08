#include "scanner.h"
#include "hashing.h"
#include "entropy.h"
#include "filetype.h"
#include "signature.h"
#include "quarantine.h"
#include <fstream>
#include <filesystem>
#include <memory>

namespace fidel_av {

namespace fs = std::filesystem;

class ScannerImpl : public Scanner {
public:
    ScannerImpl() 
        : file_type_detector_(), 
          signature_db_(),
          quarantine_manager_() {
    }
    
    ScanResult scan_file(const std::string& file_path) override {
        ScanResult result;
        result.file_path = file_path;
        
        try {
            // Basic file checks
            if (!fs::exists(file_path)) {
                result.verdict = ScanVerdict::CLEAN;
                result.details = "File does not exist";
                return result;
            }
            
            if (!fs::is_regular_file(file_path)) {
                result.verdict = ScanVerdict::CLEAN;
                result.details = "Not a regular file";
                return result;
            }
            
            // Get file information
            result.file_type = file_type_detector_.detect_file_type(file_path);
            result.sha256_hash = compute_sha256(file_path);
            result.entropy = calculate_entropy(file_path);
            
            // Check for signature matches
            auto signature_matches = signature_db_.match_signatures(file_path);
            if (!signature_matches.empty()) {
                result.verdict = ScanVerdict::MATCHED_SIGNATURE;
                result.matched_signature = signature_matches[0].name;
                result.details = "Matched signature: " + signature_matches[0].name;
                return result;
            }
            
            // Check entropy for suspicious files
            if (result.entropy > entropy_thresholds::VERY_HIGH) {
                result.verdict = ScanVerdict::SUSPICIOUS;
                result.details = "High entropy detected (possible encrypted/compressed content)";
                return result;
            }
            
            // Check file type vs extension mismatch
            if (!file_type_detector_.type_matches_extension(file_path, result.file_type)) {
                result.verdict = ScanVerdict::SUSPICIOUS;
                result.details = "File type does not match extension";
                return result;
            }
            
            // File is clean
            result.verdict = ScanVerdict::CLEAN;
            result.details = "No threats detected";
            
        } catch (const std::exception& e) {
            result.verdict = ScanVerdict::SUSPICIOUS;
            result.details = "Error during scan: " + std::string(e.what());
        }
        
        return result;
    }
    
    std::vector<ScanResult> scan_directory(const std::string& directory_path, bool recursive) override {
        std::vector<ScanResult> results;
        
        try {
            if (!fs::exists(directory_path) || !fs::is_directory(directory_path)) {
                ScanResult error_result;
                error_result.verdict = ScanVerdict::CLEAN;
                error_result.details = "Directory does not exist or is not a directory";
                results.push_back(error_result);
                return results;
            }
            
            auto scan_func = [&](const fs::path& path) {
                if (fs::is_regular_file(path)) {
                    results.push_back(scan_file(path.string()));
                }
            };
            
            if (recursive) {
                for (const auto& entry : fs::recursive_directory_iterator(directory_path)) {
                    scan_func(entry.path());
                }
            } else {
                for (const auto& entry : fs::directory_iterator(directory_path)) {
                    scan_func(entry.path());
                }
            }
            
        } catch (const std::exception& e) {
            ScanResult error_result;
            error_result.verdict = ScanVerdict::SUSPICIOUS;
            error_result.details = "Error scanning directory: " + std::string(e.what());
            results.push_back(error_result);
        }
        
        return results;
    }
    
    bool update_signatures(const std::string& signature_path) override {
        if (!signature_path.empty()) {
            return signature_db_.load_from_file(signature_path);
        }
        
        // Default signature path
        return signature_db_.load_from_file("signatures/default_signatures.json");
    }
    
    bool quarantine_file(const std::string& file_path, const std::string& reason) {
        return quarantine_manager_.quarantine_file(file_path, reason);
    }
    
private:
    FileTypeDetector file_type_detector_;
    SignatureDatabase signature_db_;
    QuarantineManager quarantine_manager_;
};

std::unique_ptr<Scanner> create_scanner() {
    return std::make_unique<ScannerImpl>();
}

} // namespace fidel_av
