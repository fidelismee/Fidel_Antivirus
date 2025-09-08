#ifndef FIDEL_ANTIVIRUS_SCANNER_H
#define FIDEL_ANTIVIRUS_SCANNER_H

#include <string>
#include <vector>
#include <memory>

namespace fidel_av {

// Scan verdict types
enum class ScanVerdict {
    CLEAN,
    SUSPICIOUS,
    MATCHED_SIGNATURE
};

// File scan result
struct ScanResult {
    ScanVerdict verdict;
    std::string file_path;
    std::string file_type;
    std::string sha256_hash;
    double entropy;
    std::string matched_signature;
    std::string details;
};

// Scanner interface
class Scanner {
public:
    virtual ~Scanner() = default;
    
    // Scan a single file
    virtual ScanResult scan_file(const std::string& file_path) = 0;
    
    // Scan a directory recursively
    virtual std::vector<ScanResult> scan_directory(const std::string& directory_path, bool recursive = true) = 0;
    
    // Update signature database
    virtual bool update_signatures(const std::string& signature_path = "") = 0;
};

// Factory function to create scanner instance
std::unique_ptr<Scanner> create_scanner();

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_SCANNER_H
