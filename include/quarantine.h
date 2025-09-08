#ifndef FIDEL_ANTIVIRUS_QUARANTINE_H
#define FIDEL_ANTIVIRUS_QUARANTINE_H

#include <string>
#include <vector>

namespace fidel_av {

// Quarantine manager
class QuarantineManager {
public:
    QuarantineManager();
    
    // Initialize quarantine directory
    bool initialize(const std::string& quarantine_path = "");
    
    // Quarantine a file
    bool quarantine_file(const std::string& file_path, const std::string& reason = "");
    
    // Restore a file from quarantine
    bool restore_file(const std::string& quarantined_file_id, const std::string& destination_path = "");
    
    // List all quarantined files
    std::vector<std::string> list_quarantined_files() const;
    
    // Get quarantine information for a file
    std::string get_quarantine_info(const std::string& quarantined_file_id) const;
    
    // Clean quarantine directory (remove old files)
    bool clean_quarantine(int max_age_days = 30);
    
    // Get quarantine directory path
    std::string get_quarantine_path() const;

private:
    std::string quarantine_path_;
    
    // Generate unique quarantine file ID
    std::string generate_quarantine_id(const std::string& original_path) const;
    
    // Create quarantine metadata file
    bool create_metadata_file(const std::string& quarantined_path, 
                             const std::string& original_path, 
                             const std::string& reason) const;
    
    // Read quarantine metadata
    bool read_metadata_file(const std::string& quarantined_path,
                           std::string& original_path,
                           std::string& reason,
                           std::string& quarantine_date) const;
};

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_QUARANTINE_H
