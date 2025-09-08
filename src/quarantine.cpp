#include "quarantine.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <filesystem>
#include <openssl/sha.h>

namespace fidel_av {

namespace fs = std::filesystem;

QuarantineManager::QuarantineManager() {
    // Default quarantine path
    quarantine_path_ = "quarantine";
}

bool QuarantineManager::initialize(const std::string& quarantine_path) {
    if (!quarantine_path.empty()) {
        quarantine_path_ = quarantine_path;
    }
    
    try {
        // Create quarantine directory if it doesn't exist
        fs::create_directories(quarantine_path_);
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

bool QuarantineManager::quarantine_file(const std::string& file_path, const std::string& reason) {
    if (!initialize()) {
        return false;
    }
    
    try {
        fs::path source_path(file_path);
        if (!fs::exists(source_path)) {
            return false;
        }
        
        // Generate quarantine ID
        std::string quarantine_id = generate_quarantine_id(file_path);
        fs::path dest_path = fs::path(quarantine_path_) / quarantine_id;
        
        // Move file to quarantine
        fs::rename(source_path, dest_path);
        
        // Create metadata file
        return create_metadata_file(dest_path.string(), file_path, reason);
        
    } catch (const std::exception& e) {
        return false;
    }
}

bool QuarantineManager::restore_file(const std::string& quarantined_file_id, const std::string& destination_path) {
    try {
        fs::path source_path = fs::path(quarantine_path_) / quarantined_file_id;
        if (!fs::exists(source_path)) {
            return false;
        }
        
        std::string original_path, reason, quarantine_date;
        if (!read_metadata_file(source_path.string(), original_path, reason, quarantine_date)) {
            return false;
        }
        
        fs::path dest_path = destination_path.empty() ? original_path : destination_path;
        
        // Ensure destination directory exists
        fs::create_directories(dest_path.parent_path());
        
        // Restore file
        fs::rename(source_path, dest_path);
        
        // Remove metadata file
        fs::path meta_path = source_path.string() + ".meta";
        if (fs::exists(meta_path)) {
            fs::remove(meta_path);
        }
        
        return true;
        
    } catch (const std::exception& e) {
        return false;
    }
}

std::vector<std::string> QuarantineManager::list_quarantined_files() const {
    std::vector<std::string> files;
    
    try {
        for (const auto& entry : fs::directory_iterator(quarantine_path_)) {
            if (entry.is_regular_file() && entry.path().extension() != ".meta") {
                files.push_back(entry.path().filename().string());
            }
        }
    } catch (const std::exception& e) {
        // Directory might not exist
    }
    
    return files;
}

std::string QuarantineManager::get_quarantine_info(const std::string& quarantined_file_id) const {
    try {
        fs::path file_path = fs::path(quarantine_path_) / quarantined_file_id;
        if (!fs::exists(file_path)) {
            return "File not found in quarantine";
        }
        
        std::string original_path, reason, quarantine_date;
        if (!read_metadata_file(file_path.string(), original_path, reason, quarantine_date)) {
            return "No metadata available";
        }
        
        std::stringstream ss;
        ss << "Quarantined File: " << quarantined_file_id << "\n"
           << "Original Path: " << original_path << "\n"
           << "Reason: " << reason << "\n"
           << "Quarantine Date: " << quarantine_date << "\n"
           << "File Size: " << fs::file_size(file_path) << " bytes";
        
        return ss.str();
        
    } catch (const std::exception& e) {
        return "Error retrieving quarantine information";
    }
}

bool QuarantineManager::clean_quarantine(int max_age_days) {
    if (!initialize()) {
        return false;
    }
    
    try {
        auto now = fs::file_time_type::clock::now();
        bool cleaned = false;
        
        for (const auto& entry : fs::directory_iterator(quarantine_path_)) {
            if (entry.is_regular_file()) {
                auto last_write = fs::last_write_time(entry);
                auto age = std::chrono::duration_cast<std::chrono::hours>(now - last_write);
                
                if (age > std::chrono::hours(24 * max_age_days)) {
                    fs::remove(entry.path());
                    
                    // Remove metadata file if it exists
                    fs::path meta_path = entry.path().string() + ".meta";
                    if (fs::exists(meta_path)) {
                        fs::remove(meta_path);
                    }
                    
                    cleaned = true;
                }
            }
        }
        
        return cleaned;
        
    } catch (const std::exception& e) {
        return false;
    }
}

std::string QuarantineManager::get_quarantine_path() const {
    return quarantine_path_;
}

std::string QuarantineManager::generate_quarantine_id(const std::string& original_path) const {
    // Use SHA-256 of original path + timestamp for unique ID
    auto now = std::chrono::system_clock::now();
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count();
    
    std::string input = original_path + std::to_string(timestamp);
    
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, input.c_str(), input.size());
    
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_Final(hash, &sha256);
    
    std::stringstream ss;
    for (int i = 0; i < 8; i++) { // Use first 8 bytes for shorter ID
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    }
    
    return ss.str();
}

bool QuarantineManager::create_metadata_file(const std::string& quarantined_path, 
                                           const std::string& original_path, 
                                           const std::string& reason) const {
    try {
        std::ofstream meta_file(quarantined_path + ".meta");
        if (!meta_file) {
            return false;
        }
        
        auto now = std::chrono::system_clock::now();
        std::time_t now_time = std::chrono::system_clock::to_time_t(now);
        
        meta_file << "original_path=" << original_path << "\n"
                 << "reason=" << reason << "\n"
                 << "quarantine_date=" << std::ctime(&now_time);
        
        return true;
        
    } catch (const std::exception& e) {
        return false;
    }
}

bool QuarantineManager::read_metadata_file(const std::string& quarantined_path,
                                         std::string& original_path,
                                         std::string& reason,
                                         std::string& quarantine_date) const {
    try {
        std::ifstream meta_file(quarantined_path + ".meta");
        if (!meta_file) {
            return false;
        }
        
        std::string line;
        while (std::getline(meta_file, line)) {
            size_t equals_pos = line.find('=');
            if (equals_pos != std::string::npos) {
                std::string key = line.substr(0, equals_pos);
                std::string value = line.substr(equals_pos + 1);
                
                if (key == "original_path") {
                    original_path = value;
                } else if (key == "reason") {
                    reason = value;
                } else if (key == "quarantine_date") {
                    quarantine_date = value;
                }
            }
        }
        
        return !original_path.empty();
        
    } catch (const std::exception& e) {
        return false;
    }
}

} // namespace fidel_av
