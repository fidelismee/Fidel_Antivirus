#ifndef FIDEL_ANTIVIRUS_FILETYPE_H
#define FIDEL_ANTIVIRUS_FILETYPE_H

#include <string>
#include <vector>
#include <unordered_map>

namespace fidel_av {

// File type detection using magic bytes
class FileTypeDetector {
public:
    FileTypeDetector();
    
    // Detect file type from file path
    std::string detect_file_type(const std::string& file_path);
    
    // Detect file type from memory buffer
    std::string detect_file_type(const std::vector<uint8_t>& data);
    
    // Detect file type from raw memory
    std::string detect_file_type(const uint8_t* data, size_t length);
    
    // Get file extension from path
    static std::string get_file_extension(const std::string& file_path);
    
    // Check if file type matches extension
    bool type_matches_extension(const std::string& file_path, const std::string& detected_type);

private:
    // Magic byte patterns for common file types
    std::unordered_map<std::string, std::vector<std::vector<uint8_t>>> magic_patterns_;
    
    // Initialize magic patterns
    void initialize_magic_patterns();
    
    // Check if data matches pattern (with wildcard support)
    bool matches_pattern(const uint8_t* data, const std::vector<uint8_t>& pattern);
};

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_FILETYPE_H
