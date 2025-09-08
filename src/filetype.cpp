#include "filetype.h"
#include <fstream>
#include <algorithm>
#include <cctype>

namespace fidel_av {

FileTypeDetector::FileTypeDetector() {
    initialize_magic_patterns();
}

void FileTypeDetector::initialize_magic_patterns() {
    // Common file type magic bytes
    magic_patterns_ = {
        {"PE Executable", {{0x4D, 0x5A}}},  // MZ header
        {"ELF Executable", {{0x7F, 0x45, 0x4C, 0x46}}},  // .ELF
        {"PDF Document", {{0x25, 0x50, 0x44, 0x46}}},  // %PDF
        {"ZIP Archive", {{0x50, 0x4B, 0x03, 0x04}}},  // PK..
        {"GZIP Archive", {{0x1F, 0x8B}}},
        {"PNG Image", {{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}}},
        {"JPEG Image", {{0xFF, 0xD8, 0xFF}}},
        {"GIF Image", {{0x47, 0x49, 0x46, 0x38}}},  // GIF8
        {"BMP Image", {{0x42, 0x4D}}},  // BM
        {"Windows Executable", {{0x4D, 0x5A}}},  // MZ
    };
}

std::string FileTypeDetector::detect_file_type(const std::string& file_path) {
    std::ifstream file(file_path, std::ios::binary);
    if (!file) {
        return "Unknown (Cannot open file)";
    }

    // Read first 512 bytes for magic number detection
    const size_t buffer_size = 512;
    std::vector<uint8_t> buffer(buffer_size);
    file.read(reinterpret_cast<char*>(buffer.data()), buffer_size);
    size_t bytes_read = file.gcount();

    return detect_file_type(buffer.data(), bytes_read);
}

std::string FileTypeDetector::detect_file_type(const std::vector<uint8_t>& data) {
    return detect_file_type(data.data(), data.size());
}

std::string FileTypeDetector::detect_file_type(const uint8_t* data, size_t length) {
    if (length == 0) {
        return "Empty File";
    }

    // Check against all known magic patterns
    for (const auto& [file_type, patterns] : magic_patterns_) {
        for (const auto& pattern : patterns) {
            if (length >= pattern.size() && matches_pattern(data, pattern)) {
                return file_type;
            }
        }
    }

    // Check for text files (first 128 bytes are printable ASCII)
    bool is_text = true;
    size_t check_length = std::min(length, static_cast<size_t>(128));
    for (size_t i = 0; i < check_length; i++) {
        if (data[i] < 32 || data[i] > 126) {
            if (data[i] != '\t' && data[i] != '\n' && data[i] != '\r') {
                is_text = false;
                break;
            }
        }
    }

    if (is_text) {
        return "Text File";
    }

    return "Unknown Binary";
}

bool FileTypeDetector::matches_pattern(const uint8_t* data, const std::vector<uint8_t>& pattern) {
    for (size_t i = 0; i < pattern.size(); i++) {
        if (data[i] != pattern[i]) {
            return false;
        }
    }
    return true;
}

std::string FileTypeDetector::get_file_extension(const std::string& file_path) {
    size_t dot_pos = file_path.find_last_of('.');
    if (dot_pos == std::string::npos) {
        return "";
    }
    
    std::string extension = file_path.substr(dot_pos + 1);
    std::transform(extension.begin(), extension.end(), extension.begin(),
                  [](unsigned char c) { return std::tolower(c); });
    return extension;
}

bool FileTypeDetector::type_matches_extension(const std::string& file_path, const std::string& detected_type) {
    std::string extension = get_file_extension(file_path);
    
    // Simple extension to type mapping
    if (extension == "exe" || extension == "dll") {
        return detected_type.find("Executable") != std::string::npos;
    } else if (extension == "pdf") {
        return detected_type.find("PDF") != std::string::npos;
    } else if (extension == "zip" || extension == "jar") {
        return detected_type.find("ZIP") != std::string::npos;
    } else if (extension == "gz" || extension == "tgz") {
        return detected_type.find("GZIP") != std::string::npos;
    } else if (extension == "png") {
        return detected_type.find("PNG") != std::string::npos;
    } else if (extension == "jpg" || extension == "jpeg") {
        return detected_type.find("JPEG") != std::string::npos;
    } else if (extension == "gif") {
        return detected_type.find("GIF") != std::string::npos;
    } else if (extension == "bmp") {
        return detected_type.find("BMP") != std::string::npos;
    }
    
    return true; // Unknown extensions are always considered matching
}

} // namespace fidel_av
