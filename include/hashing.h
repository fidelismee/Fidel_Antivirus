#ifndef FIDEL_ANTIVIRUS_HASHING_H
#define FIDEL_ANTIVIRUS_HASHING_H

#include <string>
#include <vector>

namespace fidel_av {

// Compute SHA-256 hash of a file
std::string compute_sha256(const std::string& file_path);

// Compute SHA-256 hash of memory buffer
std::string compute_sha256(const std::vector<uint8_t>& data);

// Compute SHA-256 hash of raw memory
std::string compute_sha256(const uint8_t* data, size_t length);

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_HASHING_H
