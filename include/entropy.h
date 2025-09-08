#ifndef FIDEL_ANTIVIRUS_ENTROPY_H
#define FIDEL_ANTIVIRUS_ENTROPY_H

#include <string>
#include <vector>

namespace fidel_av {

// Calculate Shannon entropy of a file
double calculate_entropy(const std::string& file_path);

// Calculate Shannon entropy of memory buffer
double calculate_entropy(const std::vector<uint8_t>& data);

// Calculate Shannon entropy of raw memory
double calculate_entropy(const uint8_t* data, size_t length);

// Entropy thresholds for suspicious files
namespace entropy_thresholds {
    constexpr double VERY_LOW = 0.0;      // Empty or constant data
    constexpr double LOW = 2.0;           // Compressed or encrypted data
    constexpr double MEDIUM = 4.0;        // Normal executable/data
    constexpr double HIGH = 6.0;          // Highly random data
    constexpr double VERY_HIGH = 7.5;     // Encrypted/compressed data
}

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_ENTROPY_H
