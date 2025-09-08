#include "entropy.h"
#include <fstream>
#include <vector>
#include <cmath>
#include <algorithm>

namespace fidel_av {

double calculate_entropy(const std::string& file_path) {
    std::ifstream file(file_path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot open file: " + file_path);
    }

    // Read entire file into memory
    file.seekg(0, std::ios::end);
    size_t file_size = file.tellg();
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> data(file_size);
    file.read(reinterpret_cast<char*>(data.data()), file_size);

    return calculate_entropy(data);
}

double calculate_entropy(const std::vector<uint8_t>& data) {
    return calculate_entropy(data.data(), data.size());
}

double calculate_entropy(const uint8_t* data, size_t length) {
    if (length == 0) {
        return 0.0;
    }

    // Count frequency of each byte value
    int frequency[256] = {0};
    for (size_t i = 0; i < length; i++) {
        frequency[data[i]]++;
    }

    // Calculate Shannon entropy
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (frequency[i] > 0) {
            double probability = static_cast<double>(frequency[i]) / length;
            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

} // namespace fidel_av
