#include "signature.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <nlohmann/json.hpp>

namespace fidel_av {

using json = nlohmann::json;

SignatureDatabase::SignatureDatabase() {
    // Initialize with some example signatures
    Signature test_sig1;
    test_sig1.id = "test_pattern_1";
    test_sig1.name = "Test Pattern 1";
    test_sig1.pattern = "DEADBEEF";
    test_sig1.description = "Test signature pattern for demonstration";
    test_sig1.severity = SignatureSeverity::LOW;
    test_sig1.created_at = "2024-01-01T00:00:00Z";
    
    Signature test_sig2;
    test_sig2.id = "test_pattern_2";
    test_sig2.name = "Test Pattern 2";
    test_sig2.pattern = "CAFEBABE";
    test_sig2.description = "Another test signature pattern";
    test_sig2.severity = SignatureSeverity::MEDIUM;
    test_sig2.created_at = "2024-01-01T00:00:00Z";
    
    signatures_.push_back(test_sig1);
    signatures_.push_back(test_sig2);
}

bool SignatureDatabase::load_from_file(const std::string& file_path) {
    try {
        std::ifstream file(file_path);
        if (!file) {
            return false;
        }
        
        json j;
        file >> j;
        
        signatures_.clear();
        for (const auto& item : j) {
            Signature sig;
            sig.id = item["id"];
            sig.name = item["name"];
            sig.pattern = item["pattern"];
            sig.description = item["description"];
            sig.severity = string_to_severity(item["severity"]);
            sig.created_at = item["created_at"];
            signatures_.push_back(sig);
        }
        
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

bool SignatureDatabase::save_to_file(const std::string& file_path) const {
    try {
        json j = json::array();
        for (const auto& sig : signatures_) {
            j.push_back({
                {"id", sig.id},
                {"name", sig.name},
                {"pattern", sig.pattern},
                {"description", sig.description},
                {"severity", severity_to_string(sig.severity)},
                {"created_at", sig.created_at}
            });
        }
        
        std::ofstream file(file_path);
        file << j.dump(4);
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

bool SignatureDatabase::add_signature(const Signature& signature) {
    // Check if signature with same ID already exists
    for (const auto& sig : signatures_) {
        if (sig.id == signature.id) {
            return false;
        }
    }
    
    signatures_.push_back(signature);
    return true;
}

bool SignatureDatabase::remove_signature(const std::string& id) {
    auto it = std::remove_if(signatures_.begin(), signatures_.end(),
        [&](const Signature& sig) { return sig.id == id; });
    
    if (it != signatures_.end()) {
        signatures_.erase(it, signatures_.end());
        return true;
    }
    
    return false;
}

std::vector<Signature> SignatureDatabase::match_signatures(const std::vector<uint8_t>& data) const {
    return match_signatures(data.data(), data.size());
}

std::vector<Signature> SignatureDatabase::match_signatures(const std::string& file_path) const {
    std::ifstream file(file_path, std::ios::binary);
    if (!file) {
        return {};
    }
    
    file.seekg(0, std::ios::end);
    size_t file_size = file.tellg();
    file.seekg(0, std::ios::beg);
    
    std::vector<uint8_t> data(file_size);
    file.read(reinterpret_cast<char*>(data.data()), file_size);
    
    return match_signatures(data);
}

std::vector<Signature> SignatureDatabase::match_signatures(const uint8_t* data, size_t length) const {
    std::vector<Signature> matches;
    
    for (const auto& signature : signatures_) {
        if (matches_signature(data, length, signature)) {
            matches.push_back(signature);
        }
    }
    
    return matches;
}

const std::vector<Signature>& SignatureDatabase::get_signatures() const {
    return signatures_;
}

void SignatureDatabase::clear() {
    signatures_.clear();
}

std::string SignatureDatabase::severity_to_string(SignatureSeverity severity) {
    switch (severity) {
        case SignatureSeverity::LOW: return "LOW";
        case SignatureSeverity::MEDIUM: return "MEDIUM";
        case SignatureSeverity::HIGH: return "HIGH";
        case SignatureSeverity::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}

SignatureSeverity SignatureDatabase::string_to_severity(const std::string& str) {
    if (str == "LOW") return SignatureSeverity::LOW;
    if (str == "MEDIUM") return SignatureSeverity::MEDIUM;
    if (str == "HIGH") return SignatureSeverity::HIGH;
    if (str == "CRITICAL") return SignatureSeverity::CRITICAL;
    return SignatureSeverity::LOW;
}

std::vector<uint8_t> SignatureDatabase::parse_pattern(const std::string& pattern) const {
    std::vector<uint8_t> result;
    std::stringstream ss(pattern);
    std::string token;
    
    while (ss >> token) {
        if (token == "??") {
            // Wildcard - we'll handle this in matching
            result.push_back(0xFF); // Use 0xFF as wildcard marker
        } else {
            try {
                uint8_t byte = static_cast<uint8_t>(std::stoul(token, nullptr, 16));
                result.push_back(byte);
            } catch (...) {
                // Invalid hex, treat as wildcard
                result.push_back(0xFF);
            }
        }
    }
    
    return result;
}

bool SignatureDatabase::matches_signature(const uint8_t* data, size_t length, const Signature& signature) const {
    auto pattern_bytes = parse_pattern(signature.pattern);
    
    if (pattern_bytes.empty() || length < pattern_bytes.size()) {
        return false;
    }
    
    for (size_t i = 0; i < pattern_bytes.size(); i++) {
        if (pattern_bytes[i] != 0xFF &&  // 0xFF is our wildcard marker
            data[i] != pattern_bytes[i]) {
            return false;
        }
    }
    
    return true;
}

// Signature member function implementations
json Signature::to_json() const {
    return {
        {"id", id},
        {"name", name},
        {"pattern", pattern},
        {"description", description},
        {"severity", SignatureDatabase::severity_to_string(severity)},
        {"created_at", created_at}
    };
}

Signature Signature::from_json(const json& j) {
    Signature sig;
    sig.id = j["id"];
    sig.name = j["name"];
    sig.pattern = j["pattern"];
    sig.description = j["description"];
    sig.severity = SignatureDatabase::string_to_severity(j["severity"]);
    sig.created_at = j["created_at"];
    return sig;
}

} // namespace fidel_av
