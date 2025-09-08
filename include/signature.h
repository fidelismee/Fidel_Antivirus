#ifndef FIDEL_ANTIVIRUS_SIGNATURE_H
#define FIDEL_ANTIVIRUS_SIGNATURE_H

#include <string>
#include <vector>
#include <memory>

// Forward declaration for JSON
namespace nlohmann {
    class json;
}

namespace fidel_av {

// Signature severity levels
enum class SignatureSeverity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

// Signature database entry
struct Signature {
    std::string id;
    std::string name;
    std::string pattern;  // Hex pattern with wildcards
    std::string description;
    SignatureSeverity severity;
    std::string created_at;
    
    // Convert to JSON
    nlohmann::json to_json() const;
    
    // Convert from JSON
    static Signature from_json(const nlohmann::json& j);
};

// Signature database
class SignatureDatabase {
public:
    SignatureDatabase();
    
    // Load signatures from JSON file
    bool load_from_file(const std::string& file_path);
    
    // Save signatures to JSON file
    bool save_to_file(const std::string& file_path) const;
    
    // Add a signature
    bool add_signature(const Signature& signature);
    
    // Remove a signature by ID
    bool remove_signature(const std::string& id);
    
    // Check if data matches any signature
    std::vector<Signature> match_signatures(const std::vector<uint8_t>& data) const;
    
    // Check if file matches any signature
    std::vector<Signature> match_signatures(const std::string& file_path) const;
    
    // Get all signatures
    const std::vector<Signature>& get_signatures() const;
    
    // Clear all signatures
    void clear();
    
    // Convert severity to string
    static std::string severity_to_string(SignatureSeverity severity);
    
    // Convert string to severity
    static SignatureSeverity string_to_severity(const std::string& str);

private:
    std::vector<Signature> signatures_;
    
    // Parse hex pattern with wildcards
    std::vector<uint8_t> parse_pattern(const std::string& pattern) const;
    
    // Check if data matches signature pattern
    bool matches_signature(const std::vector<uint8_t>& data, const Signature& signature) const;
};

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_SIGNATURE_H
