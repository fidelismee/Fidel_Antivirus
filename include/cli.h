#ifndef FIDEL_ANTIVIRUS_CLI_H
#define FIDEL_ANTIVIRUS_CLI_H

#include <string>
#include <vector>

namespace fidel_av {

// Command Line Interface parser and executor
class CLI {
public:
    CLI();
    
    // Parse command line arguments
    bool parse_arguments(int argc, char* argv[]);
    
    // Execute the parsed command
    int execute();
    
    // Get help message
    static std::string get_help();
    
    // Get version information
    static std::string get_version();

private:
    std::string command_;
    std::vector<std::string> arguments_;
    bool recursive_ = false;
    bool verbose_ = false;
    std::string output_format_ = "text";
    
    // Command handlers
    int handle_scan();
    int handle_update_signatures();
    int handle_list_signatures();
    int handle_quarantine_list();
    int handle_quarantine_restore();
    int handle_quarantine_clean();
    
    // Helper methods
    void print_scan_results(const std::vector<std::string>& results);
    void print_error(const std::string& message);
    void print_info(const std::string& message);
    
    // Validate file/directory paths
    bool validate_path(const std::string& path);
};

} // namespace fidel_av

#endif // FIDEL_ANTIVIRUS_CLI_H
