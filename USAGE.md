# Fidel Antivirus - Usage Guide

## Overview

Fidel Antivirus is a minimal, safe antivirus prototype designed for educational purposes. It provides basic file scanning capabilities using signature matching, entropy analysis, and file type detection.

## Installation

### Prerequisites
- CMake 3.12+
- C++17 compatible compiler
- OpenSSL development libraries
- Git

### Building from Source

```bash
# Clone the repository
git clone https://github.com/fidelismee/Fidel_Antivirus.git
cd Fidel_Antivirus

# Create build directory
mkdir build
cd build

# Configure and build
cmake ..
make

# Install (optional)
sudo make install
```

## Basic Usage

### Scanning Files

```bash
# Scan a single file
./fidel_av scan /path/to/file.exe

# Scan a directory recursively
./fidel_av scan /path/to/directory --recursive

# Scan multiple files/directories
./fidel_av scan file1.txt file2.exe /path/to/dir
```

### Signature Management

```bash
# Update signature database
./fidel_av update-signatures

# Update from specific file
./fidel_av update-signatures /path/to/signatures.json
```

### Quarantine Management

```bash
# List quarantined files
./fidel_av quarantine-list

# Restore file from quarantine
./fidel_av quarantine-restore <quarantine_id>

# Clean old files from quarantine (default: 30 days)
./fidel_av quarantine-clean 30
```

## Command Reference

### scan
Scans files or directories for threats.

**Options:**
- `--recursive, -r`: Scan directories recursively
- `--verbose, -v`: Enable verbose output
- `--format, -f <format>`: Output format (text/json)

### update-signatures
Updates the signature database from a JSON file.

**Arguments:**
- `[path]`: Optional path to signature file (default: signatures/default_signatures.json)

### quarantine-list
Lists all files currently in quarantine.

### quarantine-restore
Restores a file from quarantine.

**Arguments:**
- `<id>`: Quarantine file ID
- `[destination]`: Optional destination path

### quarantine-clean
Removes old files from quarantine.

**Arguments:**
- `[days]`: Maximum age in days (default: 30)

## Signature Database Format

The signature database uses JSON format with the following structure:

```json
[
    {
        "id": "unique_signature_id",
        "name": "Signature Name",
        "pattern": "HEX PATTERN WITH WILDCARDS",
        "description": "Signature description",
        "severity": "LOW|MEDIUM|HIGH|CRITICAL",
        "created_at": "ISO8601_TIMESTAMP"
    }
]
```

### Pattern Syntax
- Hex bytes separated by spaces: `DE AD BE EF`
- Wildcards: `??` matches any byte
- Example: `AA ?? BB ?? CC` matches AA followed by any byte, then BB, any byte, then CC

## Scan Results Interpretation

### Verdict Types
- **CLEAN**: No threats detected
- **SUSPICIOUS**: Suspicious characteristics found
- **MATCHED_SIGNATURE**: Known threat signature matched

### Suspicious Indicators
- High entropy (>7.5): Possible encrypted/compressed content
- File type/extension mismatch: Potential masquerading
- Signature matches: Known malicious patterns

## Safety Features

### No Network Connectivity
- No external signature updates
- No sample uploading
- Completely offline operation

### Safe Quarantine
- Files are moved, not deleted
- Metadata preserved for restoration
- Automatic cleanup of old files

### Synthetic Testing Only
- Uses only test patterns (DEADBEEF, CAFEBABE, etc.)
- No real malware samples
- Safe for educational use

## Integration Examples

### Basic Scan Script
```bash
#!/bin/bash
# Simple scan script
SCAN_RESULT=$(./fidel_av scan "$1" --format text)

if echo "$SCAN_RESULT" | grep -q "INFECTED"; then
    echo "Infection detected!"
    exit 1
else
    echo "Scan clean"
    exit 0
fi
```

### Automated Scanning
```bash
# Scan all new files in a directory
inotifywait -m -e create /path/to/watch | while read path action file; do
    ./fidel_av scan "$path$file"
done
```

## Troubleshooting

### Common Issues

1. **OpenSSL not found**: Install libssl-dev package
2. **CMake version too old**: Upgrade CMake to 3.12+
3. **Build failures**: Check compiler supports C++17

### Debug Mode
```bash
# Enable verbose output
./fidel_av scan file.exe --verbose

# Build with debug symbols
cmake .. -DCMAKE_BUILD_TYPE=Debug
make
```

## Contributing

### Adding New Signatures
1. Edit `signatures/default_signatures.json`
2. Follow the JSON format
3. Use only test patterns (no real malware)
4. Include proper description and severity

### Extending Functionality
1. Add new detection methods in appropriate modules
2. Update CLI interface for new commands
3. Add unit tests for new features

## License

This project is for educational purposes only. Use responsibly and ethically.
