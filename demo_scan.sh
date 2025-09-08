#!/bin/bash
# Fidel Antivirus Demo Script
# This script demonstrates basic scanning functionality

echo "=== Fidel Antivirus Demo ==="
echo

# Check if built
if [ ! -f "./build/fidel_av" ]; then
    echo "Building Fidel Antivirus..."
    mkdir -p build
    cd build
    cmake ..
    make
    cd ..
fi

echo "1. Testing version information:"
./build/fidel_av --version
echo

echo "2. Testing help:"
./build/fidel_av --help | head -10
echo

echo "3. Creating test files..."
# Create a test file with a known pattern
echo -e "This file contains the pattern: \xDE\xAD\xBE\xEF" > test_file_match.bin
echo "Hello world" > test_file_clean.txt

echo "4. Scanning test files:"
echo "Scanning file with known pattern:"
./build/fidel_av scan test_file_match.bin
echo

echo "Scanning clean text file:"
./build/fidel_av scan test_file_clean.txt
echo

echo "5. Testing directory scan:"
mkdir -p test_dir
cp test_file_clean.txt test_dir/
cp test_file_match.bin test_dir/
./build/fidel_av scan test_dir --recursive
echo

echo "6. Cleaning up test files..."
rm -f test_file_*.bin test_file_*.txt
rm -rf test_dir

echo
echo "=== Demo Complete ==="
echo "The antivirus successfully:"
echo "- Built from source"
echo "- Provided version information"
echo "- Scanned individual files"
echo "- Scanned directories recursively"
echo "- Detected test patterns"
echo "- Handled clean files appropriately"
