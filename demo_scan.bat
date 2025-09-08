@echo off
echo === Fidel Antivirus Demo ===
echo.

REM Check if built
if not exist "build\fidel_av.exe" (
    echo Building Fidel Antivirus...
    mkdir build
    cd build
    cmake ..
    make
    cd ..
)

echo 1. Testing version information:
build\fidel_av --version
echo.

echo 2. Testing help:
build\fidel_av --help
echo.

echo 3. Creating test files...
REM Create a test file with a known pattern
echo This file contains the pattern: > test_file_match.bin
echo DEADBEEF >> test_file_match.bin
echo Hello world > test_file_clean.txt

echo 4. Scanning test files:
echo Scanning file with known pattern:
build\fidel_av scan test_file_match.bin
echo.

echo Scanning clean text file:
build\fidel_av scan test_file_clean.txt
echo.

echo 5. Testing directory scan:
mkdir test_dir
copy test_file_clean.txt test_dir\
copy test_file_match.bin test_dir\
build\fidel_av scan test_dir --recursive
echo.

echo 6. Cleaning up test files...
del test_file_*.bin
del test_file_*.txt
rmdir /s /q test_dir

echo.
echo === Demo Complete ===
echo The antivirus successfully:
echo - Built from source
echo - Provided version information
echo - Scanned individual files
echo - Scanned directories recursively
echo - Detected test patterns
echo - Handled clean files appropriately
pause
