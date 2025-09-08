cmake_minimum_required(VERSION 3.12)
project(Fidel_Antivirus VERSION 1.0.0 LANGUAGES CXX)

# Set C++17 standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Project options
option(BUILD_TESTS "Build tests" ON)
option(BUILD_PYTHON_HELPERS "Build Python helper scripts" OFF)

# Include directories
include_directories(include)

# Add executable
add_executable(fidel_av
    src/main.cpp
    src/scanner.cpp
    src/hashing.cpp
    src/entropy.cpp
    src/filetype.cpp
    src/signature.cpp
    src/quarantine.cpp
)

# Find required libraries
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# Link libraries
target_link_libraries(fidel_av OpenSSL::Crypto)

# Add JSON library (nlohmann/json)
include(FetchContent)
FetchContent_Declare(
    json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.2
)
FetchContent_MakeAvailable(json)
target_link_libraries(fidel_av nlohmann_json::nlohmann_json)

# Build tests if enabled
if(BUILD_TESTS)
    enable_testing()
    
    # Download and setup Google Test
    include(FetchContent)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG release-1.12.1
    )
    FetchContent_MakeAvailable(googletest)
    
    add_subdirectory(tests)
endif()

# Install target
install(TARGETS fidel_av DESTINATION bin)
