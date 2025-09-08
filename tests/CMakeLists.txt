# Tests configuration for Fidel Antivirus

# Add test executable
add_executable(fidel_av_tests
    test_hashing.cpp
)

# Link with main library and testing framework
target_link_libraries(fidel_av_tests
    fidel_av
    OpenSSL::Crypto
    nlohmann_json::nlohmann_json
    gtest_main
)

# Add test cases
add_test(NAME TestHashing COMMAND fidel_av_tests --gtest_filter="HashingTest.*")
