#include "hashing.h"
#include <gtest/gtest.h>
#include <vector>

namespace fidel_av {

class HashingTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Setup code if needed
    }
};

TEST_F(HashingTest, ComputeSHA256EmptyData) {
    std::vector<uint8_t> empty_data;
    std::string hash = compute_sha256(empty_data);
    
    // SHA-256 of empty string
    EXPECT_EQ(hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_F(HashingTest, ComputeSHA256SimpleString) {
    std::string test_string = "hello world";
    std::vector<uint8_t> data(test_string.begin(), test_string.end());
    std::string hash = compute_sha256(data);
    
    // SHA-256 of "hello world"
    EXPECT_EQ(hash, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
}

TEST_F(HashingTest, ComputeSHA256Consistency) {
    std::string test_data = "test data for consistency check";
    std::vector<uint8_t> data1(test_data.begin(), test_data.end());
    std::vector<uint8_t> data2(test_data.begin(), test_data.end());
    
    std::string hash1 = compute_sha256(data1);
    std::string hash2 = compute_sha256(data2);
    
    EXPECT_EQ(hash1, hash2);
}

} // namespace fidel_av

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
