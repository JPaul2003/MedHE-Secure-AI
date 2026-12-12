#pragma once

#include <cstddef>
#include <string>

namespace medhe::crypto {

struct EncryptedInferenceRequest {
    std::size_t feature_count{};
    std::string evaluation_keys;
    std::string ciphertext;
};

std::string encode_inference_request(const EncryptedInferenceRequest& request);
EncryptedInferenceRequest decode_inference_request(const std::string& serialized);
std::string encode_base64(const std::string& value);
std::string decode_base64(const std::string& value);

}
