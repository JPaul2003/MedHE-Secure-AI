#include "client/client.hpp"

#include "crypto/decryptor.hpp"
#include "crypto/encryptor.hpp"

#include <cmath>
#include <stdexcept>
#include <utility>

namespace medhe::client {

PrivateInferenceClient::PrivateInferenceClient(crypto::HomomorphicBackendPtr backend,
                                               crypto::KeyPair key_pair)
    : backend_(std::move(backend)),
      key_pair_(std::move(key_pair)) {
    if (!backend_) {
        throw std::invalid_argument("A homomorphic-encryption backend is required.");
    }
    if (!key_pair_.public_key || !key_pair_.secret_key) {
        throw std::invalid_argument("A complete client key pair is required.");
    }
}

std::vector<double> PrivateInferenceClient::infer(
    const std::vector<double>& features,
    const server::InferenceServer& server) const {
    for (const double value : features) {
        if (std::abs(value) > 1.0) {
            throw std::invalid_argument(
                "HE inference requires normalized input features in [-1, 1].");
        }
    }
    crypto::Encryptor encryptor(backend_);
    crypto::Decryptor decryptor(backend_);
    const crypto::CiphertextPtr encrypted_features =
        encryptor.encrypt(features, *key_pair_.public_key);
    const crypto::CiphertextPtr encrypted_result = server.infer(*encrypted_features);
    const std::vector<double> result =
        decryptor.decrypt(*encrypted_result, *key_pair_.secret_key);
    if (result.size() != 1) {
        throw std::runtime_error("Private logistic inference must return exactly one value.");
    }
    if (result.front() < 0.0 || result.front() > 1.0) {
        throw std::runtime_error("Decrypted prediction probability is outside [0, 1].");
    }
    return result;
}

}