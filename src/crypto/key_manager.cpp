#include "crypto/key_manager.hpp"

#include <stdexcept>
#include <utility>

namespace medhe::crypto {

KeyManager::KeyManager(HomomorphicBackendPtr backend)
    : backend_(std::move(backend)) {
    if (!backend_) {
        throw std::invalid_argument("A homomorphic-encryption backend is required.");
    }
}

KeyPair KeyManager::generate_key_pair(const std::size_t feature_count) const {
    if (feature_count == 0) {
        throw std::invalid_argument("At least one encrypted feature is required.");
    }
    KeyPair keys = backend_->generate_key_pair(feature_count);
    if (!keys.public_key || !keys.secret_key || !keys.evaluation_keys) {
        throw std::runtime_error("The homomorphic backend returned an incomplete key pair.");
    }
    return keys;
}

}