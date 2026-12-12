#include "crypto/encryptor.hpp"

#include <cmath>
#include <stdexcept>
#include <utility>

namespace medhe::crypto {

Encryptor::Encryptor(HomomorphicBackendPtr backend)
    : backend_(std::move(backend)) {
    if (!backend_) {
        throw std::invalid_argument("A homomorphic-encryption backend is required.");
    }
}

CiphertextPtr Encryptor::encrypt(const std::vector<double>& values,
                                 const PublicKey& public_key) const {
    if (values.empty()) {
        throw std::invalid_argument("Cannot encrypt an empty feature vector.");
    }
    for (const double value : values) {
        if (!std::isfinite(value)) {
            throw std::invalid_argument("Values to encrypt must be finite.");
        }
    }

    CiphertextPtr ciphertext = backend_->encrypt(values, public_key);
    if (!ciphertext) {
        throw std::runtime_error("The homomorphic backend returned an empty ciphertext.");
    }
    return ciphertext;
}

}