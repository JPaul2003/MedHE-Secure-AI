#include "crypto/decryptor.hpp"

#include <cmath>
#include <stdexcept>
#include <utility>

namespace medhe::crypto {

Decryptor::Decryptor(HomomorphicBackendPtr backend)
    : backend_(std::move(backend)) {
    if (!backend_) {
        throw std::invalid_argument("A homomorphic-encryption backend is required.");
    }
}

std::vector<double> Decryptor::decrypt(const Ciphertext& ciphertext,
                                       const SecretKey& secret_key) const {
    std::vector<double> values = backend_->decrypt(ciphertext, secret_key);
    if (values.empty()) {
        throw std::runtime_error("The homomorphic backend returned an empty plaintext.");
    }
    for (const double value : values) {
        if (!std::isfinite(value)) {
            throw std::runtime_error("The homomorphic backend returned a non-finite value.");
        }
    }
    return values;
}

}