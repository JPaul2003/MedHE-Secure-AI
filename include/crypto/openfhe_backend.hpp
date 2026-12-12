#pragma once

#include "crypto/key_manager.hpp"

namespace medhe::crypto {

// Backend CKKS basé sur OpenFHE. La sigmoïde est approchée par un polynôme.
class OpenFheBackend final : public HomomorphicBackend {
public:
    KeyPair generate_key_pair(std::size_t feature_count) const override;
    CiphertextPtr encrypt(const std::vector<double>& values,
                          const PublicKey& public_key) const override;
    CiphertextPtr evaluate_logistic(const Ciphertext& encrypted_features,
                                    const std::vector<double>& weights,
                                    double bias,
                                    const EvaluationKeys& evaluation_keys) const override;
    std::vector<double> decrypt(const Ciphertext& ciphertext,
                                const SecretKey& secret_key) const override;
};

}