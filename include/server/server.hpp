#pragma once

#include "crypto/key_manager.hpp"

#include <vector>

namespace medhe::server {

struct LogisticModel {
    std::vector<double> weights;
    double bias{};
};

class InferenceServer {
public:
    InferenceServer(crypto::HomomorphicBackendPtr backend,
                    LogisticModel model,
                    crypto::EvaluationKeysPtr evaluation_keys);

    crypto::CiphertextPtr infer(const crypto::Ciphertext& encrypted_features) const;

private:
    crypto::HomomorphicBackendPtr backend_;
    LogisticModel model_;
    crypto::EvaluationKeysPtr evaluation_keys_;
};

}
