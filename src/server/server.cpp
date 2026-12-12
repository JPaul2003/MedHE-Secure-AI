#include "server/server.hpp"

#include <cmath>
#include <stdexcept>
#include <utility>

namespace medhe::server {

InferenceServer::InferenceServer(crypto::HomomorphicBackendPtr backend,
                                 LogisticModel model,
                                 crypto::EvaluationKeysPtr evaluation_keys)
    : backend_(std::move(backend)),
      model_(std::move(model)),
      evaluation_keys_(std::move(evaluation_keys)) {
    if (!backend_) {
        throw std::invalid_argument("A homomorphic-encryption backend is required.");
    }
    if (!evaluation_keys_) {
        throw std::invalid_argument("Client-generated evaluation keys are required.");
    }
    if (model_.weights.empty()) {
        throw std::invalid_argument("The server model must have at least one weight.");
    }
    if (!std::isfinite(model_.bias)) {
        throw std::invalid_argument("Model bias must be finite.");
    }
    double maximum_absolute_logit = std::abs(model_.bias);
    for (const double weight : model_.weights) {
        if (!std::isfinite(weight)) {
            throw std::invalid_argument("Model weights must be finite.");
        }
        maximum_absolute_logit += std::abs(weight);
    }
    if (maximum_absolute_logit > 4.0) {
        throw std::invalid_argument(
            "Model logit bound exceeds the polynomial sigmoid's supported [-4, 4] range.");
    }
}

crypto::CiphertextPtr InferenceServer::infer(
    const crypto::Ciphertext& encrypted_features) const {
    crypto::CiphertextPtr result =
        backend_->evaluate_logistic(
            encrypted_features, model_.weights, model_.bias, *evaluation_keys_);
    if (!result) {
        throw std::runtime_error("The homomorphic backend returned an empty inference result.");
    }
    return result;
}

}