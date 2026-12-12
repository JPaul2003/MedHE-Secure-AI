#include "security/cascade.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string>
#include <utility>

namespace medhe::security {
namespace {

double checked_probability(const Predictor& predictor,
                           const std::vector<double>& features,
                           const char* model_name) {
    const double probability = predictor(features);
    if (!std::isfinite(probability) || probability < 0.0 || probability > 1.0) {
        throw std::runtime_error(std::string(model_name) +
                                 " returned a probability outside [0, 1].");
    }
    return probability;
}

}

Cascade::Cascade(Predictor first_model,
                 Predictor fallback_model,
                 const double confidence_threshold,
                 const double classification_threshold)
    : first_model_(std::move(first_model)),
      fallback_model_(std::move(fallback_model)),
      confidence_threshold_(confidence_threshold),
      classification_threshold_(classification_threshold) {
    if (!first_model_ || !fallback_model_) {
        throw std::invalid_argument("Both cascade models must be provided.");
    }
    if (!std::isfinite(confidence_threshold_) ||
        confidence_threshold_ < 0.5 || confidence_threshold_ > 1.0) {
        throw std::invalid_argument("Confidence threshold must be between 0.5 and 1.");
    }
    if (!std::isfinite(classification_threshold_) ||
        classification_threshold_ < 0.0 || classification_threshold_ > 1.0) {
        throw std::invalid_argument("Classification threshold must be between 0 and 1.");
    }
}

CascadeResult Cascade::predict(const std::vector<double>& features) const {
    double probability = checked_probability(first_model_, features, "First model");
    bool used_fallback = false;
    const double confidence = std::max(probability, 1.0 - probability);

    if (confidence < confidence_threshold_) {
        probability = checked_probability(fallback_model_, features, "Fallback model");
        used_fallback = true;
    }

    return {probability,
            probability >= classification_threshold_ ? 1 : 0,
            used_fallback};
}

}