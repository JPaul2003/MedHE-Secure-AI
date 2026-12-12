#include "security/privacy_guard.hpp"

#include <cmath>
#include <stdexcept>

namespace medhe::security {

PrivacyGuard::PrivacyGuard(const InputLimits limits)
    : limits_(limits) {
    if (limits_.maximum_samples == 0 || limits_.maximum_features == 0 ||
        !std::isfinite(limits_.maximum_absolute_value) ||
        limits_.maximum_absolute_value <= 0.0) {
        throw std::invalid_argument("Privacy guard limits must be positive and finite.");
    }
}

void PrivacyGuard::validate_features(const ml::Features& features) const {
    if (features.empty() || features.size() > limits_.maximum_samples) {
        throw std::invalid_argument("Sample count is empty or exceeds the configured limit.");
    }
    if (features.front().empty() || features.front().size() > limits_.maximum_features) {
        throw std::invalid_argument("Feature count is empty or exceeds the configured limit.");
    }

    const std::size_t expected_features = features.front().size();
    for (const auto& row : features) {
        if (row.size() != expected_features) {
            throw std::invalid_argument("All samples must have the same feature count.");
        }
        for (const double value : row) {
            if (!std::isfinite(value) || std::abs(value) > limits_.maximum_absolute_value) {
                throw std::invalid_argument("A feature is non-finite or exceeds the configured range.");
            }
        }
    }
}

void PrivacyGuard::validate_dataset(const ml::Features& features,
                                    const ml::Labels& labels) const {
    validate_features(features);
    if (features.size() != labels.size()) {
        throw std::invalid_argument("Feature and label counts must match.");
    }
    for (const int label : labels) {
        if (label != 0 && label != 1) {
            throw std::invalid_argument("Labels must be binary (0 or 1).");
        }
    }
}

}