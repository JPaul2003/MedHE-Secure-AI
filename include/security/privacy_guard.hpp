#pragma once

#include "ml/logistic_regression.hpp"

#include <cstddef>

namespace medhe::security {

struct InputLimits {
    std::size_t maximum_samples{100000};
    std::size_t maximum_features{1024};
    double maximum_absolute_value{1000000.0};
};

class PrivacyGuard {
public:
    explicit PrivacyGuard(InputLimits limits = {});

    void validate_features(const ml::Features& features) const;
    void validate_dataset(const ml::Features& features,
                          const ml::Labels& labels) const;

private:
    InputLimits limits_;
};

}