#pragma once

#include <functional>
#include <vector>

namespace medhe::security {

using Predictor = std::function<double(const std::vector<double>&)>;

struct CascadeResult {
    double probability{};
    int prediction{};
    bool used_fallback{};
};

class Cascade {
public:
    Cascade(Predictor first_model,
            Predictor fallback_model,
            double confidence_threshold = 0.8,
            double classification_threshold = 0.5);

    CascadeResult predict(const std::vector<double>& features) const;

private:
    Predictor first_model_;
    Predictor fallback_model_;
    double confidence_threshold_;
    double classification_threshold_;
};

}