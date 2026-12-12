#include "ml/sigmoid.hpp"

#include <cmath>

namespace medhe::ml {

double sigmoid(const double value) {
    if (value >= 0.0) {
        return 1.0 / (1.0 + std::exp(-value));
    }
    const double exponential = std::exp(value);
    return exponential / (1.0 + exponential);
}

double polynomial_sigmoid(const double value) {
    return 0.5 + 0.19131 * value - 0.0045963 * value * value * value;
}

}