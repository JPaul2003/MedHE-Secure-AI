#include "ml/sigmoid.hpp"

#include <cmath>
#include <stdexcept>

void run_sigmoid_tests() {
    constexpr int sample_count = 8000;
    for (int i = 0; i <= sample_count; ++i) {
        const double value = -4.0 + 8.0 * static_cast<double>(i) / sample_count;
        const double approximation = medhe::ml::polynomial_sigmoid(value);
        if (!std::isfinite(approximation) || approximation < 0.0 || approximation > 1.0) {
            throw std::runtime_error("Polynomial sigmoid escaped its documented input range.");
        }
        const double exact = 1.0 / (1.0 + std::exp(-value));
        if (std::abs(approximation - exact) > 0.048) {
            throw std::runtime_error("Polynomial sigmoid approximation error exceeded 0.048.");
        }
    }
    if (std::abs(medhe::ml::polynomial_sigmoid(0.0) - 0.5) > 1e-12) {
        throw std::runtime_error("Polynomial sigmoid must equal 0.5 at zero.");
    }
}