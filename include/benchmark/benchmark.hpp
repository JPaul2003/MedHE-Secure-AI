#pragma once

#include "ml/logistic_regression.hpp"

#include <functional>
#include <string>

namespace medhe::benchmark {

struct Timing {
    double training_ms{};
    double inference_ms{};
};

double measure_milliseconds(const std::function<void()>& operation);
void write_results_csv(const std::string& path,
                       const ml::ClassificationMetrics& metrics,
                       const Timing& timing);

}