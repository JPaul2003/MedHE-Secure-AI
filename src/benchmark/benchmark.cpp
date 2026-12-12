#include "benchmark/benchmark.hpp"

#include <chrono>
#include <fstream>
#include <stdexcept>

namespace medhe::benchmark {

double measure_milliseconds(const std::function<void()>& operation) {
    const auto start = std::chrono::steady_clock::now();
    operation();
    const auto finish = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(finish - start).count();
}

void write_results_csv(const std::string& path,
                       const ml::ClassificationMetrics& metrics,
                       const Timing& timing) {
    std::ofstream output(path);
    if (!output) {
        throw std::runtime_error("Unable to open results CSV: " + path);
    }
    output << "metric,value,unit\n"
           << "accuracy," << metrics.accuracy << ",ratio\n"
           << "precision," << metrics.precision << ",ratio\n"
           << "recall," << metrics.recall << ",ratio\n"
           << "f1_score," << metrics.f1_score << ",ratio\n"
           << "specificity," << metrics.specificity << ",ratio\n"
           << "balanced_accuracy," << metrics.balanced_accuracy << ",ratio\n"
           << "true_negative," << metrics.true_negative << ",count\n"
           << "false_positive," << metrics.false_positive << ",count\n"
           << "false_negative," << metrics.false_negative << ",count\n"
           << "true_positive," << metrics.true_positive << ",count\n"
           << "training_time," << timing.training_ms << ",ms\n"
           << "inference_time," << timing.inference_ms << ",ms\n";
    if (!output) {
        throw std::runtime_error("Failed while writing results CSV: " + path);
    }
}

}