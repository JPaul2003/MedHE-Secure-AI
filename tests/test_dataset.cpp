#include "ml/dataset.hpp"
#include "ml/logistic_regression.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

}

void run_dataset_tests() {
    const std::string path = "medhe_test_dataset.csv";
    {
        std::ofstream output(path);
        output << "feature_a,feature_b,label\n"
               << "-0.8,0.2,0\n"
               << "0.7,-0.1,1\n"
               << "-0.4,0.5,0\n"
               << "0.5,0.3,1\n"
               << "-0.2,-0.7,0\n"
               << "0.9,0.4,1\n"
               << "-0.6,0.6,0\n"
               << "0.3,-0.8,1\n";
    }

    const auto loaded = medhe::ml::load_binary_csv(path);
    std::remove(path.c_str());
    require(loaded.features.size() == 8 && loaded.features.front().size() == 2,
            "CSV loader should read numeric features and a final binary label.");

    const auto split = medhe::ml::stratified_split(loaded, 0.25, 19);
    const auto repeated_split = medhe::ml::stratified_split(loaded, 0.25, 19);
    require(split.train.features.size() == 6 && split.test.features.size() == 2,
            "Stratified split should reserve the requested fraction for testing.");
    require(split.train.features == repeated_split.train.features &&
                split.test.features == repeated_split.test.features,
            "Stratified split should be reproducible for a fixed seed.");
    require(std::find(split.train.labels.begin(), split.train.labels.end(), 0) !=
                    split.train.labels.end() &&
                std::find(split.train.labels.begin(), split.train.labels.end(), 1) !=
                    split.train.labels.end(),
            "The training split should retain both label classes.");
    require(split.test.labels[0] != split.test.labels[1],
            "The test split should retain both label classes.");

    const auto synthetic_a = medhe::ml::generate_synthetic_dataset(100, 25);
    const auto synthetic_b = medhe::ml::generate_synthetic_dataset(100, 25);
    require(synthetic_a.features == synthetic_b.features &&
                synthetic_a.labels == synthetic_b.labels,
            "Synthetic data generation should be reproducible for a fixed seed.");

    const auto metrics = medhe::ml::evaluate({0, 0, 1, 1}, {0, 1, 1, 0});
    require(metrics.true_negative == 1 && metrics.false_positive == 1 &&
                metrics.false_negative == 1 && metrics.true_positive == 1,
            "Evaluation should report the complete confusion matrix.");
    require(metrics.specificity == 0.5 && metrics.balanced_accuracy == 0.5,
            "Evaluation should report specificity and balanced accuracy.");

    {
        std::ofstream output(path);
        output << "feature,label\n0.25,2\n";
    }
    bool rejected_invalid_label = false;
    try {
        static_cast<void>(medhe::ml::load_binary_csv(path));
    } catch (const std::invalid_argument&) {
        rejected_invalid_label = true;
    }
    std::remove(path.c_str());
    require(rejected_invalid_label, "CSV loader must reject labels other than 0 and 1.");
}
