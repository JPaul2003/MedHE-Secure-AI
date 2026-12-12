#include "ml/logistic_regression.hpp"

#include <cmath>
#include <iostream>
#include <stdexcept>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_model_learns_separable_data() {
    const medhe::ml::Features features{{-2.0}, {-1.0}, {1.0}, {2.0}};
    const medhe::ml::Labels labels{0, 0, 1, 1};
    medhe::ml::LogisticRegression model;
    model.train(features, labels, 0.2, 300);
    require(model.predict({-1.0}) == 0, "Negative sample should be classified as 0.");
    require(model.predict({1.0}) == 1, "Positive sample should be classified as 1.");

    const auto metrics = medhe::ml::evaluate(labels, {0, 0, 1, 1});
    require(std::abs(metrics.accuracy - 1.0) < 1e-12, "Accuracy should be 1.");
    require(std::abs(metrics.f1_score - 1.0) < 1e-12, "F1-score should be 1.");
    require(std::abs(metrics.specificity - 1.0) < 1e-12,
            "Specificity should be 1 for perfect negative predictions.");
    require(std::abs(metrics.balanced_accuracy - 1.0) < 1e-12,
            "Balanced accuracy should be 1 for perfect predictions.");
}

void test_rejects_invalid_input() {
    medhe::ml::LogisticRegression model;
    bool rejected = false;
    try {
        model.train({{0.0}, {1.0}}, {0}, 0.1, 10);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "Mismatched feature and label counts must be rejected.");
}

void test_metrics_without_positive_predictions() {
    const auto metrics = medhe::ml::evaluate({0, 0}, {0, 0});
    require(metrics.precision == 0.0, "Precision must be zero without positive predictions.");
    require(metrics.recall == 0.0, "Recall must be zero without positive labels.");
    require(metrics.f1_score == 0.0, "F1-score must be zero when precision and recall are zero.");
}

}

void run_inference_tests() {
    test_model_learns_separable_data();
    test_rejects_invalid_input();
    test_metrics_without_positive_predictions();
}