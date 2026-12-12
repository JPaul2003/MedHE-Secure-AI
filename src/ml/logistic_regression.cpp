#include "ml/logistic_regression.hpp"

#include "ml/sigmoid.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace medhe::ml {
namespace {

void validate_binary_labels(const Labels& labels) {
    for (const int label : labels) {
        if (label != 0 && label != 1) {
            throw std::invalid_argument("Labels must be binary (0 or 1).");
        }
    }
}

void validate_features(const Features& features) {
    if (features.empty() || features.front().empty()) {
        throw std::invalid_argument("Training features must not be empty.");
    }
    const auto feature_count = features.front().size();
    for (const auto& row : features) {
        if (row.size() != feature_count) {
            throw std::invalid_argument("All feature rows must have the same size.");
        }
        for (const double value : row) {
            if (!std::isfinite(value)) {
                throw std::invalid_argument("Feature values must be finite.");
            }
        }
    }
}

}

void LogisticRegression::train(const Features& features,
                               const Labels& labels,
                               const double learning_rate,
                               const std::size_t epochs,
                               const double l2_penalty) {
    validate_features(features);
    validate_binary_labels(labels);
    if (features.size() != labels.size()) {
        throw std::invalid_argument("Feature and label counts must match.");
    }
    if (!std::isfinite(learning_rate) || learning_rate <= 0.0) {
        throw std::invalid_argument("Learning rate must be finite and positive.");
    }
    if (epochs == 0) {
        throw std::invalid_argument("Epoch count must be positive.");
    }
    if (!std::isfinite(l2_penalty) || l2_penalty < 0.0) {
        throw std::invalid_argument("L2 penalty must be finite and non-negative.");
    }

    weights_.assign(features.front().size(), 0.0);
    bias_ = 0.0;
    const double sample_count = static_cast<double>(features.size());
    std::vector<double> gradients(weights_.size());

    for (std::size_t epoch = 0; epoch < epochs; ++epoch) {
        std::fill(gradients.begin(), gradients.end(), 0.0);
        double bias_gradient = 0.0;

        for (std::size_t sample = 0; sample < features.size(); ++sample) {
            double score = bias_;
            for (std::size_t feature = 0; feature < weights_.size(); ++feature) {
                score += weights_[feature] * features[sample][feature];
            }
            const double error = sigmoid(score) - static_cast<double>(labels[sample]);
            bias_gradient += error;
            for (std::size_t feature = 0; feature < weights_.size(); ++feature) {
                gradients[feature] += error * features[sample][feature];
            }
        }

        bias_ -= learning_rate * bias_gradient / sample_count;
        for (std::size_t feature = 0; feature < weights_.size(); ++feature) {
            const double gradient = gradients[feature] / sample_count +
                                    l2_penalty * weights_[feature];
            weights_[feature] -= learning_rate * gradient;
        }
    }
}

double LogisticRegression::predict_probability(const std::vector<double>& features) const {
    if (weights_.empty()) {
        throw std::logic_error("Model must be trained before prediction.");
    }
    if (features.size() != weights_.size()) {
        throw std::invalid_argument("Prediction feature count does not match the model.");
    }

    double score = bias_;
    for (std::size_t feature = 0; feature < weights_.size(); ++feature) {
        if (!std::isfinite(features[feature])) {
            throw std::invalid_argument("Feature values must be finite.");
        }
        score += weights_[feature] * features[feature];
    }
    return sigmoid(score);
}

int LogisticRegression::predict(const std::vector<double>& features,
                                const double threshold) const {
    if (!std::isfinite(threshold) || threshold < 0.0 || threshold > 1.0) {
        throw std::invalid_argument("Prediction threshold must be between 0 and 1.");
    }
    return predict_probability(features) >= threshold ? 1 : 0;
}

const std::vector<double>& LogisticRegression::weights() const {
    if (weights_.empty()) {
        throw std::logic_error("Model must be trained before reading its weights.");
    }
    return weights_;
}

double LogisticRegression::bias() const {
    if (weights_.empty()) {
        throw std::logic_error("Model must be trained before reading its bias.");
    }
    return bias_;
}

ClassificationMetrics evaluate(const Labels& expected, const Labels& predicted) {
    if (expected.empty() || expected.size() != predicted.size()) {
        throw std::invalid_argument("Expected and predicted labels must have equal non-zero size.");
    }
    validate_binary_labels(expected);
    validate_binary_labels(predicted);

    std::size_t true_positive = 0;
    std::size_t false_positive = 0;
    std::size_t false_negative = 0;
    std::size_t true_negative = 0;
    std::size_t correct = 0;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (expected[i] == predicted[i]) {
            ++correct;
        }
        if (expected[i] == 1 && predicted[i] == 1) {
            ++true_positive;
        } else if (expected[i] == 0 && predicted[i] == 1) {
            ++false_positive;
        } else if (expected[i] == 1 && predicted[i] == 0) {
            ++false_negative;
        } else {
            ++true_negative;
        }
    }

    const double precision = true_positive + false_positive == 0
                                 ? 0.0
                                 : static_cast<double>(true_positive) /
                                       static_cast<double>(true_positive + false_positive);
    const double recall = true_positive + false_negative == 0
                              ? 0.0
                              : static_cast<double>(true_positive) /
                                    static_cast<double>(true_positive + false_negative);
    const double f1_score = precision + recall == 0.0
                                ? 0.0
                                : 2.0 * precision * recall / (precision + recall);
    const double specificity = true_negative + false_positive == 0
                                   ? 0.0
                                   : static_cast<double>(true_negative) /
                                         static_cast<double>(true_negative + false_positive);

    return {static_cast<double>(correct) / static_cast<double>(expected.size()),
            precision,
            recall,
            f1_score,
            specificity,
            (recall + specificity) / 2.0,
            true_negative,
            false_positive,
            false_negative,
            true_positive};
}

}