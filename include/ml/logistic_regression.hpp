#pragma once

#include <cstddef>
#include <vector>

namespace medhe::ml {

using Features = std::vector<std::vector<double>>;
using Labels = std::vector<int>;

struct ClassificationMetrics {
    double accuracy{};
    double precision{};
    double recall{};
    double f1_score{};
    double specificity{};
    double balanced_accuracy{};
    std::size_t true_negative{};
    std::size_t false_positive{};
    std::size_t false_negative{};
    std::size_t true_positive{};
};

class LogisticRegression {
public:
    void train(const Features& features,
               const Labels& labels,
               double learning_rate,
               std::size_t epochs,
               double l2_penalty = 0.0);

    double predict_probability(const std::vector<double>& features) const;
    int predict(const std::vector<double>& features, double threshold = 0.5) const;
    const std::vector<double>& weights() const;
    double bias() const;

private:
    std::vector<double> weights_;
    double bias_{};
};

ClassificationMetrics evaluate(const Labels& expected, const Labels& predicted);

}