#pragma once

#include "ml/logistic_regression.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace medhe::ml {

class NeuralNetwork {
public:
    NeuralNetwork(std::size_t input_count,
                  std::size_t hidden_count,
                  std::uint32_t seed = 42);

    void train(const Features& features,
               const Labels& labels,
               double learning_rate,
               std::size_t epochs);

    double predict_probability(const std::vector<double>& features) const;
    int predict(const std::vector<double>& features, double threshold = 0.5) const;

private:
    std::size_t input_count_;
    std::vector<std::vector<double>> hidden_weights_;
    std::vector<double> hidden_biases_;
    std::vector<double> output_weights_;
    double output_bias_{};
    bool trained_{};
};

}