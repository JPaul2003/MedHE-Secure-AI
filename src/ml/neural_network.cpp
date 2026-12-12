#include "ml/neural_network.hpp"

#include "ml/sigmoid.hpp"

#include <cmath>
#include <random>
#include <stdexcept>

namespace medhe::ml {
namespace {

void validate_training_data(const Features& features, const Labels& labels,
                            const std::size_t expected_feature_count) {
    if (features.empty() || features.size() != labels.size()) {
        throw std::invalid_argument("Training features and labels must have equal non-zero size.");
    }
    for (std::size_t sample = 0; sample < features.size(); ++sample) {
        if (features[sample].size() != expected_feature_count) {
            throw std::invalid_argument("Training feature count does not match the network.");
        }
        if (labels[sample] != 0 && labels[sample] != 1) {
            throw std::invalid_argument("Labels must be binary (0 or 1).");
        }
        for (const double value : features[sample]) {
            if (!std::isfinite(value)) {
                throw std::invalid_argument("Feature values must be finite.");
            }
        }
    }
}

void validate_prediction(const std::vector<double>& features,
                         const std::size_t expected_feature_count) {
    if (features.size() != expected_feature_count) {
        throw std::invalid_argument("Prediction feature count does not match the network.");
    }
    for (const double value : features) {
        if (!std::isfinite(value)) {
            throw std::invalid_argument("Feature values must be finite.");
        }
    }
}

}

NeuralNetwork::NeuralNetwork(const std::size_t input_count,
                             const std::size_t hidden_count,
                             const std::uint32_t seed)
    : input_count_(input_count),
      hidden_weights_(hidden_count, std::vector<double>(input_count)),
      hidden_biases_(hidden_count, 0.0),
      output_weights_(hidden_count, 0.0) {
    if (input_count == 0 || hidden_count == 0) {
        throw std::invalid_argument("Network input and hidden layer sizes must be positive.");
    }

    const double input_scale = std::sqrt(6.0 / static_cast<double>(input_count + hidden_count));
    const double output_scale = std::sqrt(6.0 / static_cast<double>(hidden_count + 1));
    std::mt19937 generator(seed);
    std::uniform_real_distribution<double> input_distribution(-input_scale, input_scale);
    std::uniform_real_distribution<double> output_distribution(-output_scale, output_scale);

    for (auto& hidden_weights : hidden_weights_) {
        for (double& weight : hidden_weights) {
            weight = input_distribution(generator);
        }
    }
    for (double& weight : output_weights_) {
        weight = output_distribution(generator);
    }
}

void NeuralNetwork::train(const Features& features,
                          const Labels& labels,
                          const double learning_rate,
                          const std::size_t epochs) {
    validate_training_data(features, labels, input_count_);
    if (!std::isfinite(learning_rate) || learning_rate <= 0.0) {
        throw std::invalid_argument("Learning rate must be finite and positive.");
    }
    if (epochs == 0) {
        throw std::invalid_argument("Epoch count must be positive.");
    }

    std::vector<double> hidden(hidden_weights_.size());
    std::vector<double> hidden_errors(hidden_weights_.size());
    for (std::size_t epoch = 0; epoch < epochs; ++epoch) {
        for (std::size_t sample = 0; sample < features.size(); ++sample) {
            for (std::size_t node = 0; node < hidden_weights_.size(); ++node) {
                double activation = hidden_biases_[node];
                for (std::size_t feature = 0; feature < input_count_; ++feature) {
                    activation += hidden_weights_[node][feature] * features[sample][feature];
                }
                hidden[node] = sigmoid(activation);
            }

            double output_activation = output_bias_;
            for (std::size_t node = 0; node < hidden.size(); ++node) {
                output_activation += output_weights_[node] * hidden[node];
            }
            const double probability = sigmoid(output_activation);
            const double output_error = probability - static_cast<double>(labels[sample]);

            for (std::size_t node = 0; node < hidden.size(); ++node) {
                hidden_errors[node] = output_error * output_weights_[node] *
                                      hidden[node] * (1.0 - hidden[node]);
            }

            output_bias_ -= learning_rate * output_error;
            for (std::size_t node = 0; node < hidden.size(); ++node) {
                output_weights_[node] -= learning_rate * output_error * hidden[node];
                hidden_biases_[node] -= learning_rate * hidden_errors[node];
                for (std::size_t feature = 0; feature < input_count_; ++feature) {
                    hidden_weights_[node][feature] -=
                        learning_rate * hidden_errors[node] * features[sample][feature];
                }
            }
        }
    }
    trained_ = true;
}

double NeuralNetwork::predict_probability(const std::vector<double>& features) const {
    if (!trained_) {
        throw std::logic_error("Network must be trained before prediction.");
    }
    validate_prediction(features, input_count_);

    double output_activation = output_bias_;
    for (std::size_t node = 0; node < hidden_weights_.size(); ++node) {
        double activation = hidden_biases_[node];
        for (std::size_t feature = 0; feature < input_count_; ++feature) {
            activation += hidden_weights_[node][feature] * features[feature];
        }
        output_activation += output_weights_[node] * sigmoid(activation);
    }
    return sigmoid(output_activation);
}

int NeuralNetwork::predict(const std::vector<double>& features, const double threshold) const {
    if (!std::isfinite(threshold) || threshold < 0.0 || threshold > 1.0) {
        throw std::invalid_argument("Prediction threshold must be between 0 and 1.");
    }
    return predict_probability(features) >= threshold ? 1 : 0;
}

}