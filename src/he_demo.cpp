#include "benchmark/benchmark.hpp"
#include "client/client.hpp"
#include "crypto/key_manager.hpp"
#include "crypto/seal_backend.hpp"
#include "ml/dataset.hpp"
#include "ml/logistic_regression.hpp"
#include "server/server.hpp"

#include <exception>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

int main(int argc, char* argv[]) {
    if (argc != 4 || std::string(argv[1]) != "--dataset") {
        std::cerr << "Usage: medhe_he_demo --dataset authorized-data.csv results-he.csv\n";
        return 2;
    }

    try {
        const std::string output_path = argv[3];
        const auto dataset = medhe::ml::load_binary_csv(argv[2]);
        const auto split = medhe::ml::stratified_split(dataset);
        const auto validate_he_range = [](const medhe::ml::Features& rows) {
            for (const auto& row : rows) {
                for (const double value : row) {
                    if (value < -1.0 || value > 1.0) {
                        throw std::invalid_argument(
                            "CKKS demo requires every feature to be normalized to [-1, 1].");
                    }
                }
            }
        };
        validate_he_range(split.train.features);
        validate_he_range(split.test.features);
        medhe::ml::LogisticRegression model;

        const double training_ms = medhe::benchmark::measure_milliseconds([&] {
            model.train(split.train.features, split.train.labels, 0.1, 500, 0.1);
        });

        const medhe::crypto::HomomorphicBackendPtr backend =
            medhe::crypto::create_seal_backend();
        const medhe::crypto::KeyManager key_manager(backend);
        medhe::crypto::KeyPair key_pair;
        const double key_generation_ms = medhe::benchmark::measure_milliseconds([&] {
            key_pair = key_manager.generate_key_pair(model.weights().size());
        });

        const medhe::server::InferenceServer server(
            backend, {model.weights(), model.bias()}, key_pair.evaluation_keys);
        const medhe::client::PrivateInferenceClient client(backend, std::move(key_pair));

        medhe::ml::Labels encrypted_predictions;
        encrypted_predictions.reserve(split.test.features.size());
        double total_inference_ms = 0.0;
        for (const auto& row : split.test.features) {
            std::vector<double> encrypted_result;
            total_inference_ms += medhe::benchmark::measure_milliseconds([&] {
                encrypted_result = client.infer(row, server);
            });
            encrypted_predictions.push_back(encrypted_result.front() >= 0.5 ? 1 : 0);
        }

        const auto metrics = medhe::ml::evaluate(split.test.labels, encrypted_predictions);
        medhe::benchmark::write_results_csv(
            output_path, metrics, {training_ms, total_inference_ms});

        std::cout << "Provided dataset Microsoft SEAL CKKS hold-out results\n"
                  << "Scheme:            CKKS, polynomial modulus degree 16384\n"
                  << "Training samples:  " << split.train.features.size() << '\n'
                  << "Test samples:      " << split.test.features.size() << '\n'
                  << "Training:          " << training_ms << " ms (plaintext model)\n"
                  << "Key generation:    " << key_generation_ms << " ms\n"
                  << "Encrypted calls:   " << split.test.features.size() << '\n'
                  << "Encrypted accuracy:" << metrics.accuracy << '\n'
                  << "Encrypted specificity: " << metrics.specificity << '\n'
                  << "Encrypted balanced accuracy: " << metrics.balanced_accuracy << '\n'
                  << "Encrypted F1:      " << metrics.f1_score << '\n'
                  << "Total client-side inference time: " << total_inference_ms << " ms\n"
                  << "CSV:               " << output_path << '\n'
                  << "Warning: evaluation metrics are not a clinical validation.\n";
    } catch (const std::exception& error) {
        std::cerr << "medhe_he_demo: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
