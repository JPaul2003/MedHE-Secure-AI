#include "benchmark/benchmark.hpp"
#include "ml/dataset.hpp"
#include "ml/logistic_regression.hpp"

#include <exception>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc != 4 || std::string(argv[1]) != "--dataset") {
        std::cerr << "Usage: medhe_demo --dataset authorized-data.csv results.csv\n";
        return 2;
    }

    try {
        const std::string output_path = argv[3];
        const auto dataset = medhe::ml::load_binary_csv(argv[2]);
        const auto split = medhe::ml::stratified_split(dataset);
        medhe::ml::LogisticRegression model;

        const double training_ms = medhe::benchmark::measure_milliseconds([&] {
            model.train(split.train.features, split.train.labels, 0.1, 500, 0.001);
        });

        medhe::ml::Labels predictions;
        const double inference_ms = medhe::benchmark::measure_milliseconds([&] {
            predictions.reserve(split.test.features.size());
            for (const auto& row : split.test.features) {
                predictions.push_back(model.predict(row));
            }
        });
        const auto metrics = medhe::ml::evaluate(split.test.labels, predictions);
        medhe::benchmark::write_results_csv(
            output_path, metrics, {training_ms, inference_ms});

        std::cout << "Provided dataset hold-out results (not clinically validated)\n"
                  << "Training samples: " << split.train.features.size() << '\n'
                  << "Test samples:     " << split.test.features.size() << '\n'
                  << "Accuracy:  " << metrics.accuracy << '\n'
                  << "Precision: " << metrics.precision << '\n'
                  << "Recall:    " << metrics.recall << '\n'
                  << "F1-score:  " << metrics.f1_score << '\n'
                  << "Specificity: " << metrics.specificity << '\n'
                  << "Balanced accuracy: " << metrics.balanced_accuracy << '\n'
                  << "Training:  " << training_ms << " ms\n"
                  << "Inference: " << inference_ms << " ms\n"
                  << "CSV:       " << output_path << '\n';
    } catch (const std::exception& error) {
        std::cerr << "medhe_demo: " << error.what() << '\n';
        return 1;
    }
    return 0;
}