#include "crypto/seal_backend.hpp"
#include "crypto/wire_format.hpp"
#include "server/server.hpp"

#include <array>
#include <cmath>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kMaximumRequestSize =
    3U * 8U * 1024U * 1024U + 36U;
constexpr std::size_t kMaximumFeatures = 8192;
constexpr std::uintmax_t kMaximumModelConfigSize = 1024U * 1024U;

medhe::server::LogisticModel read_model_config(const std::string& path) {
    std::error_code file_error;
    const auto file_size = std::filesystem::file_size(path, file_error);
    if (file_error || file_size == 0 || file_size > kMaximumModelConfigSize) {
        throw std::invalid_argument("Model configuration file is missing or exceeds the size limit.");
    }

    std::ifstream config(path);
    std::string version;
    std::string features_line;
    std::string weights_line;
    std::string bias_line;
    std::string extra_line;
    if (!std::getline(config, version) ||
        !std::getline(config, features_line) ||
        !std::getline(config, weights_line) ||
        !std::getline(config, bias_line) ||
        std::getline(config, extra_line) ||
        config.bad()) {
        throw std::invalid_argument("Model configuration format is invalid.");
    }

    for (std::string* line : {&version, &features_line, &weights_line, &bias_line}) {
        if (!line->empty() && line->back() == '\r') {
            line->pop_back();
        }
    }
    if (version != "MEDHE-LOGISTIC-MODEL-V1" ||
        features_line.compare(0, 9, "features=") != 0 ||
        weights_line.compare(0, 8, "weights=") != 0 ||
        bias_line.compare(0, 5, "bias=") != 0) {
        throw std::invalid_argument("Model configuration format is invalid.");
    }

    const auto feature_names = features_line.substr(9);
    if (feature_names.empty() || feature_names.back() == ',') {
        throw std::invalid_argument("Model feature names are invalid.");
    }
    std::istringstream features_input(feature_names);
    std::string feature_name;
    std::size_t feature_count = 0;
    while (std::getline(features_input, feature_name, ',')) {
        if (feature_name.empty() || feature_name.size() > 64) {
            throw std::invalid_argument("Model feature names are invalid.");
        }
        ++feature_count;
    }
    if (feature_count != 2) {
        throw std::invalid_argument("The configured model must declare two features.");
    }

    medhe::server::LogisticModel model;
    const auto weights_value = weights_line.substr(8);
    if (weights_value.empty() || weights_value.back() == ',') {
        throw std::invalid_argument("Model weights are invalid.");
    }
    std::istringstream weights_input(weights_value);
    std::string field;
    while (std::getline(weights_input, field, ',')) {
        if (field.empty() || model.weights.size() >= kMaximumFeatures) {
            throw std::invalid_argument("Model feature weights are empty or too numerous.");
        }
        std::size_t parsed = 0;
        const double weight = std::stod(field, &parsed);
        if (parsed != field.size() || !std::isfinite(weight)) {
            throw std::invalid_argument("Model weights must be finite numbers.");
        }
        model.weights.push_back(weight);
    }
    if (model.weights.empty()) {
        throw std::invalid_argument("At least one model weight is required.");
    }

    const auto bias_value = bias_line.substr(5);
    std::size_t parsed = 0;
    model.bias = std::stod(bias_value, &parsed);
    if (bias_value.empty() || parsed != bias_value.size() || !std::isfinite(model.bias)) {
        throw std::invalid_argument("Model bias must be a finite number.");
    }
    return model;
}

std::string read_request() {
    std::string request;
    std::array<char, 8192> buffer{};
    while (std::cin) {
        std::cin.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = static_cast<std::size_t>(std::cin.gcount());
        if (count > kMaximumRequestSize - request.size()) {
            throw std::invalid_argument("Encrypted request exceeds the maximum supported size.");
        }
        request.append(buffer.data(), count);
    }
    if (std::cin.bad() || request.empty()) {
        throw std::runtime_error("Unable to read an encrypted request.");
    }
    return request;
}

}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: medhe_he_server <model-config>\n";
        return 2;
    }
    try {
        const auto request = medhe::crypto::decode_inference_request(read_request());
        const auto model = read_model_config(argv[1]);
        if (model.weights.size() != request.feature_count) {
            throw std::invalid_argument(
                "Encrypted feature count does not match the configured model.");
        }
        const auto backend = medhe::crypto::create_seal_backend();
        const auto evaluation_keys =
            medhe::crypto::deserialize_evaluation_keys(request.evaluation_keys);
        const auto encrypted_features = medhe::crypto::deserialize_ciphertext(
            request.ciphertext, request.feature_count);

        const medhe::server::InferenceServer server(
            backend, model, evaluation_keys);
        const auto encrypted_result = server.infer(*encrypted_features);
        const auto serialized_result =
            medhe::crypto::serialize_ciphertext(*encrypted_result);
        std::cout.write(
            serialized_result.data(), static_cast<std::streamsize>(serialized_result.size()));
        if (!std::cout) {
            throw std::runtime_error("Unable to write the encrypted result.");
        }
    } catch (const std::exception& error) {
        std::cerr << "medhe_he_server: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
