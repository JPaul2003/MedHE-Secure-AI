#include "client/client.hpp"
#include "crypto/decryptor.hpp"
#include "crypto/encryptor.hpp"
#include "crypto/key_manager.hpp"
#include "crypto/seal_backend.hpp"
#include "crypto/wire_format.hpp"

#include <cmath>
#include <exception>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<double> parse_features(const std::string& line) {
    constexpr char prefix[] = "FEATURES\t";
    if (line.compare(0, sizeof(prefix) - 1, prefix) != 0) {
        throw std::invalid_argument("Expected a FEATURES message from the local client.");
    }
    std::istringstream input(line.substr(sizeof(prefix) - 1));
    std::vector<double> features;
    std::string field;
    while (std::getline(input, field, ',')) {
        if (field.empty() || features.size() >= 8192) {
            throw std::invalid_argument("Feature vector is empty or too large.");
        }
        std::size_t parsed = 0;
        const double value = std::stod(field, &parsed);
        if (parsed != field.size() || !std::isfinite(value) ||
            value < -1.0 || value > 1.0) {
            throw std::invalid_argument("Features must be finite values normalized to [-1, 1].");
        }
        features.push_back(value);
    }
    if (features.empty()) {
        throw std::invalid_argument("At least one feature is required.");
    }
    return features;
}

}

int main(int argc, char* argv[]) {
    if (argc != 1) {
        std::cerr << "This client communicates with the local transport through standard input/output.\n";
        return 2;
    }
    try {
        std::string feature_line;
        if (!std::getline(std::cin, feature_line)) {
            throw std::runtime_error("No feature vector was provided to the local client.");
        }
        const auto features = parse_features(feature_line);
        if (features.size() != 2) {
            throw std::invalid_argument(
                "The current client requires exactly two configured model features.");
        }
        const auto backend = medhe::crypto::create_seal_backend();
        const medhe::crypto::KeyManager key_manager(backend);
        const auto keys = key_manager.generate_key_pair(features.size());
        const medhe::crypto::Encryptor encryptor(backend);
        const auto encrypted_features = encryptor.encrypt(features, *keys.public_key);
        const auto request = medhe::crypto::encode_inference_request(
            {features.size(),
             medhe::crypto::serialize_evaluation_keys(*keys.evaluation_keys),
             medhe::crypto::serialize_ciphertext(*encrypted_features)});

        std::cout << "REQUEST\t" << medhe::crypto::encode_base64(request) << '\n'
                  << std::flush;
        std::string response_line;
        if (!std::getline(std::cin, response_line)) {
            throw std::runtime_error("No encrypted response was returned by the API.");
        }
        constexpr char response_prefix[] = "RESPONSE\t";
        if (response_line.compare(0, sizeof(response_prefix) - 1, response_prefix) != 0) {
            throw std::invalid_argument("Expected an encrypted RESPONSE from the local transport.");
        }
        const auto encrypted_result = medhe::crypto::deserialize_ciphertext(
            medhe::crypto::decode_base64(
                response_line.substr(sizeof(response_prefix) - 1)),
            1);
        const medhe::crypto::Decryptor decryptor(backend);
        const auto result = decryptor.decrypt(*encrypted_result, *keys.secret_key);
        if (result.size() != 1 || !std::isfinite(result.front()) ||
            result.front() < 0.0 || result.front() > 1.0) {
            throw std::runtime_error("Decrypted result is not a valid probability.");
        }
        std::cout << "RESULT\t" << std::setprecision(17) << result.front() << '\n'
                  << std::flush;
    } catch (const std::exception& error) {
        std::cerr << "medhe_he_client: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
