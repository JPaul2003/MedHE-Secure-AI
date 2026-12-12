#include "client/client.hpp"
#include "crypto/encryptor.hpp"
#include "crypto/key_manager.hpp"
#include "crypto/seal_backend.hpp"
#include "crypto/wire_format.hpp"
#include "ml/sigmoid.hpp"
#include "server/server.hpp"

#include <cmath>
#include <stdexcept>
#include <vector>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void require_probability_matches_polynomial(const std::vector<double>& result,
                                            const double expected_logit) {
    require(result.size() == 1, "Encrypted inference must return one probability.");
    require(result.front() >= 0.0 && result.front() <= 1.0,
            "Decrypted encrypted inference must be a probability.");
    require(std::abs(result.front() -
                     medhe::ml::polynomial_sigmoid(expected_logit)) < 0.002,
            "SEAL CKKS inference must match the configured polynomial approximation.");
}

void test_seal_encrypted_logistic_inference() {
    const auto backend = medhe::crypto::create_seal_backend();
    const medhe::crypto::KeyManager key_manager(backend);
    const medhe::crypto::KeyPair two_feature_keys = key_manager.generate_key_pair(2);
    const medhe::client::PrivateInferenceClient two_feature_client(backend, two_feature_keys);

    const medhe::server::InferenceServer two_feature_server(
        backend, {{0.8, -0.4}, 0.1}, two_feature_keys.evaluation_keys);
    require_probability_matches_polynomial(
        two_feature_client.infer({-0.25, 0.5}, two_feature_server), -0.3);

    const medhe::crypto::KeyPair three_feature_keys = key_manager.generate_key_pair(3);
    const medhe::client::PrivateInferenceClient three_feature_client(backend, three_feature_keys);
    const medhe::server::InferenceServer three_feature_server(
        backend, {{0.2, 0.3, -0.1}, 0.1}, three_feature_keys.evaluation_keys);
    require_probability_matches_polynomial(
        three_feature_client.infer({0.25, -0.5, 0.75}, three_feature_server), -0.075);

    medhe::crypto::Encryptor encryptor(backend);
    const auto encrypted_features =
        encryptor.encrypt({-0.25, 0.5}, *two_feature_keys.public_key);
    const auto serialized_keys =
        medhe::crypto::serialize_evaluation_keys(*two_feature_keys.evaluation_keys);
    const auto serialized_ciphertext =
        medhe::crypto::serialize_ciphertext(*encrypted_features);
    const auto imported_keys = medhe::crypto::deserialize_evaluation_keys(serialized_keys);
    const auto imported_features =
        medhe::crypto::deserialize_ciphertext(serialized_ciphertext, 2);
    const medhe::server::InferenceServer network_server(
        backend, {{0.8, -0.4}, 0.1}, imported_keys);
    const auto encrypted_probability = network_server.infer(*imported_features);
    require_probability_matches_polynomial(
        backend->decrypt(*encrypted_probability, *two_feature_keys.secret_key), -0.3);

    bool rejected = false;
    try {
        static_cast<void>(two_feature_client.infer({1.01, 0.0}, two_feature_server));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "Unnormalized features must be rejected before encryption.");
}

void test_encrypted_wire_format_round_trip() {
    const medhe::crypto::EncryptedInferenceRequest request{
        2, std::string("evaluation\0keys", 15), std::string("cipher\0text", 11)};
    const auto serialized = medhe::crypto::encode_inference_request(request);
    const auto decoded = medhe::crypto::decode_inference_request(serialized);
    require(decoded.feature_count == request.feature_count,
            "Wire format must preserve feature count.");
    require(decoded.evaluation_keys == request.evaluation_keys,
            "Wire format must preserve binary evaluation keys.");
    require(decoded.ciphertext == request.ciphertext,
            "Wire format must preserve binary ciphertext.");
    require(medhe::crypto::decode_base64(medhe::crypto::encode_base64(serialized)) ==
                serialized,
            "Base64 transport must preserve binary request data.");

    bool rejected = false;
    try {
        static_cast<void>(medhe::crypto::decode_inference_request(serialized + "x"));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "Wire format must reject trailing bytes.");

    rejected = false;
    try {
        static_cast<void>(medhe::crypto::decode_base64("AB=="));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "Base64 decoder must reject non-canonical padding bits.");
}

}

void run_he_inference_tests() {
    test_seal_encrypted_logistic_inference();
    test_encrypted_wire_format_round_trip();
}
