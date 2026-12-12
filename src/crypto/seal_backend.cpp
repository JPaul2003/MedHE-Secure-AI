#include "crypto/seal_backend.hpp"

#include <seal/seal.h>

#include <cmath>
#include <cstddef>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace medhe::crypto {
namespace {

constexpr std::size_t polynomial_modulus_degree = 16384;
constexpr double scale = static_cast<double>(1ULL << 40);
constexpr double sigmoid_cubic = -0.0045963;
constexpr double sigmoid_linear = 0.19131;
constexpr double sigmoid_constant = 0.5;
constexpr std::size_t maximum_serialized_size = 8U * 1024U * 1024U;

seal::EncryptionParameters make_parameters() {
    seal::EncryptionParameters parameters(seal::scheme_type::ckks);
    parameters.set_poly_modulus_degree(polynomial_modulus_degree);
    parameters.set_coeff_modulus(
        seal::CoeffModulus::Create(polynomial_modulus_degree, {60, 40, 40, 40, 40, 60}));
    return parameters;
}

class SealPublicKey final : public PublicKey {
public:
    explicit SealPublicKey(seal::PublicKey value) : value_(std::move(value)) {}
    const seal::PublicKey& value() const { return value_; }

private:
    seal::PublicKey value_;
};

class SealSecretKey final : public SecretKey {
public:
    explicit SealSecretKey(seal::SecretKey value) : value_(std::move(value)) {}
    const seal::SecretKey& value() const { return value_; }

private:
    seal::SecretKey value_;
};

class SealEvaluationKeys final : public EvaluationKeys {
public:
    SealEvaluationKeys(seal::RelinKeys relin_keys, seal::GaloisKeys galois_keys)
        : relin_keys_(std::move(relin_keys)),
          galois_keys_(std::move(galois_keys)) {}

    const seal::RelinKeys& relin_keys() const { return relin_keys_; }
    const seal::GaloisKeys& galois_keys() const { return galois_keys_; }

private:
    seal::RelinKeys relin_keys_;
    seal::GaloisKeys galois_keys_;
};

class SealCiphertext final : public Ciphertext {
public:
    SealCiphertext(seal::Ciphertext value, const std::size_t value_count)
        : value_(std::move(value)), value_count_(value_count) {}

    const seal::Ciphertext& value() const { return value_; }
    std::size_t value_count() const { return value_count_; }

private:
    seal::Ciphertext value_;
    std::size_t value_count_;
};

template <typename SealObject>
std::string save_object(const SealObject& value) {
    std::ostringstream stream(std::ios::binary | std::ios::out);
    value.save(stream, seal::compr_mode_type::none);
    if (!stream || stream.str().empty() || stream.str().size() > maximum_serialized_size) {
        throw std::runtime_error("SEAL object serialization failed or exceeded its size limit.");
    }
    return stream.str();
}

void append_size(std::string& output, const std::size_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<char>((value >> shift) & 0xffU));
    }
}

std::size_t read_size(const std::string& input, std::size_t& offset) {
    if (offset > input.size() || input.size() - offset < 8) {
        throw std::invalid_argument("Serialized evaluation keys are truncated.");
    }
    std::size_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8U) | static_cast<unsigned char>(input[offset++]);
    }
    if (value == 0 || value > maximum_serialized_size) {
        throw std::invalid_argument("Serialized SEAL key size is invalid.");
    }
    return value;
}

template <typename SealObject>
SealObject load_object(const std::string& serialized, const seal::SEALContext& context) {
    if (serialized.empty() || serialized.size() > maximum_serialized_size) {
        throw std::invalid_argument("Serialized SEAL object size is invalid.");
    }
    std::istringstream stream(serialized, std::ios::binary | std::ios::in);
    SealObject value;
    value.load(context, stream);
    if (!stream || stream.peek() != std::char_traits<char>::eof()) {
        throw std::invalid_argument("Serialized SEAL object is malformed.");
    }
    return value;
}

class SealBackend final : public HomomorphicBackend {
public:
    SealBackend()
        : parameters_(make_parameters()),
          context_(parameters_, true, seal::sec_level_type::tc128),
          slot_count_(polynomial_modulus_degree / 2) {
        if (!context_.parameters_set()) {
            throw std::runtime_error("Microsoft SEAL rejected the configured CKKS parameters.");
        }
    }

    KeyPair generate_key_pair(const std::size_t feature_count) const override {
        if (feature_count == 0 || feature_count > slot_count_) {
            throw std::invalid_argument("Feature count exceeds the supported CKKS slot count.");
        }

        seal::KeyGenerator key_generator(context_);
        seal::PublicKey public_key;
        key_generator.create_public_key(public_key);
        seal::RelinKeys relin_keys;
        key_generator.create_relin_keys(relin_keys);
        seal::GaloisKeys galois_keys;
        std::vector<int> rotation_steps;
        for (std::size_t step = 1; step < feature_count; step *= 2) {
            rotation_steps.push_back(static_cast<int>(step));
        }
        key_generator.create_galois_keys(rotation_steps, galois_keys);

        return {std::make_shared<SealPublicKey>(std::move(public_key)),
                std::make_shared<SealSecretKey>(key_generator.secret_key()),
                std::make_shared<SealEvaluationKeys>(
                    std::move(relin_keys), std::move(galois_keys))};
    }

    CiphertextPtr encrypt(const std::vector<double>& values,
                          const PublicKey& public_key) const override {
        if (values.empty() || values.size() > slot_count_) {
            throw std::invalid_argument("CKKS input size must fit the available slots.");
        }
        for (const double value : values) {
            if (!std::isfinite(value) || std::abs(value) > 1.0) {
                throw std::invalid_argument(
                    "CKKS inference requires finite, normalized features in [-1, 1].");
            }
        }

        const auto* seal_key = dynamic_cast<const SealPublicKey*>(&public_key);
        if (!seal_key) {
            throw std::invalid_argument("Public key was not created by this SEAL backend.");
        }

        seal::CKKSEncoder encoder(context_);
        seal::Plaintext plaintext;
        encoder.encode(values, scale, plaintext);

        seal::Encryptor encryptor(context_, seal_key->value());
        seal::Ciphertext ciphertext;
        encryptor.encrypt(plaintext, ciphertext);
        return std::make_shared<SealCiphertext>(std::move(ciphertext), values.size());
    }

    CiphertextPtr evaluate_logistic(const Ciphertext& encrypted_features,
                                    const std::vector<double>& weights,
                                    const double bias,
                                    const EvaluationKeys& evaluation_keys) const override {
        const auto* seal_input = dynamic_cast<const SealCiphertext*>(&encrypted_features);
        if (!seal_input) {
            throw std::invalid_argument("Ciphertext was not created by this SEAL backend.");
        }
        const auto* seal_evaluation_keys =
            dynamic_cast<const SealEvaluationKeys*>(&evaluation_keys);
        if (!seal_evaluation_keys) {
            throw std::invalid_argument("Evaluation keys were not created by this SEAL backend.");
        }
        if (weights.empty() || weights.size() != seal_input->value_count()) {
            throw std::invalid_argument("Model weights must match the encrypted feature count.");
        }
        if (!std::isfinite(bias)) {
            throw std::invalid_argument("Model bias must be finite.");
        }

        double maximum_absolute_logit = std::abs(bias);
        for (const double weight : weights) {
            if (!std::isfinite(weight)) {
                throw std::invalid_argument("Model weights must be finite.");
            }
            maximum_absolute_logit += std::abs(weight);
        }
        if (maximum_absolute_logit > 4.0) {
            throw std::invalid_argument(
                "Model logit bound exceeds the polynomial sigmoid's supported [-4, 4] range.");
        }

        seal::CKKSEncoder encoder(context_);
        seal::Evaluator evaluator(context_);
        seal::Plaintext encoded_weights;
        encoder.encode(weights, seal_input->value().parms_id(), scale, encoded_weights);

        seal::Ciphertext score;
        evaluator.multiply_plain(seal_input->value(), encoded_weights, score);
        evaluator.rescale_to_next_inplace(score);

        std::size_t rotation = 1;
        while (rotation < weights.size()) {
            seal::Ciphertext rotated;
            evaluator.rotate_vector(
                score, static_cast<int>(rotation), seal_evaluation_keys->galois_keys(), rotated);
            evaluator.add_inplace(score, rotated);
            rotation *= 2;
        }

        seal::Plaintext encoded_bias;
        encoder.encode(bias, score.parms_id(), score.scale(), encoded_bias);
        evaluator.add_plain_inplace(score, encoded_bias);

        seal::Plaintext cubic_coefficient;
        encoder.encode(sigmoid_cubic, score.parms_id(), scale, cubic_coefficient);
        seal::Ciphertext polynomial;
        evaluator.multiply_plain(score, cubic_coefficient, polynomial);
        evaluator.rescale_to_next_inplace(polynomial);

        auto multiply_by_score = [&](seal::Ciphertext& value) {
            seal::Ciphertext score_at_level = score;
            evaluator.mod_switch_to_inplace(score_at_level, value.parms_id());
            evaluator.multiply_inplace(value, score_at_level);
            evaluator.relinearize_inplace(value, seal_evaluation_keys->relin_keys());
            evaluator.rescale_to_next_inplace(value);
        };
        auto add_polynomial_constant = [&](seal::Ciphertext& value, const double constant) {
            seal::Plaintext encoded_constant;
            encoder.encode(constant, value.parms_id(), value.scale(), encoded_constant);
            evaluator.add_plain_inplace(value, encoded_constant);
        };

        multiply_by_score(polynomial);
        add_polynomial_constant(polynomial, sigmoid_linear);
        multiply_by_score(polynomial);
        add_polynomial_constant(polynomial, sigmoid_constant);

        return std::make_shared<SealCiphertext>(std::move(polynomial), 1);
    }

    std::vector<double> decrypt(const Ciphertext& ciphertext,
                                const SecretKey& secret_key) const override {
        const auto* seal_ciphertext = dynamic_cast<const SealCiphertext*>(&ciphertext);
        const auto* seal_key = dynamic_cast<const SealSecretKey*>(&secret_key);
        if (!seal_ciphertext || !seal_key) {
            throw std::invalid_argument("Ciphertext and secret key must belong to this SEAL backend.");
        }

        seal::Decryptor decryptor(context_, seal_key->value());
        seal::Plaintext plaintext;
        decryptor.decrypt(seal_ciphertext->value(), plaintext);

        seal::CKKSEncoder encoder(context_);
        std::vector<double> decoded;
        encoder.decode(plaintext, decoded);
        if (decoded.size() < seal_ciphertext->value_count()) {
            throw std::runtime_error("SEAL returned fewer decoded slots than expected.");
        }
        decoded.resize(seal_ciphertext->value_count());
        return decoded;
    }

private:
    seal::EncryptionParameters parameters_;
    seal::SEALContext context_;
    const std::size_t slot_count_;
};

}

HomomorphicBackendPtr create_seal_backend() {
    return std::make_shared<SealBackend>();
}

std::string serialize_evaluation_keys(const EvaluationKeys& evaluation_keys) {
    const auto* seal_keys = dynamic_cast<const SealEvaluationKeys*>(&evaluation_keys);
    if (!seal_keys) {
        throw std::invalid_argument("Evaluation keys were not created by this SEAL backend.");
    }
    const std::string relin = save_object(seal_keys->relin_keys());
    const std::string galois = save_object(seal_keys->galois_keys());
    std::string serialized;
    append_size(serialized, relin.size());
    serialized.append(relin);
    append_size(serialized, galois.size());
    serialized.append(galois);
    return serialized;
}

EvaluationKeysPtr deserialize_evaluation_keys(const std::string& serialized) {
    seal::EncryptionParameters parameters = make_parameters();
    seal::SEALContext context(parameters, true, seal::sec_level_type::tc128);
    if (!context.parameters_set()) {
        throw std::runtime_error("Microsoft SEAL rejected the configured CKKS parameters.");
    }
    std::size_t offset = 0;
    const auto relin_size = read_size(serialized, offset);
    if (relin_size > serialized.size() - offset) {
        throw std::invalid_argument("Serialized relinearization keys are truncated.");
    }
    const std::string relin_data = serialized.substr(offset, relin_size);
    offset += relin_size;
    const auto galois_size = read_size(serialized, offset);
    if (galois_size > serialized.size() - offset ||
        offset + galois_size != serialized.size()) {
        throw std::invalid_argument("Serialized Galois keys are truncated or have trailing data.");
    }
    const std::string galois_data = serialized.substr(offset, galois_size);
    auto relin = load_object<seal::RelinKeys>(relin_data, context);
    auto galois = load_object<seal::GaloisKeys>(galois_data, context);
    return std::make_shared<SealEvaluationKeys>(std::move(relin), std::move(galois));
}

std::string serialize_ciphertext(const Ciphertext& ciphertext) {
    const auto* seal_ciphertext = dynamic_cast<const SealCiphertext*>(&ciphertext);
    if (!seal_ciphertext) {
        throw std::invalid_argument("Ciphertext was not created by this SEAL backend.");
    }
    return save_object(seal_ciphertext->value());
}

CiphertextPtr deserialize_ciphertext(const std::string& serialized,
                                     const std::size_t value_count) {
    if (value_count == 0 || value_count > 8192) {
        throw std::invalid_argument("Serialized ciphertext value count is invalid.");
    }
    seal::EncryptionParameters parameters = make_parameters();
    seal::SEALContext context(parameters, true, seal::sec_level_type::tc128);
    if (!context.parameters_set()) {
        throw std::runtime_error("Microsoft SEAL rejected the configured CKKS parameters.");
    }
    auto ciphertext = load_object<seal::Ciphertext>(serialized, context);
    return std::make_shared<SealCiphertext>(std::move(ciphertext), value_count);
}

}
