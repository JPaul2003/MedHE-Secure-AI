#include "crypto/openfhe_backend.hpp"

#include "openfhe.h"

#include <stdexcept>
#include <string>

namespace medhe::crypto {
namespace {

using lbcrypto::DCRTPoly;

// sigmoïde(z) ≈ 0.5 + 0.197 z - 0.004 z^3, valable pour z dans [-5, 5]
constexpr double kC0 = 0.5;
constexpr double kC1 = 0.197;
constexpr double kC3 = -0.004;

struct OfPublicKey final : PublicKey {
    lbcrypto::PublicKey<DCRTPoly> value;
    std::size_t features = 0;
};
struct OfSecretKey final : SecretKey {
    lbcrypto::PrivateKey<DCRTPoly> value;
};
// OpenFHE conserve les clés d'évaluation en interne, indexées par étiquette.
struct OfEvaluationKeys final : EvaluationKeys {
    std::string tag;
};
struct OfCiphertext final : Ciphertext {
    lbcrypto::Ciphertext<DCRTPoly> value;
    std::size_t length = 0;    // nombre de valeurs utiles après déchiffrement
    std::size_t features = 0;  // taille d'entrée attendue par le modèle
};

template <typename T, typename Base>
const T& as_openfhe(const Base& object) {
    const T* typed = dynamic_cast<const T*>(&object);
    if (!typed) {
        throw std::invalid_argument("Object was not created by the OpenFHE backend.");
    }
    return *typed;
}

std::uint32_t next_power_of_two(const std::size_t n) {
    std::uint32_t size = 1;
    while (size < n) size *= 2;
    return size;
}

}  // namespace

KeyPair OpenFheBackend::generate_key_pair(const std::size_t feature_count) const {
    if (feature_count == 0 || feature_count > 4096) {
        throw std::invalid_argument("Feature count must be between 1 and 4096.");
    }
    lbcrypto::CCParams<lbcrypto::CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(4);
    parameters.SetScalingModSize(50);
    parameters.SetBatchSize(next_power_of_two(feature_count));
    parameters.SetSecurityLevel(lbcrypto::HEStd_128_classic);

    auto context = lbcrypto::GenCryptoContext(parameters);
    context->Enable(lbcrypto::PKE);
    context->Enable(lbcrypto::KEYSWITCH);
    context->Enable(lbcrypto::LEVELEDSHE);
    context->Enable(lbcrypto::ADVANCEDSHE);

    const auto keys = context->KeyGen();
    context->EvalMultKeyGen(keys.secretKey);
    context->EvalSumKeyGen(keys.secretKey);

    auto public_key = std::make_shared<OfPublicKey>();
    public_key->value = keys.publicKey;
    public_key->features = feature_count;
    auto secret_key = std::make_shared<OfSecretKey>();
    secret_key->value = keys.secretKey;
    auto evaluation_keys = std::make_shared<OfEvaluationKeys>();
    evaluation_keys->tag = keys.secretKey->GetKeyTag();
    return {public_key, secret_key, evaluation_keys};
}

CiphertextPtr OpenFheBackend::encrypt(const std::vector<double>& values,
                                      const PublicKey& public_key) const {
    const auto& key = as_openfhe<OfPublicKey>(public_key);
    if (values.size() != key.features) {
        throw std::invalid_argument("Unexpected number of values to encrypt.");
    }
    const auto context = key.value->GetCryptoContext();
    const auto plaintext = context->MakeCKKSPackedPlaintext(values);

    auto result = std::make_shared<OfCiphertext>();
    result->value = context->Encrypt(key.value, plaintext);
    result->length = values.size();
    result->features = values.size();
    return result;
}

CiphertextPtr OpenFheBackend::evaluate_logistic(const Ciphertext& encrypted_features,
                                                const std::vector<double>& weights,
                                                const double bias,
                                                const EvaluationKeys& evaluation_keys) const {
    const auto& input = as_openfhe<OfCiphertext>(encrypted_features);
    const auto& keys = as_openfhe<OfEvaluationKeys>(evaluation_keys);
    if (weights.size() != input.features) {
        throw std::invalid_argument("Weight count does not match the encrypted features.");
    }
    if (keys.tag != input.value->GetKeyTag()) {
        throw std::invalid_argument("Evaluation keys do not match the ciphertext.");
    }
    const auto context = input.value->GetCryptoContext();
    const auto batch = context->GetEncodingParams()->GetBatchSize();

    // z = <poids, x> + biais
    const auto packed_weights = context->MakeCKKSPackedPlaintext(weights);
    auto z = context->EvalSum(context->EvalMult(input.value, packed_weights), batch);
    z = context->EvalAdd(z, bias);

    // z * (c1 + z * (c3 * z)) + c0
    const auto c3z = context->EvalMult(z, kC3);
    auto inner = context->EvalAdd(context->EvalMult(z, c3z), kC1);
    auto output = context->EvalAdd(context->EvalMult(z, inner), kC0);

    auto result = std::make_shared<OfCiphertext>();
    result->value = output;
    result->length = 1;
    result->features = input.features;
    return result;
}

std::vector<double> OpenFheBackend::decrypt(const Ciphertext& ciphertext,
                                            const SecretKey& secret_key) const {
    const auto& input = as_openfhe<OfCiphertext>(ciphertext);
    const auto& key = as_openfhe<OfSecretKey>(secret_key);
    lbcrypto::Plaintext plaintext;
    input.value->GetCryptoContext()->Decrypt(key.value, input.value, &plaintext);
    plaintext->SetLength(input.length);
    return plaintext->GetRealPackedValue();
}

}  // namespace medhe::crypto