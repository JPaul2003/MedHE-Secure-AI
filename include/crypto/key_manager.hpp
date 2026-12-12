#pragma once

#include <cstddef>
#include <memory>
#include <vector>

namespace medhe::crypto {

class PublicKey {
public:
    virtual ~PublicKey() = default;
};

class SecretKey {
public:
    virtual ~SecretKey() = default;
};

class EvaluationKeys {
public:
    virtual ~EvaluationKeys() = default;
};

class Ciphertext {
public:
    virtual ~Ciphertext() = default;
};

using PublicKeyPtr = std::shared_ptr<const PublicKey>;
using SecretKeyPtr = std::shared_ptr<const SecretKey>;
using EvaluationKeysPtr = std::shared_ptr<const EvaluationKeys>;
using CiphertextPtr = std::shared_ptr<const Ciphertext>;

struct KeyPair {
    PublicKeyPtr public_key;
    SecretKeyPtr secret_key;
    EvaluationKeysPtr evaluation_keys;
};

class HomomorphicBackend {
public:
    virtual ~HomomorphicBackend() = default;

    virtual KeyPair generate_key_pair(std::size_t feature_count) const = 0;
    virtual CiphertextPtr encrypt(const std::vector<double>& values,
                                  const PublicKey& public_key) const = 0;
    virtual CiphertextPtr evaluate_logistic(const Ciphertext& encrypted_features,
                                            const std::vector<double>& weights,
                                            double bias,
                                            const EvaluationKeys& evaluation_keys) const = 0;
    virtual std::vector<double> decrypt(const Ciphertext& ciphertext,
                                        const SecretKey& secret_key) const = 0;
};

using HomomorphicBackendPtr = std::shared_ptr<const HomomorphicBackend>;

class KeyManager {
public:
    explicit KeyManager(HomomorphicBackendPtr backend);

    KeyPair generate_key_pair(std::size_t feature_count) const;

private:
    HomomorphicBackendPtr backend_;
};

}