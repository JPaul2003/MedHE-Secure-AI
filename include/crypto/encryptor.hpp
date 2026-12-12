#pragma once

#include "crypto/key_manager.hpp"

#include <vector>

namespace medhe::crypto {

class Encryptor {
public:
    explicit Encryptor(HomomorphicBackendPtr backend);

    CiphertextPtr encrypt(const std::vector<double>& values,
                          const PublicKey& public_key) const;

private:
    HomomorphicBackendPtr backend_;
};

}
