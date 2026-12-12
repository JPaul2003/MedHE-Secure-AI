#pragma once

#include "crypto/key_manager.hpp"

#include <vector>

namespace medhe::crypto {

class Decryptor {
public:
    explicit Decryptor(HomomorphicBackendPtr backend);

    std::vector<double> decrypt(const Ciphertext& ciphertext,
                                const SecretKey& secret_key) const;

private:
    HomomorphicBackendPtr backend_;
};

}
