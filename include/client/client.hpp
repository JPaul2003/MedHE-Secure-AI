#pragma once

#include "crypto/key_manager.hpp"
#include "server/server.hpp"

#include <vector>

namespace medhe::client {

class PrivateInferenceClient {
public:
    PrivateInferenceClient(crypto::HomomorphicBackendPtr backend,
                           crypto::KeyPair key_pair);

    std::vector<double> infer(const std::vector<double>& features,
                              const server::InferenceServer& server) const;

private:
    crypto::HomomorphicBackendPtr backend_;
    crypto::KeyPair key_pair_;
};

}
