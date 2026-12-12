#pragma once

#include "crypto/key_manager.hpp"

#include <cstddef>
#include <string>

namespace medhe::crypto {

HomomorphicBackendPtr create_seal_backend();
std::string serialize_evaluation_keys(const EvaluationKeys& evaluation_keys);
EvaluationKeysPtr deserialize_evaluation_keys(const std::string& serialized);
std::string serialize_ciphertext(const Ciphertext& ciphertext);
CiphertextPtr deserialize_ciphertext(const std::string& serialized,
                                     std::size_t value_count);

}
