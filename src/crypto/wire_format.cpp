#include "crypto/wire_format.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>

namespace medhe::crypto {
namespace {

constexpr std::array<char, 8> kRequestMagic{{'M', 'E', 'D', 'H', 'E', '0', '1', '\0'}};
constexpr std::size_t kHeaderSize = 20;
constexpr std::size_t kMaximumPartSize = 8U * 1024U * 1024U;
constexpr std::size_t kMaximumEvaluationKeysSize = 2 * kMaximumPartSize + 16;
constexpr char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void append_u32(std::string& output, const std::uint32_t value) {
    output.push_back(static_cast<char>((value >> 24U) & 0xffU));
    output.push_back(static_cast<char>((value >> 16U) & 0xffU));
    output.push_back(static_cast<char>((value >> 8U) & 0xffU));
    output.push_back(static_cast<char>(value & 0xffU));
}

std::uint32_t read_u32(const std::string& input, const std::size_t offset) {
    if (offset > input.size() || input.size() - offset < 4) {
        throw std::invalid_argument("Encrypted request header is truncated.");
    }
    return (static_cast<std::uint32_t>(
                static_cast<unsigned char>(input[offset])) << 24U) |
           (static_cast<std::uint32_t>(
                static_cast<unsigned char>(input[offset + 1])) << 16U) |
           (static_cast<std::uint32_t>(
                static_cast<unsigned char>(input[offset + 2])) << 8U) |
           static_cast<std::uint32_t>(
               static_cast<unsigned char>(input[offset + 3]));
}

}

std::string encode_inference_request(const EncryptedInferenceRequest& request) {
    if (request.feature_count == 0 || request.feature_count > 8192 ||
        request.evaluation_keys.empty() ||
        request.evaluation_keys.size() > kMaximumEvaluationKeysSize ||
        request.ciphertext.empty() || request.ciphertext.size() > kMaximumPartSize) {
        throw std::invalid_argument("Encrypted request fields exceed supported bounds.");
    }

    std::string serialized;
    serialized.reserve(kHeaderSize + request.evaluation_keys.size() + request.ciphertext.size());
    serialized.append(kRequestMagic.data(), kRequestMagic.size());
    append_u32(serialized, static_cast<std::uint32_t>(request.feature_count));
    append_u32(serialized, static_cast<std::uint32_t>(request.evaluation_keys.size()));
    append_u32(serialized, static_cast<std::uint32_t>(request.ciphertext.size()));
    serialized.append(request.evaluation_keys);
    serialized.append(request.ciphertext);
    return serialized;
}

EncryptedInferenceRequest decode_inference_request(const std::string& serialized) {
    if (serialized.size() < kHeaderSize ||
        !std::equal(kRequestMagic.begin(), kRequestMagic.end(), serialized.begin())) {
        throw std::invalid_argument("Encrypted request has an invalid header.");
    }
    const auto feature_count = read_u32(serialized, 8);
    const auto evaluation_size = read_u32(serialized, 12);
    const auto ciphertext_size = read_u32(serialized, 16);
    if (feature_count == 0 || feature_count > 8192 ||
        evaluation_size == 0 || evaluation_size > kMaximumEvaluationKeysSize ||
        ciphertext_size == 0 || ciphertext_size > kMaximumPartSize ||
        static_cast<std::size_t>(evaluation_size) + ciphertext_size !=
            serialized.size() - kHeaderSize) {
        throw std::invalid_argument("Encrypted request has invalid lengths.");
    }
    const auto payload_offset = kHeaderSize;
    return {feature_count,
            serialized.substr(payload_offset, evaluation_size),
            serialized.substr(payload_offset + evaluation_size, ciphertext_size)};
}

std::string encode_base64(const std::string& value) {
    std::string encoded;
    encoded.reserve(((value.size() + 2) / 3) * 4);
    for (std::size_t offset = 0; offset < value.size(); offset += 3) {
        const auto first = static_cast<unsigned char>(value[offset]);
        const auto second = offset + 1 < value.size()
                                ? static_cast<unsigned char>(value[offset + 1])
                                : 0;
        const auto third = offset + 2 < value.size()
                               ? static_cast<unsigned char>(value[offset + 2])
                               : 0;
        const std::uint32_t block =
            (static_cast<std::uint32_t>(first) << 16U) |
            (static_cast<std::uint32_t>(second) << 8U) |
            static_cast<std::uint32_t>(third);
        encoded.push_back(kBase64Alphabet[(block >> 18U) & 0x3fU]);
        encoded.push_back(kBase64Alphabet[(block >> 12U) & 0x3fU]);
        encoded.push_back(offset + 1 < value.size()
                              ? kBase64Alphabet[(block >> 6U) & 0x3fU]
                              : '=');
        encoded.push_back(offset + 2 < value.size()
                              ? kBase64Alphabet[block & 0x3fU]
                              : '=');
    }
    return encoded;
}

std::string decode_base64(const std::string& value) {
    if (value.empty() || value.size() % 4 != 0 ||
        value.size() >
            ((kMaximumEvaluationKeysSize + kMaximumPartSize + kHeaderSize + 2) / 3) * 4) {
        throw std::invalid_argument("Base64 payload has an invalid size.");
    }
    std::array<int, 256> lookup{};
    lookup.fill(-1);
    for (int i = 0; i < 64; ++i) {
        lookup[static_cast<unsigned char>(kBase64Alphabet[i])] = i;
    }

    std::string decoded;
    decoded.reserve((value.size() / 4) * 3);
    for (std::size_t offset = 0; offset < value.size(); offset += 4) {
        const bool last_block = offset + 4 == value.size();
        const char c0 = value[offset];
        const char c1 = value[offset + 1];
        const char c2 = value[offset + 2];
        const char c3 = value[offset + 3];
        if (lookup[static_cast<unsigned char>(c0)] < 0 ||
            lookup[static_cast<unsigned char>(c1)] < 0 ||
            (!last_block && (c2 == '=' || c3 == '=')) ||
            (c2 == '=' && c3 != '=')) {
            throw std::invalid_argument("Base64 payload is malformed.");
        }
        const int v1 = lookup[static_cast<unsigned char>(c1)];
        const int v2 = c2 == '=' ? 0 : lookup[static_cast<unsigned char>(c2)];
        const int v3 = c3 == '=' ? 0 : lookup[static_cast<unsigned char>(c3)];
        if (v2 < 0 || v3 < 0 ||
            (c2 == '=' && (v1 & 0x0f) != 0) ||
            (c3 == '=' && c2 != '=' && (v2 & 0x03) != 0)) {
            throw std::invalid_argument("Base64 payload is malformed.");
        }
        const std::uint32_t block =
            (static_cast<std::uint32_t>(lookup[static_cast<unsigned char>(c0)]) << 18U) |
            (static_cast<std::uint32_t>(lookup[static_cast<unsigned char>(c1)]) << 12U) |
            (static_cast<std::uint32_t>(v2) << 6U) |
            static_cast<std::uint32_t>(v3);
        decoded.push_back(static_cast<char>((block >> 16U) & 0xffU));
        if (c2 != '=') {
            decoded.push_back(static_cast<char>((block >> 8U) & 0xffU));
        }
        if (c3 != '=') {
            decoded.push_back(static_cast<char>(block & 0xffU));
        }
    }
    if (decoded.empty() ||
        decoded.size() > kMaximumEvaluationKeysSize + kMaximumPartSize + kHeaderSize) {
        throw std::invalid_argument("Base64 payload exceeds the supported size.");
    }
    return decoded;
}

}
