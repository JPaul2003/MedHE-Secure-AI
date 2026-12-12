#include "crypto/openfhe_backend.hpp"

#include <chrono>
#include <cmath>
#include <iostream>

int main() {
    using Clock = std::chrono::steady_clock;
    const auto ms = [](Clock::time_point a, Clock::time_point b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };
    // Valeurs synthétiques : aucune donnée médicale réelle
    const std::vector<double> features{0.4, -0.2};
    const std::vector<double> weights{1.5, -0.8};
    const double bias = 0.1;

    const medhe::crypto::OpenFheBackend backend;
    const auto t0 = Clock::now();
    const auto keys = backend.generate_key_pair(features.size());
    const auto t1 = Clock::now();
    const auto encrypted = backend.encrypt(features, *keys.public_key);
    const auto t2 = Clock::now();
    const auto output = backend.evaluate_logistic(*encrypted, weights, bias, *keys.evaluation_keys);
    const auto t3 = Clock::now();
    const double result = backend.decrypt(*output, *keys.secret_key).at(0);
    const auto t4 = Clock::now();

    double z = bias;
    for (std::size_t i = 0; i < features.size(); ++i) z += weights[i] * features[i];
    const double exact = 1.0 / (1.0 + std::exp(-z));

    // Même polynôme que le backend, calculé en clair : isole l'erreur du chiffrement
    const double poly = 0.5 + 0.197 * z - 0.004 * z * z * z;

    std::cout << "Polynome en clair        : " << poly << '\n'
              << "Sigmoide exacte en clair : " << exact << '\n'
              << "Resultat chiffre         : " << result << '\n'
              << "Erreur due au polynome   : " << std::abs(exact - poly) << '\n'
              << "Erreur due a CKKS        : " << std::abs(poly - result) << '\n'
              << "Cles (ms) : " << ms(t0, t1) << "\nChiffrement (ms) : " << ms(t1, t2)
              << "\nInference (ms) : " << ms(t2, t3) << "\nDechiffrement (ms) : " << ms(t3, t4) << '\n';
    return std::abs(poly - result) < 1e-4 ? 0 : 1;
}