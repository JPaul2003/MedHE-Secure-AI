#include "ml/neural_network.hpp"
#include "security/cascade.hpp"
#include "security/privacy_guard.hpp"

#include <cmath>
#include <limits>
#include <stdexcept>

namespace {

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_neural_network() {
    medhe::ml::NeuralNetwork model(1, 4, 17);
    bool rejected_untrained_prediction = false;
    try {
        static_cast<void>(model.predict_probability({0.0}));
    } catch (const std::logic_error&) {
        rejected_untrained_prediction = true;
    }
    require(rejected_untrained_prediction, "Untrained network prediction must be rejected.");

    model.train({{-2.0}, {-1.0}, {1.0}, {2.0}}, {0, 0, 1, 1}, 0.1, 400);
    require(model.predict({-1.0}) == 0, "Neural network should classify the negative sample.");
    require(model.predict({1.0}) == 1, "Neural network should classify the positive sample.");
}

void test_cascade_selects_fallback_only_when_uncertain() {
    int fallback_calls = 0;
    medhe::security::Cascade cascade(
        [](const std::vector<double>&) { return 0.55; },
        [&fallback_calls](const std::vector<double>&) {
            ++fallback_calls;
            return 0.9;
        },
        0.8);

    const auto uncertain = cascade.predict({1.0});
    require(uncertain.used_fallback, "Uncertain first-model result should use fallback.");
    require(uncertain.prediction == 1, "Cascade should use the fallback prediction.");
    require(fallback_calls == 1, "Fallback model should be called once.");

    medhe::security::Cascade confident(
        [](const std::vector<double>&) { return 0.95; },
        [&fallback_calls](const std::vector<double>&) {
            ++fallback_calls;
            return 0.1;
        },
        0.8);
    const auto certain = confident.predict({1.0});
    require(!certain.used_fallback, "Confident result should bypass fallback.");
    require(fallback_calls == 1, "Fallback must not be called for a confident result.");
}

void test_cascade_rejects_invalid_probability() {
    medhe::security::Cascade cascade(
        [](const std::vector<double>&) { return 1.5; },
        [](const std::vector<double>&) { return 0.5; });
    bool rejected = false;
    try {
        static_cast<void>(cascade.predict({0.0}));
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    require(rejected, "Model probabilities outside [0, 1] must be rejected.");
}

void test_privacy_guard_validation() {
    const medhe::security::PrivacyGuard guard({2, 2, 5.0});
    guard.validate_dataset({{1.0, -2.0}, {0.0, 4.0}}, {0, 1});

    bool rejected_non_finite = false;
    try {
        guard.validate_features({{std::numeric_limits<double>::infinity()}});
    } catch (const std::invalid_argument&) {
        rejected_non_finite = true;
    }
    require(rejected_non_finite, "Non-finite features must be rejected.");

    bool rejected_over_limit = false;
    try {
        guard.validate_features({{6.0}});
    } catch (const std::invalid_argument&) {
        rejected_over_limit = true;
    }
    require(rejected_over_limit, "Features beyond the configured limit must be rejected.");

    bool rejected_bad_label = false;
    try {
        guard.validate_dataset({{0.0}}, {2});
    } catch (const std::invalid_argument&) {
        rejected_bad_label = true;
    }
    require(rejected_bad_label, "Non-binary labels must be rejected.");
}

}

void run_cpp_module_tests() {
    test_neural_network();
    test_cascade_selects_fallback_only_when_uncertain();
    test_cascade_rejects_invalid_probability();
    test_privacy_guard_validation();
}
