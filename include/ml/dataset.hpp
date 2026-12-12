#pragma once

#include "ml/logistic_regression.hpp"

#include <cstdint>
#include <string>

namespace medhe::ml {

struct Dataset {
    Features features;
    Labels labels;
};

struct DatasetSplit {
    Dataset train;
    Dataset test;
};

Dataset load_binary_csv(const std::string& path, bool has_header = true);
Dataset generate_synthetic_dataset(std::size_t sample_count = 400,
                                   std::uint32_t seed = 2026);
DatasetSplit stratified_split(const Dataset& dataset,
                              double test_fraction = 0.25,
                              std::uint32_t seed = 42);

}
