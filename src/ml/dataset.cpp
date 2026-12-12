#include "ml/dataset.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace medhe::ml {
namespace {

constexpr std::size_t kMaximumRows = 100000;
constexpr std::size_t kMaximumFeatures = 1024;

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = value.find_last_not_of(" \t");
    return value.substr(first, last - first + 1);
}

std::vector<std::string> split_csv_row(const std::string& line) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    while (true) {
        const auto delimiter = line.find(',', start);
        fields.push_back(trim(line.substr(
            start, delimiter == std::string::npos ? std::string::npos : delimiter - start)));
        if (delimiter == std::string::npos) {
            break;
        }
        start = delimiter + 1;
    }
    return fields;
}

double parse_number(const std::string& field, std::size_t row_number) {
    if (field.empty()) {
        throw std::invalid_argument("CSV row " + std::to_string(row_number) +
                                    " contains an empty value.");
    }
    std::size_t parsed_characters = 0;
    double value = 0.0;
    try {
        value = std::stod(field, &parsed_characters);
    } catch (const std::invalid_argument&) {
        throw std::invalid_argument("CSV row " + std::to_string(row_number) +
                                    " contains a non-numeric value.");
    } catch (const std::out_of_range&) {
        throw std::invalid_argument("CSV row " + std::to_string(row_number) +
                                    " contains a number outside the supported range.");
    }
    if (parsed_characters != field.size() || !std::isfinite(value)) {
        throw std::invalid_argument("CSV row " + std::to_string(row_number) +
                                    " contains an invalid numeric value.");
    }
    return value;
}

void validate_dataset(const Dataset& dataset) {
    if (dataset.features.empty() || dataset.features.size() > kMaximumRows ||
        dataset.features.size() != dataset.labels.size()) {
        throw std::invalid_argument("Dataset features and labels must be non-empty and aligned.");
    }
    const auto feature_count = dataset.features.front().size();
    if (feature_count == 0 || feature_count > kMaximumFeatures) {
        throw std::invalid_argument("Dataset feature count is outside the supported range.");
    }
    for (std::size_t i = 0; i < dataset.features.size(); ++i) {
        if (dataset.features[i].size() != feature_count ||
            !std::all_of(dataset.features[i].begin(), dataset.features[i].end(),
                         [](double value) { return std::isfinite(value); }) ||
            (dataset.labels[i] != 0 && dataset.labels[i] != 1)) {
            throw std::invalid_argument("Dataset contains an invalid row or non-binary label.");
        }
    }
}

Dataset select_rows(const Dataset& dataset, const std::vector<std::size_t>& indices) {
    Dataset selected;
    selected.features.reserve(indices.size());
    selected.labels.reserve(indices.size());
    for (const auto index : indices) {
        selected.features.push_back(dataset.features[index]);
        selected.labels.push_back(dataset.labels[index]);
    }
    return selected;
}

}

Dataset load_binary_csv(const std::string& path, bool has_header) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Unable to open dataset CSV: " + path);
    }

    Dataset dataset;
    std::string line;
    std::size_t physical_line = 0;
    bool header_pending = has_header;
    std::size_t expected_columns = 0;
    while (std::getline(input, line)) {
        ++physical_line;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (trim(line).empty()) {
            continue;
        }

        auto fields = split_csv_row(line);
        if (header_pending) {
            if (!fields.empty() && fields.front().size() >= 3 &&
                fields.front().compare(0, 3, "\xEF\xBB\xBF") == 0) {
                fields.front().erase(0, 3);
            }
            if (fields.size() < 2) {
                throw std::invalid_argument("CSV header must contain at least one feature and a label.");
            }
            expected_columns = fields.size();
            header_pending = false;
            continue;
        }

        if (dataset.features.size() >= kMaximumRows) {
            throw std::invalid_argument("Dataset exceeds the supported row limit.");
        }
        if (expected_columns == 0) {
            expected_columns = fields.size();
        }
        if (fields.size() != expected_columns || fields.size() < 2 ||
            fields.size() - 1 > kMaximumFeatures) {
            throw std::invalid_argument("CSV row " + std::to_string(physical_line) +
                                        " has an inconsistent number of columns.");
        }

        std::vector<double> row;
        row.reserve(fields.size());
        for (const auto& field : fields) {
            row.push_back(parse_number(field, physical_line));
        }
        const double label_value = row.back();
        if (label_value != 0.0 && label_value != 1.0) {
            throw std::invalid_argument("CSV row " + std::to_string(physical_line) +
                                        " label must be 0 or 1.");
        }
        dataset.labels.push_back(static_cast<int>(label_value));
        row.pop_back();
        dataset.features.push_back(std::move(row));
    }
    if (input.bad()) {
        throw std::runtime_error("I/O error while reading dataset CSV: " + path);
    }
    if (header_pending || dataset.features.empty()) {
        throw std::invalid_argument("Dataset CSV contains no data rows.");
    }
    validate_dataset(dataset);
    return dataset;
}

Dataset generate_synthetic_dataset(std::size_t sample_count, std::uint32_t seed) {
    if (sample_count < 4 || sample_count > kMaximumRows) {
        throw std::invalid_argument("Synthetic dataset size must be between 4 and 100000.");
    }

    std::mt19937 generator(seed);
    std::uniform_real_distribution<double> feature_distribution(-1.0, 1.0);
    std::uniform_real_distribution<double> probability_distribution(0.0, 1.0);
    Dataset dataset;
    dataset.features.reserve(sample_count);
    dataset.labels.reserve(sample_count);

    for (std::size_t i = 0; i < sample_count; ++i) {
        std::vector<double> row{
            feature_distribution(generator),
            feature_distribution(generator),
        };
        const double logit = 1.8 * row[0] - 1.3 * row[1] + 0.15;
        const double probability = 1.0 / (1.0 + std::exp(-logit));
        dataset.labels.push_back(probability_distribution(generator) < probability ? 1 : 0);
        dataset.features.push_back(std::move(row));
    }
    validate_dataset(dataset);
    return dataset;
}

DatasetSplit stratified_split(const Dataset& dataset,
                              double test_fraction,
                              std::uint32_t seed) {
    validate_dataset(dataset);
    if (!std::isfinite(test_fraction) || test_fraction <= 0.0 || test_fraction >= 1.0) {
        throw std::invalid_argument("Test fraction must be strictly between 0 and 1.");
    }

    std::array<std::vector<std::size_t>, 2> class_indices;
    for (std::size_t i = 0; i < dataset.labels.size(); ++i) {
        class_indices[static_cast<std::size_t>(dataset.labels[i])].push_back(i);
    }
    if (class_indices[0].size() < 2 || class_indices[1].size() < 2) {
        throw std::invalid_argument("Stratified split requires at least two samples per class.");
    }

    std::mt19937 generator(seed);
    std::vector<std::size_t> train_indices;
    std::vector<std::size_t> test_indices;
    for (auto& indices : class_indices) {
        std::shuffle(indices.begin(), indices.end(), generator);
        auto test_count = static_cast<std::size_t>(
            std::llround(static_cast<double>(indices.size()) * test_fraction));
        test_count = std::max<std::size_t>(1, std::min(test_count, indices.size() - 1));
        test_indices.insert(test_indices.end(), indices.begin(), indices.begin() + test_count);
        train_indices.insert(train_indices.end(), indices.begin() + test_count, indices.end());
    }
    std::shuffle(train_indices.begin(), train_indices.end(), generator);
    std::shuffle(test_indices.begin(), test_indices.end(), generator);

    return {select_rows(dataset, train_indices), select_rows(dataset, test_indices)};
}

}
