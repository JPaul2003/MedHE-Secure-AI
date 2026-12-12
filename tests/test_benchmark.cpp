#include "benchmark/benchmark.hpp"

#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>

void run_benchmark_tests() {
    const std::string path = "medhe_test_results.csv";
    medhe::benchmark::write_results_csv(path, {0.9, 0.8, 0.7, 0.746}, {12.0, 2.5});
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Benchmark CSV was not created.");
    }
    std::string header;
    std::getline(input, header);
    if (header != "metric,value,unit") {
        std::remove(path.c_str());
        throw std::runtime_error("Benchmark CSV header is incorrect.");
    }
    input.close();
    std::remove(path.c_str());
}