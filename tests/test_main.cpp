#include <exception>
#include <iostream>

void run_inference_tests();
void run_sigmoid_tests();
void run_benchmark_tests();
void run_cpp_module_tests();
void run_dataset_tests();
void run_he_inference_tests();

int main() {
    try {
        run_inference_tests();
        run_sigmoid_tests();
        run_benchmark_tests();
        run_cpp_module_tests();
        run_dataset_tests();
        run_he_inference_tests();
    } catch (const std::exception& error) {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }
    std::cout << "All MedHE tests passed.\n";
    return 0;
}
