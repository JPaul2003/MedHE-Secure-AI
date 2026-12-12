cmake_minimum_required(VERSION 3.16)
project(MedHESecureAI VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(FetchContent)

if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

find_package(SEAL 4.1 CONFIG QUIET)
if(NOT TARGET SEAL::seal)
    set(SEAL_BUILD_DEPS OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_MSGSL OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
    set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_SEAL_C OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(SEAL_BUILD_BENCH OFF CACHE BOOL "" FORCE)

    FetchContent_Declare(
        microsoft_seal
        URL https://github.com/microsoft/SEAL/archive/refs/tags/v4.1.2.tar.gz
        URL_HASH SHA256=acc2a1a127a85d1e1ffcca3ffd148f736e665df6d6b072df0e42fff64795a13c
    )
    FetchContent_MakeAvailable(microsoft_seal)
endif()

add_library(medhe_core
    src/benchmark/benchmark.cpp
    src/client/client.cpp
    src/crypto/decryptor.cpp
    src/crypto/encryptor.cpp
    src/crypto/key_manager.cpp
    src/crypto/seal_backend.cpp
    src/crypto/wire_format.cpp
    src/ml/dataset.cpp
    src/ml/logistic_regression.cpp
    src/ml/neural_network.cpp
    src/ml/sigmoid.cpp
    src/security/cascade.cpp
    src/security/privacy_guard.cpp
    src/server/server.cpp
)
target_include_directories(medhe_core PUBLIC include)
target_compile_features(medhe_core PUBLIC cxx_std_17)
target_link_libraries(medhe_core PUBLIC SEAL::seal)

# Backend OpenFHE (facultatif)
option(MEDHE_WITH_OPENFHE "Compiler le backend OpenFHE" OFF)
if(MEDHE_WITH_OPENFHE)
    find_package(OpenFHE CONFIG REQUIRED)
    separate_arguments(OPENFHE_FLAGS NATIVE_COMMAND "${OpenFHE_CXX_FLAGS}")
    # OpenFHE impose -Werror : -Wno-error évite qu'un simple avertissement bloque la compilation
    target_compile_options(medhe_core PUBLIC ${OPENFHE_FLAGS} -Wno-error)
    target_include_directories(medhe_core PUBLIC
        ${OpenFHE_INCLUDE}
        ${OpenFHE_INCLUDE}/third-party/include
        ${OpenFHE_INCLUDE}/core
        ${OpenFHE_INCLUDE}/pke
        ${OpenFHE_INCLUDE}/binfhe)
    target_link_directories(medhe_core PUBLIC ${OpenFHE_LIBDIR})
    target_link_libraries(medhe_core PUBLIC ${OpenFHE_SHARED_LIBRARIES})
    target_compile_definitions(medhe_core PUBLIC MEDHE_WITH_OPENFHE)

    target_sources(medhe_core PRIVATE src/crypto/openfhe_backend.cpp)
    add_executable(medhe_openfhe_demo src/openfhe_demo.cpp)
    target_link_libraries(medhe_openfhe_demo PRIVATE medhe_core)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(medhe_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(medhe_demo src/main.cpp)
target_link_libraries(medhe_demo PRIVATE medhe_core)

add_executable(medhe_he_demo src/he_demo.cpp)
target_link_libraries(medhe_he_demo PRIVATE medhe_core)

add_executable(medhe_he_server src/he_server.cpp)
target_link_libraries(medhe_he_server PRIVATE medhe_core)

add_executable(medhe_he_client src/he_client.cpp)
target_link_libraries(medhe_he_client PRIVATE medhe_core)

if(BUILD_TESTING)
    add_executable(medhe_tests
        tests/test_main.cpp
        tests/test_inference.cpp
        tests/test_sigmoid.cpp
        tests/test_benchmark.cpp
        tests/test_cpp_modules.cpp
        tests/test_dataset.cpp
        tests/test_he_inference.cpp
    )
    target_link_libraries(medhe_tests PRIVATE medhe_core)
    add_test(NAME medhe_tests COMMAND medhe_tests)
endif()