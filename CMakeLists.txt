cmake_minimum_required(VERSION 3.20)

project(pqc-benchmark C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Benchmark deve rodar otimizado; sem isso o CMake compila sem -O.
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Tipo de build" FORCE)
endif()

# ML-DSA exige OpenSSL >= 3.5.
# Se o do sistema for mais antigo, configure com:
#   cmake -S . -B build -DOPENSSL_ROOT_DIR=$HOME/openssl-3.5
find_package(OpenSSL 3.5 REQUIRED)

add_executable(pqc-benchmark
    src/main.c
    src/algo.c
    src/bench.c
    src/kat.c
    src/json.c
    src/env_info.c
    src/logger.c
    src/mldsa_65.c
    src/ecdsa_p384.c
)

# Flags de compilação gravadas em env.txt (rastreabilidade do experimento)
string(TOUPPER "${CMAKE_BUILD_TYPE}" _bt)
string(STRIP "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_bt}}" BUILD_FLAGS_STR)

target_compile_definitions(pqc-benchmark PRIVATE
    _GNU_SOURCE
    BUILD_CFLAGS="${BUILD_FLAGS_STR}"
)

target_compile_options(pqc-benchmark PRIVATE -Wall -Wextra)

target_link_libraries(pqc-benchmark
    PRIVATE
    OpenSSL::Crypto
)