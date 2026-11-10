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

# Commit do código gravado em env.txt; regenerado a cada build
find_package(Git QUIET)
set(GENERATED_DIR ${CMAKE_BINARY_DIR}/generated)
add_custom_target(git_version
    COMMAND ${CMAKE_COMMAND}
        -DGIT_EXECUTABLE=${GIT_EXECUTABLE}
        -DSRC_DIR=${CMAKE_SOURCE_DIR}
        -DOUT=${GENERATED_DIR}/git_version.h
        -P ${CMAKE_SOURCE_DIR}/cmake/git_version.cmake
    BYPRODUCTS ${GENERATED_DIR}/git_version.h
    VERBATIM
)
add_dependencies(pqc-benchmark git_version)
target_include_directories(pqc-benchmark PRIVATE ${GENERATED_DIR})

target_compile_options(pqc-benchmark PRIVATE -Wall -Wextra)

target_link_libraries(pqc-benchmark
    PRIVATE
    OpenSSL::Crypto
)

# ============================================================
# Etapa 2 - TLS 1.3 em rede emulada (executável separado).
# Reaproveita, sem modificar, keygen, logger e coleta de ambiente
# da etapa 1. Precisa também da libssl e de pthreads.
# ============================================================
find_package(Threads REQUIRED)

add_executable(tls-bench
    src/tls/tls_main.c
    src/tls/tls_util.c
    src/tls/tls_certs.c
    src/tls/tls_server.c
    src/tls/tls_client.c
    src/tls/tls_kat.c
    src/kat.c
    src/json.c
    src/env_info.c
    src/logger.c
    src/ecdsa_p384.c
    src/mldsa_65.c
)

target_compile_definitions(tls-bench PRIVATE
    _GNU_SOURCE
    BUILD_CFLAGS="${BUILD_FLAGS_STR}"
)
add_dependencies(tls-bench git_version)
target_include_directories(tls-bench PRIVATE ${GENERATED_DIR})
target_compile_options(tls-bench PRIVATE -Wall -Wextra)

target_link_libraries(tls-bench
    PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)