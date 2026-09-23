cmake_minimum_required(VERSION 3.20)

project(pqc-benchmark C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

add_executable(pqc-benchmark
    src/main.c
    src/mldsa_65.c
    src/ecdsa_p384.c
)

target_link_libraries(pqc-benchmark
    PRIVATE
    OpenSSL::Crypto
)