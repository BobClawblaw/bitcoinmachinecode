# fuzz/bitcoinfuzz/CMakeLists.txt -- Build bmc as a bitcoinfuzz differential module.
cmake_minimum_required(VERSION 3.16)
project(bitcoinfuzz_bmc LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(BMC_ASM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../asm")

add_library(bitcoinfuzz_bmc STATIC
    bmc_module.cpp
)
target_include_directories(bitcoinfuzz_bmc PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${BMC_ASM_DIR}"
)
option(BITCOINFUZZ_STANDALONE "Build standalone without bitcoinfuzz headers" OFF)
if(BITCOINFUZZ_STANDALONE)
    target_compile_definitions(bitcoinfuzz_bmc PUBLIC BITCOINFUZZ_STANDALONE=1)
endif()
