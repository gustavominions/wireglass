cmake_minimum_required(VERSION 3.24)

project(wireglass VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(WIREGLASS_BUILD_UI "Build native desktop UI" ON)
option(WIREGLASS_BUILD_TESTS "Build automated test suite" ON)

add_library(wireglass_warnings INTERFACE)
if(MSVC)
    target_compile_options(wireglass_warnings INTERFACE /W4 /permissive- /utf-8)
else()
    target_compile_options(wireglass_warnings INTERFACE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

add_subdirectory(src)

if(WIREGLASS_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
