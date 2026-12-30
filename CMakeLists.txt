cmake_minimum_required(VERSION 3.24)

project(wireglass VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(WIREGLASS_BUILD_UI "Build native desktop UI" ON)
option(WIREGLASS_BUILD_TESTS "Build automated test suite" ON)
option(WIREGLASS_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(WIREGLASS_ENABLE_SANITIZERS "Enable ASan and UBSan on supported compilers" OFF)

find_package(OpenSSL QUIET)
find_package(ZLIB QUIET)
find_package(SQLite3 QUIET)

add_library(wireglass_warnings INTERFACE)
if(MSVC)
    target_compile_options(wireglass_warnings INTERFACE /W4 /permissive- /utf-8)
else()
    target_compile_options(wireglass_warnings INTERFACE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    if(WIREGLASS_ENABLE_SANITIZERS)
        target_compile_options(wireglass_warnings INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(wireglass_warnings INTERFACE -fsanitize=address,undefined)
    endif()
endif()

add_subdirectory(src)

if(WIREGLASS_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(WIREGLASS_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()

if(TARGET wireglass)
    install(TARGETS wireglass RUNTIME DESTINATION bin)
endif()
install(FILES LICENSE DEPENDENCIES.txt DESTINATION share/wireglass)

set(CPACK_PACKAGE_NAME "wireglass")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
if(WIN32)
    set(CPACK_GENERATOR "ZIP")
else()
    set(CPACK_GENERATOR "TGZ")
endif()
include(CPack)
