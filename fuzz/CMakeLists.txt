add_executable(fuzz_dissector fuzz_dissector.cpp)
target_link_libraries(fuzz_dissector PRIVATE wireglass_core wireglass_warnings)
target_compile_options(fuzz_dissector PRIVATE -fsanitize=fuzzer,address,undefined)
target_link_options(fuzz_dissector PRIVATE -fsanitize=fuzzer,address,undefined)

add_executable(fuzz_filter fuzz_filter.cpp)
target_link_libraries(fuzz_filter PRIVATE wireglass_core wireglass_warnings)
target_compile_options(fuzz_filter PRIVATE -fsanitize=fuzzer,address,undefined)
target_link_options(fuzz_filter PRIVATE -fsanitize=fuzzer,address,undefined)

add_executable(fuzz_http fuzz_http.cpp)
target_link_libraries(fuzz_http PRIVATE wireglass_core wireglass_warnings)
target_compile_options(fuzz_http PRIVATE -fsanitize=fuzzer,address,undefined)
target_link_options(fuzz_http PRIVATE -fsanitize=fuzzer,address,undefined)
