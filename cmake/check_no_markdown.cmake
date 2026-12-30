cmake_minimum_required(VERSION 3.24)

if(NOT DEFINED REPO_ROOT)
    set(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
endif()

execute_process(
    COMMAND git -C "${REPO_ROOT}" ls-files
    RESULT_VARIABLE git_result
    OUTPUT_VARIABLE git_files
    ERROR_VARIABLE git_error
    OUTPUT_STRIP_TRAILING_WHITESPACE
)

if(NOT git_result EQUAL 0)
    message(FATAL_ERROR "failed to list git index files: ${git_error}")
endif()

string(REPLACE "\n" ";" file_list "${git_files}")
set(violations "")

foreach(path IN LISTS file_list)
    string(TOLOWER "${path}" lower_path)
    if(lower_path MATCHES "\\.(md|markdown)$")
        list(APPEND violations "${path}")
    endif()
    get_filename_component(base_name "${lower_path}" NAME)
    if(base_name STREQUAL "readme" OR base_name MATCHES "^readme\\.")
        list(APPEND violations "${path}")
    endif()
endforeach()

if(violations)
    list(JOIN violations "\n  " formatted)
    message(FATAL_ERROR "markdown or readme files are forbidden in this repository:\n  ${formatted}")
endif()
