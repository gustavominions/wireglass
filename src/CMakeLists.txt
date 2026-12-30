add_library(wireglass_core STATIC
    packet/packet.cpp
    packet/dissector.cpp
    packet/dissectors/ethernet.cpp
    packet/dissectors/ip.cpp
    packet/dissectors/transport.cpp
    packet/dissectors/application.cpp
    packet/dissectors/extended.cpp
    capture/pcap_file.cpp
    capture/live_capture.cpp
    filter/display_filter.cpp
    flow/stream_reassembly.cpp
    analysis/statistics.cpp
    analysis/traffic_organizer.cpp
    http/http_message.cpp
    http/http2.cpp
    http/websocket.cpp
    tls/tls_context.cpp
    tls/tls_decryptor.cpp
    proxy/scope.cpp
    proxy/http_proxy.cpp
    tools/tools.cpp
    tools/intruder.cpp
    tools/active_scanner.cpp
    storage/project_file.cpp
    storage/profiles.cpp
    extension/extension_api.cpp
    automation/automation_engine.cpp
    mcp/mcp_server.cpp
)

target_include_directories(wireglass_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(wireglass_core PRIVATE wireglass_warnings)

if(OpenSSL_FOUND)
    target_compile_definitions(wireglass_core PUBLIC WIREGLASS_HAS_OPENSSL=1)
    target_link_libraries(wireglass_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

if(ZLIB_FOUND)
    target_compile_definitions(wireglass_core PUBLIC WIREGLASS_HAS_ZLIB=1)
    target_link_libraries(wireglass_core PUBLIC ZLIB::ZLIB)
endif()

if(SQLite3_FOUND)
    target_compile_definitions(wireglass_core PUBLIC WIREGLASS_HAS_SQLITE3=1)
    target_link_libraries(wireglass_core PUBLIC SQLite::SQLite3)
endif()

if(WIN32)
    target_compile_definitions(wireglass_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(wireglass_core PUBLIC ws2_32 iphlpapi)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(wireglass_core PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
endif()

add_executable(wireglass_mcp
    app/main_mcp.cpp
)
target_link_libraries(wireglass_mcp PRIVATE wireglass_core wireglass_warnings)

if(WIREGLASS_BUILD_UI AND WIN32)
    if(MSVC)
        set(WIREGLASS_WIN_MANIFEST app/wireglass.manifest)
    else()
        set(WIREGLASS_WIN_MANIFEST app/wireglass.rc)
    endif()
    add_executable(wireglass WIN32
        app/main.cpp
        ${WIREGLASS_WIN_MANIFEST}
        ui/main_window_win32.cpp
    )
    target_link_libraries(wireglass PRIVATE wireglass_core wireglass_warnings comctl32 comdlg32 gdi32 user32 dwmapi uxtheme)
elseif(WIREGLASS_BUILD_UI)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(GTK3 QUIET gtk+-3.0)
    endif()
    if(GTK3_FOUND)
        add_executable(wireglass
            app/main_posix.cpp
            ui/main_window_gtk.cpp
        )
        target_include_directories(wireglass PRIVATE ${GTK3_INCLUDE_DIRS})
        target_link_libraries(wireglass PRIVATE wireglass_core wireglass_warnings ${GTK3_LIBRARIES})
    else()
        add_executable(wireglass
            app/main_posix.cpp
            ui/main_window_cli.cpp
        )
        target_link_libraries(wireglass PRIVATE wireglass_core wireglass_warnings)
    endif()
endif()
