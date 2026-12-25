cmake_minimum_required(VERSION 3.22)
project(Sonda VERSION 0.4.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
include(GNUInstallDirs)
include(CTest)

find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Svg)
find_package(SQLite3 REQUIRED)
if(NOT TARGET SQLite3::SQLite3)
    add_library(SQLite3::SQLite3 ALIAS SQLite::SQLite3)
endif()
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(CAP REQUIRED IMPORTED_TARGET libcap)
find_package(Threads REQUIRED)
if(BUILD_TESTING)
    find_package(GTest REQUIRED)
    include(GoogleTest)
endif()

option(SONDA_SANITIZERS "Ativar AddressSanitizer e UndefinedBehaviorSanitizer" OFF)
option(SONDA_TSAN "Ativar ThreadSanitizer" OFF)
if(SONDA_TSAN AND SONDA_SANITIZERS)
    message(FATAL_ERROR "Use builds separados para TSan e ASan.")
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    if(SONDA_TSAN)
        add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
        add_link_options(-fsanitize=thread)
    endif()
    if(SONDA_SANITIZERS)
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
elseif(SONDA_SANITIZERS OR SONDA_TSAN)
    message(FATAL_ERROR "Os sanitizadores exigem GCC ou Clang.")
endif()

add_library(sonda_core INTERFACE)
target_include_directories(sonda_core INTERFACE src)

add_library(sonda_sovereignty INTERFACE)
target_include_directories(sonda_sovereignty INTERFACE src)

add_library(sonda_storage STATIC src/storage/settings_store.cpp)
target_link_libraries(sonda_storage PUBLIC sonda_core PRIVATE SQLite3::SQLite3)

add_library(sonda_protocols STATIC
    src/protocols/decoder.cpp src/protocols/network.cpp src/protocols/ipv6.cpp
    src/protocols/transport.cpp src/protocols/icmp.cpp src/protocols/dns.cpp)
target_link_libraries(sonda_protocols PUBLIC sonda_core PRIVATE PkgConfig::PCAP)

add_library(sonda_capture STATIC
    src/capture/discovery.cpp src/capture/interfaces.cpp src/capture/types.cpp
    src/capture/source.cpp src/capture/protocol.cpp src/capture/worker.cpp)
target_link_libraries(sonda_capture PUBLIC sonda_core PkgConfig::PCAP Threads::Threads)

add_library(sonda_analysis STATIC src/analysis/filter.cpp src/analysis/flows.cpp)
target_link_libraries(sonda_analysis PUBLIC sonda_protocols)

add_library(sonda_session STATIC src/capture/session.cpp src/capture/export.cpp)
target_link_libraries(sonda_session PUBLIC sonda_capture sonda_analysis)

add_executable(sonda-capture src/helper/main.cpp src/helper/security.cpp)
target_compile_definitions(sonda-capture PRIVATE
    SONDA_TRUSTED_HELPER="${CMAKE_INSTALL_FULL_LIBEXECDIR}/sonda/sonda-capture")
set_target_properties(sonda-capture PROPERTIES SKIP_BUILD_RPATH TRUE
    INSTALL_RPATH "" INSTALL_RPATH_USE_LINK_PATH FALSE)
target_compile_options(sonda_capture PRIVATE -ffunction-sections -fdata-sections -fstack-protector-strong)
target_compile_options(sonda-capture PRIVATE -fstack-protector-strong -fPIE)
target_link_options(sonda-capture PRIVATE -pie -Wl,--gc-sections,-z,relro,-z,now,-z,noexecstack)
target_link_libraries(sonda-capture PRIVATE sonda_capture PkgConfig::CAP)

add_library(sonda_ui OBJECT
    src/ui/connections.cpp src/ui/monitor.cpp src/ui/packet_model.cpp src/ui/main_window.cpp
    src/ui/theme.cpp resources/resources.qrc)
set_target_properties(sonda_ui PROPERTIES AUTORCC ON AUTOMOC ON)
target_link_libraries(sonda_ui PUBLIC sonda_session Qt6::Widgets PRIVATE Qt6::Svg)

file(RELATIVE_PATH HELPER_RELATIVE "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/sonda/sonda-capture")
add_executable(sonda src/app/main.cpp)
target_link_libraries(sonda PRIVATE sonda_storage sonda_ui PkgConfig::CAP)
target_compile_definitions(sonda PRIVATE
    SONDA_VERSION="${PROJECT_VERSION}" SONDA_HELPER_RELATIVE="${HELPER_RELATIVE}")
add_dependencies(sonda sonda-capture)

# Keep the build and install layouts identical. Never search PATH or try a sibling helper.
function(sonda_layout target directory)
    set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/${directory}")
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E create_symlink "$<TARGET_FILE:${target}>" "${CMAKE_BINARY_DIR}/${target}"
        VERBATIM)
endfunction()
foreach(directory IN ITEMS "${CMAKE_INSTALL_BINDIR}" "${CMAKE_INSTALL_LIBEXECDIR}")
    if(IS_ABSOLUTE "${directory}" OR directory MATCHES "(^|/)[.][.](/|$)")
        message(FATAL_ERROR "Use diretórios de instalação relativos ao prefixo.")
    endif()
endforeach()
sonda_layout(sonda "${CMAKE_INSTALL_BINDIR}")
sonda_layout(sonda-capture "${CMAKE_INSTALL_LIBEXECDIR}/sonda")

install(TARGETS sonda RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS sonda-capture RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/sonda
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE COMPONENT capture)
install(FILES resources/sonda.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES docs/identidade/sonda.png DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/512x512/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/sonda)

if(BUILD_TESTING)
    add_executable(sonda_decoder_tests tests/decoder_test.cpp)
    target_link_libraries(sonda_decoder_tests PRIVATE GTest::gtest_main sonda_protocols PkgConfig::PCAP)
    gtest_discover_tests(sonda_decoder_tests)

    add_executable(sonda_tests
        tests/startup_test.cpp tests/discovery_test.cpp tests/storage_test.cpp tests/resource_profile_test.cpp)
    target_link_libraries(sonda_tests PRIVATE GTest::gtest_main sonda_capture sonda_sovereignty
        sonda_storage SQLite3::SQLite3 Qt6::Core PkgConfig::CAP)
    gtest_discover_tests(sonda_tests)

    add_executable(sonda_fixture tests/fixture_worker.cpp)
    target_link_libraries(sonda_fixture PRIVATE sonda_capture Qt6::Core)
    add_executable(sonda_capture_tests tests/capture_test.cpp tests/security_test.cpp tests/analysis_test.cpp tests/file_test.cpp)
    target_compile_definitions(sonda_capture_tests PRIVATE HELPER_PATH="$<TARGET_FILE:sonda-capture>")
    add_dependencies(sonda_capture_tests sonda-capture)
    target_link_libraries(sonda_capture_tests PRIVATE sonda_session Qt6::Core GTest::gtest_main)
    add_executable(sonda_window_tests tests/window_test.cpp tests/capture_ui_test.cpp)
    target_link_libraries(sonda_window_tests PRIVATE GTest::gtest sonda_ui)
    add_executable(sonda_benchmark benchmarks/capture.cpp)
    target_link_libraries(sonda_benchmark PRIVATE sonda_ui sonda_storage)
    foreach(target IN ITEMS sonda_capture_tests sonda_window_tests sonda_benchmark)
        target_compile_definitions(${target} PRIVATE FIXTURE_PATH="$<TARGET_FILE:sonda_fixture>")
        add_dependencies(${target} sonda_fixture)
    endforeach()
    gtest_discover_tests(sonda_capture_tests)
    if(SONDA_TSAN)
        # Keep Qt image scaling on the GUI thread. Sonda workers remain concurrent.
        gtest_discover_tests(sonda_window_tests PROPERTIES ENVIRONMENT "QT_NO_GUI_THREADPOOL=1")
    else()
        gtest_discover_tests(sonda_window_tests)
    endif()

    add_test(NAME Installation.ResolvesOnlyConfiguredHelper
        COMMAND ${CMAKE_COMMAND} "-DGUI=$<TARGET_FILE:sonda>"
            "-DHELPER=$<TARGET_FILE:sonda-capture>" "-DBIN_DIR=${CMAKE_INSTALL_BINDIR}"
            "-DEXEC_DIR=${CMAKE_INSTALL_LIBEXECDIR}" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/layout.cmake")

    option(SONDA_LIVE_TEST "Executar teste de captura autorizada em lo" OFF)
    add_executable(sonda_loopback EXCLUDE_FROM_ALL tests/loopback.cpp)
    target_link_libraries(sonda_loopback PRIVATE sonda_session)
    target_compile_definitions(sonda_loopback PRIVATE HELPER_PATH="$<TARGET_FILE:sonda-capture>"
        INSTALLED_HELPER="${CMAKE_INSTALL_FULL_LIBEXECDIR}/sonda/sonda-capture")
    add_dependencies(sonda_loopback sonda-capture)
    if(SONDA_LIVE_TEST)
        set_property(TARGET sonda_loopback PROPERTY EXCLUDE_FROM_ALL FALSE)
        add_test(NAME Live.Loopback COMMAND sonda_loopback)
        set_tests_properties(Live.Loopback PROPERTIES LABELS live SKIP_RETURN_CODE 77)
    endif()
endif()

option(SONDA_FUZZ "Compilar o alvo libFuzzer com Clang" OFF)
if(SONDA_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR NOT SONDA_SANITIZERS)
        message(FATAL_ERROR "Use Clang e SONDA_SANITIZERS para fuzzing.")
    endif()
    get_target_property(decoder_sources sonda_protocols SOURCES)
    add_executable(sonda_fuzz tests/fuzz_decoder.cpp ${decoder_sources})
    target_link_libraries(sonda_fuzz PRIVATE sonda_core PkgConfig::PCAP)
    target_compile_options(sonda_fuzz PRIVATE -fsanitize=fuzzer)
    target_link_options(sonda_fuzz PRIVATE -fsanitize=fuzzer)
endif()
