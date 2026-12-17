cmake_minimum_required(VERSION 3.22)
project(Sonda VERSION 0.1.0 LANGUAGES CXX)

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
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    if(SONDA_SANITIZERS)
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
elseif(SONDA_SANITIZERS)
    message(FATAL_ERROR "Os sanitizadores exigem GCC ou Clang.")
endif()

add_library(sonda_core INTERFACE)
target_include_directories(sonda_core INTERFACE src)

add_library(sonda_sovereignty INTERFACE)
target_include_directories(sonda_sovereignty INTERFACE src)

add_library(sonda_storage STATIC src/storage/settings_store.cpp)
target_link_libraries(sonda_storage PUBLIC sonda_core PRIVATE SQLite3::SQLite3)

add_library(sonda_capture STATIC
    src/capture/discovery.cpp src/capture/interfaces.cpp src/capture/types.cpp
    src/capture/source.cpp src/capture/protocol.cpp src/capture/worker.cpp src/capture/session.cpp)
target_link_libraries(sonda_capture PUBLIC sonda_core PkgConfig::PCAP Threads::Threads)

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
    src/ui/main_window.cpp
    src/ui/theme.cpp resources/resources.qrc)
set_target_properties(sonda_ui PROPERTIES AUTORCC ON)
target_link_libraries(sonda_ui PUBLIC sonda_capture Qt6::Widgets PRIVATE Qt6::Svg)

file(RELATIVE_PATH HELPER_RELATIVE "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/sonda/sonda-capture")
add_executable(sonda src/app/main.cpp)
target_link_libraries(sonda PRIVATE sonda_storage sonda_ui)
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
install(FILES resources/icons/sonda.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/sonda)

if(BUILD_TESTING)
    add_executable(sonda_tests
        tests/discovery_test.cpp tests/storage_test.cpp tests/resource_profile_test.cpp)
    target_link_libraries(sonda_tests PRIVATE GTest::gtest_main sonda_capture sonda_sovereignty
        sonda_storage SQLite3::SQLite3 Qt6::Core)
    gtest_discover_tests(sonda_tests)

    add_executable(sonda_window_tests tests/window_test.cpp)
    target_link_libraries(sonda_window_tests PRIVATE GTest::gtest sonda_ui)
    gtest_discover_tests(sonda_window_tests)
endif()
