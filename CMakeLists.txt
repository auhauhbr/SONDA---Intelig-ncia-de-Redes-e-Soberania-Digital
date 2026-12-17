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
    src/capture/source.cpp src/capture/protocol.cpp)
target_link_libraries(sonda_capture PUBLIC sonda_core PkgConfig::PCAP Threads::Threads)

add_library(sonda_ui OBJECT
    src/ui/main_window.cpp
    src/ui/theme.cpp resources/resources.qrc)
set_target_properties(sonda_ui PROPERTIES AUTORCC ON)
target_link_libraries(sonda_ui PUBLIC sonda_capture Qt6::Widgets PRIVATE Qt6::Svg)

add_executable(sonda src/app/main.cpp)
target_link_libraries(sonda PRIVATE sonda_storage sonda_ui)
target_compile_definitions(sonda PRIVATE SONDA_VERSION="${PROJECT_VERSION}")

install(TARGETS sonda RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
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
