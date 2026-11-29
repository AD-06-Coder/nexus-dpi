cmake_minimum_required(VERSION 3.16)
project(nexus_dpi_engine VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_library(nexus_dpi_core STATIC
    src/common/types.cpp
    src/capture/pcap_io.cpp
    src/capture/live_capture.cpp
    src/parser/packet_parser.cpp
    src/parser/tcp_reassembler.cpp
    src/flow/flow_tracker.cpp
    src/classifier/dpi_extractors.cpp
    src/classifier/app_classifier.cpp
    src/security/rule_engine.cpp
    src/security/threat_detector.cpp
    src/ipc/event_emitter.cpp
    src/threading/worker_pool.cpp
)

target_include_directories(nexus_dpi_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(nexus_dpi_core PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(nexus_dpi_core PUBLIC ws2_32)
endif()

if(MSVC)
    target_compile_options(nexus_dpi_core PRIVATE /W4 /O2)
else()
    target_compile_options(nexus_dpi_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(nexus_dpi src/main.cpp)
target_link_libraries(nexus_dpi PRIVATE nexus_dpi_core)

enable_testing()
add_executable(nexus_dpi_tests tests/test_nexus_dpi.cpp)
target_link_libraries(nexus_dpi_tests PRIVATE nexus_dpi_core)
add_test(NAME nexus_dpi_unit_tests COMMAND nexus_dpi_tests WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/..)
