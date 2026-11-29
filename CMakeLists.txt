cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

# Preserved original targets (baselines)
add_executable(packet_analyzer
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)
target_include_directories(packet_analyzer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(dpi_simple
    src/main_working.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)
target_include_directories(dpi_simple PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(dpi_mt
    src/dpi_mt.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)
target_include_directories(dpi_mt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(dpi_mt PRIVATE Threads::Threads)

add_executable(dpi_modular
    src/main_dpi.cpp
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)
target_include_directories(dpi_modular PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(dpi_modular PRIVATE Threads::Threads)

# NEXUS DPI Engine v2.0 + Unit/Integration Tests
enable_testing()
add_subdirectory(dpi-engine)
