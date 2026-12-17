cmake_minimum_required(VERSION 3.16)
project(OfflineDPI VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
find_package(Threads REQUIRED)

# Source files
set(DPI_SOURCES
    src/dpi_engine.cpp
    src/fast_path.cpp
    src/load_balancer.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Header files location
include_directories(${CMAKE_SOURCE_DIR}/include)

# Create the executable
add_executable(dpi_engine src/main_dpi.cpp ${DPI_SOURCES})
target_include_directories(dpi_engine PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(dpi_engine PRIVATE Threads::Threads)

enable_testing()
add_executable(dpi_tests tests/test_main.cpp ${DPI_SOURCES})
target_include_directories(dpi_tests PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(dpi_tests PRIVATE Threads::Threads)
add_test(NAME dpi_tests COMMAND dpi_tests)
set_tests_properties(dpi_tests PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# For macOS, we might need to link against system libraries later
if(APPLE)
    # Add any macOS-specific settings here
endif()
